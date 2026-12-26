"""A minimal controlling side: asks hbbs for the ID, connects where hbbs says, logs in, stays."""
import hashlib, socket, struct, threading, time
from nacl.bindings import crypto_box
from nacl.public import PrivateKey
from nacl.secret import SecretBox
from nacl.utils import random as rnd
import message_pb2 as m
import rendezvous_pb2 as r


TOTP = None  # a function that returns the current code


def send(s, b):
    n = len(b)
    if n <= 0x3F: h = bytes([n << 2])
    elif n <= 0x3FFF: h = struct.pack("<H", n << 2 | 1)
    elif n <= 0x3FFFFF: h = struct.pack("<I", n << 2 | 2)[:3]
    else: h = struct.pack("<I", n << 2 | 3)
    s.sendall(h + b)


def exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise EOFError("closed by peer")
        b += c
    return b


def recv(s):
    h = exact(s, 1)
    h += exact(s, h[0] & 3)
    return exact(s, int.from_bytes(h, "little") >> 2)


def demangle(b):
    n = int.from_bytes(b, "little")
    tm = (n >> 17) & 0xFFFFFFFF
    return socket.inet_ntoa((((n >> 49) - tm) & 0xFFFFFFFF).to_bytes(4, "little")), ((n & 0xFFFFFF) - (tm & 0xFFFF)) & 0xFFFF


def punch(host, id_, key):
    """Where hbbs routes this ID to right now."""
    s = socket.create_connection(host, 5); s.settimeout(6)
    q = r.RendezvousMessage(); q.punch_hole_request.id = id_
    q.punch_hole_request.licence_key = key; q.punch_hole_request.version = "1.5.5"
    send(s, q.SerializeToString())
    while True:
        a = r.RendezvousMessage(); a.ParseFromString(recv(s))
        if a.WhichOneof("union") == "punch_hole_response":
            p = a.punch_hole_response
            if not p.socket_addr:
                raise RuntimeError("offline" if p.failure == 2 else f"hbbs failure {p.failure} {p.other_failure}")
            s.close()
            return demangle(p.socket_addr)


class Conn:
    def __init__(self, host, id_, key, password, addr=None):
        self.addr = addr or punch(host, id_, key)
        self.closed = None; self.pings = 0; self.last = 0; self.tx = self.rx = 0
        for i in range(20):
            try: self.s = socket.create_connection(self.addr, 5); break
            except ConnectionRefusedError: time.sleep(0.1)
        else: raise RuntimeError("refused")
        self.s.settimeout(20)
        x = m.Message(); x.ParseFromString(recv(self.s))
        idpk = r.IdPk(); idpk.ParseFromString(x.signed_id.id[64:])
        sk = PrivateKey.generate(); key_ = rnd(32); self.box = SecretBox(key_)
        x = m.Message(); x.public_key.asymmetric_value = bytes(sk.public_key)
        x.public_key.symmetric_value = crypto_box(key_, bytes(24), idpk.pk, bytes(sk))
        send(self.s, x.SerializeToString())
        self.user = None; self.twofa = False
        while self.user is None:
            x = self.read(); u = x.WhichOneof("union")
            if u == "hash":
                if callable(password): password = password()  # waits here with the salt in hand
                h = hashlib.sha256(password.encode() + x.hash.salt.encode()).digest()
                l = m.Message(); q = l.login_request
                q.username = id_; q.password = hashlib.sha256(h + x.hash.challenge.encode()).digest()
                q.my_id = "e2e"; q.my_name = "e2e"; q.version = "1.5.5"; q.my_platform = "Linux"
                q.session_id = int.from_bytes(rnd(6), "little")
                q.trusted_device_v2_supported = TOTP is not None
                self.write(l)
            elif u == "test_delay": self.write(x)
            elif u == "login_response":
                if x.login_response.error == "2FA Required" and TOTP:
                    self.twofa = True; l = m.Message(); l.auth_2fa.code = TOTP(); self.write(l); continue
                if x.login_response.error: raise RuntimeError("login: " + x.login_response.error)
                self.user = x.login_response.peer_info.username
        threading.Thread(target=self.loop, daemon=True).start()

    def read(self):
        b = recv(self.s)
        if len(b) > 1:
            self.rx += 1; b = self.box.decrypt(b, self.rx.to_bytes(24, "little"))
        x = m.Message(); x.ParseFromString(b); return x

    def write(self, x):
        self.tx += 1
        send(self.s, self.box.encrypt(x.SerializeToString(), self.tx.to_bytes(24, "little")).ciphertext)

    def loop(self):
        try:
            while True:
                x = self.read(); u = x.WhichOneof("union")
                if u == "test_delay" and not x.test_delay.from_client:
                    self.write(x); self.pings += 1; self.last = time.time()
                elif u == "misc" and x.misc.WhichOneof("union") == "close_reason":
                    raise EOFError("close_reason: " + x.misc.close_reason)
        except Exception as e:
            self.closed = f"{type(e).__name__}: {e}"

    def alive(self): return self.closed is None and time.time() - self.last < 6

    def close(self): self.closed = "by test"; self.s.close()
