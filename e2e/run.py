import ctypes, json, os, re, struct, subprocess, sys, threading, time
from collections import Counter
from client import Conn, punch

BUILD = sys.argv[1]; HBBS = os.path.abspath(sys.argv[2])
APP = "/Applications/RustDesk.app/Contents/MacOS/RustDesk"
ID, PW = "987654321", "e2e-Throwaway-1"
HOST = ("127.0.0.1", 21116)
UID = os.getuid(); T0 = time.time()
results, failures = [], []
CONSOLE_FIX, REFRESH_FIX = BUILD in ("fix", "both"), BUILD in ("refresh", "both")


def sh(c, check=False):
    p = subprocess.run(c, shell=True, capture_output=True, text=True)
    if check and p.returncode: raise SystemExit(f"{c}: {p.stdout}{p.stderr}")
    return (p.stdout + p.stderr).strip()


def log(*a): print(f"[{time.time() - T0:6.1f}]", *a, flush=True)


# --- which process registers, and which one hbbs sends requests to: read off the wire ---
events, owner = [], {}


def lookup(port):
    """Socket owner; the port stays cached because a stopped registration closes its socket."""
    if port not in owner:
        o = sh(f"sudo lsof -nP -iUDP:{port} -Fpuc")
        for pid, cmd, uid in re.findall(r"p(\d+)\nc(.*)\nu(\d+)", o):
            if "hbbs" not in cmd: owner[port] = (int(uid), int(pid))
    return owner.get(port)


def sniff():
    p = subprocess.Popen("sudo tcpdump -i lo0 -U -w - udp port 21116 2>/dev/null", shell=True, stdout=subprocess.PIPE)
    f = p.stdout; f.read(24)
    while True:
        h = f.read(16)
        if len(h) < 16: return
        s, us, n, _ = struct.unpack("<IIII", h); b = f.read(n)
        fam = struct.unpack("<I", b[:4])[0]
        o = 4 + ((b[4] & 15) * 4 if fam == 2 else 40)
        sp, dp = struct.unpack(">HH", b[o:o + 4]); d = b[o + 8:]
        if not d: continue
        k = d[0] >> 3; t = s + us / 1e6
        if b"(:test_hbbs:)" in d: continue  # hbbs probes itself every second
        if dp == 21116 and k in (6, 15): events.append((t, "register", lookup(sp)))
        elif sp == 21116 and k in (9, 12): events.append((t, "route", lookup(dp)))


def regs(since, until=None):
    return [(t, o) for t, k, o in events if k == "register" and since <= t < (until or 1e12)]


def servers():
    o = sh("ps -axo uid=,pid=,args=")
    return [(int(a), int(b)) for a, b in re.findall(r"^\s*(\d+)\s+(\d+)\s+\S*RustDesk --server$", o, re.M)]


def console():
    s = sh("echo 'show State:/Users/ConsoleUser' | scutil")
    n = re.search(r"\n\s+Name : (\S+)", s)
    return f"owner={os.stat('/dev/console').st_uid} session={n.group(1) if n else None}"


def server_uid(port):
    o = sh(f"sudo lsof -nP -iTCP:{port} -Fpuc")
    return {int(u) for c, u in re.findall(r"c(.*)\nu(\d+)", o) if "RustDesk" in c}


def served_by(c):
    """Whose process holds the connection. The username in its reply is the console owner's, whoever answers."""
    return "/".join({0: "root", UID: "runner"}.get(u, str(u)) for u in sorted(server_uid(c.addr[1]))) or "unknown"


def chown(u): sh(f"sudo chown {u} /dev/console", True)


def phase(name, secs, want, probes=5, settle=5):
    """`want`: the only uid that may register once the change has settled."""
    t = time.time(); log(f"== {name} | {console()} | servers {servers()}")
    time.sleep(settle); t1 = time.time(); got = Counter()
    for i in range(probes):
        try:
            c = Conn(HOST, ID, KEY, PW); got[served_by(c)] += 1; c.close()
        except Exception as e: got[f"{type(e).__name__}: {e}"] += 1
        time.sleep(max(0, t1 + (i + 1) * secs / probes - time.time()))
    who = Counter(o[0] if o else None for _, o in regs(t1))
    user = {0: "root", UID: "runner"}[want]
    ok = set(who) == {want} and set(got) == {user}
    held = {n: ("alive" if c.alive() else c.closed or "no traffic") for n, c in hold.items()}
    results.append(dict(phase=name, registers_by_uid=dict(who), logins_reached=dict(got), only_expected=ok, held=held))
    log("  registers by uid", dict(who), "| new logins reached", dict(got), "| held", held, "| OK" if ok else "| COMPETING/UNEXPECTED")
    if CONSOLE_FIX and not ok: failures.append(name)
    if any(v != "alive" for v in held.values()): failures.append(name + ": held connection lost")


# --- setup ---
sh("echo '127.0.0.1 api.rustdesk.com admin.rustdesk.com' | sudo tee -a /etc/hosts")
sh("echo '127.0.0.1 hbbs.test' | sudo tee -a /etc/hosts")
os.makedirs("/tmp/hbbs", exist_ok=True)
hbbs = subprocess.Popen([HBBS, "-r", "127.0.0.1"], cwd="/tmp/hbbs", stdout=open("/tmp/hbbs/log", "w"), stderr=subprocess.STDOUT)
time.sleep(2); KEY = open("/tmp/hbbs/id_ed25519.pub").read().strip()
threading.Thread(target=sniff, daemon=True).start()
pref = "Library/Preferences/com.carriez.RustDesk"
os.makedirs("/tmp/cfg", exist_ok=True)
open("/tmp/cfg/RustDesk.toml", "w").write(f"id = '{ID}'\npassword = '{PW}'\n")
open("/tmp/cfg/RustDesk2.toml", "w").write(
    f"[options]\ncustom-rendezvous-server = '127.0.0.1'\nkey = '{KEY}'\nverification-method = 'use-permanent-password'\n"
    "approve-mode = 'password'\nenable-check-update = 'N'\n")
sh(f"mkdir -p ~/{pref} && cp /tmp/cfg/* ~/{pref}/ && sudo mkdir -p /var/root/{pref} && sudo cp /tmp/cfg/* /var/root/{pref}/", True)
sh("sudo /Applications/RustDesk.app/Contents/MacOS/service --write-plists", True)
DAEMON, AGENT = "/Library/LaunchDaemons/com.carriez.RustDesk_service.plist", "/Library/LaunchAgents/com.carriez.RustDesk_server.plist"
sh(f"sudo launchctl bootstrap system {DAEMON}", True)
time.sleep(3)
sh(f"launchctl bootstrap gui/{UID} {AGENT}", True)
log(sh("sw_vers"), "| build", BUILD, "|", sh(f"{APP} --version"))
hold = {}
for _ in range(60):
    if regs(0): break
    time.sleep(1)
time.sleep(3)


def hold_as(name, user):
    for _ in range(30):
        try:
            c = Conn(HOST, ID, KEY, PW)
            if served_by(c) == user: hold[name] = c; log(f"holding a connection to {user}'s server"); return
            c.close()
        except Exception as e: log("hold:", e)
        time.sleep(2)
    failures.append(f"could not hold {name}")


# 1. the user alone
hold_as("user", "runner"); time.sleep(3)
phase("user logged in at the console", 30, UID)
# 2. screen locked: still the user's console
ctypes.CDLL("/System/Library/PrivateFrameworks/login.framework/login").SACLockScreenImmediate()
time.sleep(2); log("locked:", "CGSSessionScreenIsLocked" in sh("ioreg -n Root -d1"))
phase("screen locked", 20, UID, 3)
# 3. /dev/console stuck on root while the session is still the user's (#17489)
chown(0); phase("console owner stuck on root, user in session", 20, UID, 3); chown(UID)
# 4. the real login window
login = ctypes.CDLL("/System/Library/PrivateFrameworks/login.framework/login")
t = time.time(); log("SACSwitchToLoginWindow ->", login.SACSwitchToLoginWindow())
for _ in range(60):
    if any(u == 0 for u, _ in servers()): break
    time.sleep(1)
for _ in range(60):
    if any(o and o[0] == 0 for _, o in regs(t)): break
    time.sleep(1)
r0 = [x for x, o in regs(t) if o and o[0] == 0]
log(f"root's server registered {r0[0] - t if r0 else None} s after the switch")
hold_as("root", "root"); time.sleep(3)
phase("login window, user in the background", 45, 0)
# 5. the user takes the console back; root's server stays, as in the report
chown(UID)
phase("user has the console, login window server left behind", 60, UID, 8)
# 6. how fast each side follows
flips = []
for i in range(6):
    new = 0 if i % 2 == 0 else UID
    chown(new); t = time.time(); time.sleep(12)
    n = [x - t for x, o in regs(t) if o and o[0] == new]
    old = [x - t for x, o in regs(t) if o and o[0] != new]
    flips.append(dict(to=new, new_owner_registers_after=round(n[0], 2) if n else None, old_owner_last_register=round(old[-1], 2) if old else None))
log("hand-over", flips)
if CONSOLE_FIX and any(f["new_owner_registers_after"] is None or f["new_owner_registers_after"] > 5 for f in flips): failures.append("hand-over slow")
# 6b. what a remote user sees: one login per second while the user has the console
time.sleep(5); each = []
for i in range(60):
    t = time.time()
    try: c = Conn(HOST, ID, KEY, PW); each.append(served_by(c)); c.close()
    except Exception as e: each.append(f"{type(e).__name__}: {e}")
    time.sleep(max(0, t + 1 - time.time()))
log("one login per second, user at the console:", dict(Counter(each)), "".join({"runner": "u", "root": "R"}.get(x, "?") for x in each))
if CONSOLE_FIX and set(each) != {"runner"}: failures.append("a login missed the console's server")
# 7. the background server restarts
pid = [p for u, p in servers() if u == 0]; sh(f"sudo kill -9 {pid[0]}") if pid else None
hold.pop("root", None)
for _ in range(20):
    if any(u == 0 and p not in pid for u, p in servers()): break
    time.sleep(1)
phase("login window server restarted in the background", 40, UID)
log("cpu time:", sh("ps -axo uid,time,args | grep 'RustDesk --server' | grep -v grep"))
for d in (f"{os.path.expanduser('~')}/Library/Logs/RustDesk", "/var/root/Library/Logs/RustDesk"):
    log("log lines", d, sh(f"sudo grep -rhoE 'another session has the console: (true|false)|server restart$' {d} | sort | uniq -c"))
# 8. the permanent password changed on the user's side, with root's server already running (#17859)
SCRATCH = "/tmp/scratch"; os.makedirs(SCRATCH, exist_ok=True)
ROOTCFG = f"/var/root/{pref}"


def cli(a): return sh(f"sudo HOME={SCRATCH} {APP} {a}").splitlines()[-1:]


def stored(k, f="RustDesk.toml"):
    """A digest, so that nothing secret is printed."""
    return sh(f"sudo awk '/^{k} =/,/]$|.$/' {ROOTCFG}/{f} | shasum | cut -c1-10")


def identity():
    """The stored ID, decrypted (its nonce is random, so the bytes differ on every save), and a digest of the key pair."""
    import base64, hashlib, tomli as tomllib
    from nacl.secret import SecretBox
    c = tomllib.loads(sh(f"sudo cat {ROOTCFG}/RustDesk.toml"))
    uuid = re.search(r'"IOPlatformUUID" = "(.*?)"', sh("ioreg -rd1 -c IOPlatformExpertDevice")).group(1)
    raw = base64.b64decode(c["enc_id"][2:] + "==")
    try: i = SecretBox(uuid.encode()[:32].ljust(32, b"\0")).decrypt(raw[25:], raw[1:25]).decode()
    except Exception as e: i = f"undecryptable ({type(e).__name__})"
    return i, hashlib.sha256(repr(c["key_pair"]).encode()).hexdigest()[:10]


def login(want, pw):
    """Log in to `want`'s server through hbbs, asking again while hbbs routes to the other one."""
    for _ in range(40):
        try: addr = punch(HOST, ID, KEY)
        except Exception as e: time.sleep(1); continue
        if server_uid(addr[1]) != {want}: time.sleep(1); continue
        try: c = Conn(HOST, ID, KEY, pw, addr)
        except Exception as e: return str(e).replace("login: ", "rejected: "), None
        return "accepted as " + served_by(c) + (" after 2FA" if c.twofa else ""), c
    return "no route", None


# 7b. a connection to root's server while the user takes the console back, with and without
# short connections closed at the login window before
def handback(short, rounds=5):
    got = []
    for _ in range(rounds):
        chown(0); time.sleep(3)
        r, c = login(0, PW)
        if not c: got.append("not connected: " + r); continue
        for _ in range(short):
            _, x = login(0, PW)
            if x: x.close()
        chown(UID); time.sleep(10)
        got.append("alive" if c.alive() else c.closed or "no traffic"); c.close(); time.sleep(4)
    return dict(Counter(got))


pwsteps = []


def expect(what, got, ok, bug=False):
    """`bug`: what master is expected to get wrong."""
    pwsteps.append((what, got, "yes" if ok else "**no**")); log(f"  {what}: {got} | {'OK' if ok else 'NOT OK'}")
    if not ok and (REFRESH_FIX or not bug): failures.append(what)


def change(cmd, f, k):
    before = sh(f"sudo shasum {ROOTCFG}/{f}")
    r = cli(cmd)
    for _ in range(100):
        if sh(f"sudo shasum {ROOTCFG}/{f}") != before: return r
        time.sleep(0.1)
    failures.append("root's service did not store: " + k); return r


log("== password | servers", servers())
rootpid = [p for u, p in servers() if u == 0]
chown(0); time.sleep(3)
r, held = login(0, PW); expect("login window, original password", r, r == "accepted as root")
chown(UID); time.sleep(4)
idkey = identity(); log("ID stored for root is the test ID:", idkey[0] == ID, "| key pair digest", idkey[1])
NEW = "e2e-Throwaway-2"
log("change from the user's side:", change(f"--password {NEW}", "RustDesk.toml", "password")); afterchange = stored("password")
chown(0)
r, c = login(0, NEW); expect("login window, new password right after the change", r, r == "accepted as root", True)
r, _ = login(0, PW); expect("login window, old password", r, r.startswith("rejected"), True)
expect("root's server was not restarted", [p for u, p in servers() if u == 0] == rootpid, [p for u, p in servers() if u == 0] == rootpid)
time.sleep(8)
v = held.alive() if held else None; expect("connection opened before the change is alive", v, bool(v))
now = identity()
v = now[0] == idkey[0] == ID; expect("ID unchanged on disk", v, v)
v = now[1] == idkey[1]; expect("key pair unchanged on disk", v, v)
v = stored("password") == afterchange; expect("stored password not reverted by root's server", v, v)
chown(UID); time.sleep(4)
r, _ = login(UID, NEW); expect("user's server, new password", r, r == "accepted as runner")
change("--option enable-tunnel N", "RustDesk2.toml", "option")
chown(0); login(0, NEW if REFRESH_FIX else PW)
v = cli("--option enable-tunnel"); pwsteps.append(("option changed by the user, as root's server sees it (wanted: N)", v, "reported only")); log("  option seen by root's server:", v)
CLI = "e2e-Throwaway-3"
log("change at the login window:", cli(f"--password {CLI}"))
for i in (1, 2):
    r, _ = login(0, CLI); expect(f"password set at the login window by root, login {i}", r, r == "accepted as root")
chown(UID)
# --- the user keeps the console from here on; only root's server is reached ---
from concurrent.futures import ThreadPoolExecutor
import tomli, signal


def files():
    """Both of root's files as parsed values; only names of differing keys are ever printed."""
    return {f: tomli.loads(sh(f"sudo cat {ROOTCFG}/{f}")) for f in ("RustDesk.toml", "RustDesk2.toml")}


def differing(a, b): return sorted(f"{f}:{k}" for f in a for k in set(a[f]) | set(b[f]) if a[f].get(k) != b[f].get(k))


def user_server(sig):
    """The user's server is paused while root's is tested, so hbbs routes to root's without a console switch."""
    for u, p in servers():
        if u == UID: os.kill(p, sig)


def root_logins(name, new, old=None):
    r, _ = login(0, new); expect(f"{name}: new password", r, r == "accepted as root", True)
    if old:
        r, _ = login(0, old); expect(f"{name}: old password", r, r.startswith("rejected"), True)


time.sleep(6); P = [f"e2e-Throwaway-{i}" for i in range(4, 10)]
# A. the reported case: the user is at the console, root's login window server was left behind
log("== A", console(), servers())
log("change:", change(f"--password {P[0]}", "RustDesk.toml", "password"), change("--option enable-camera N", "RustDesk2.toml", "option"))
user_server(signal.SIGSTOP); time.sleep(1)
# E. a trusted-device store and a key confirmation that root's server does not know
sh(f"sudo sed -i '' -e '/^trusted_devices_v2/d' {ROOTCFG}/RustDesk2.toml && (echo \"trusted_devices_v2 = '00placeholder'\"; sudo cat {ROOTCFG}/RustDesk2.toml) > /tmp/c2 && sudo cp /tmp/c2 {ROOTCFG}/RustDesk2.toml && rm /tmp/c2", True)
before, idkey = files(), identity(); sums = lambda: sh(f"sudo shasum {ROOTCFG}/RustDesk.toml {ROOTCFG}/RustDesk2.toml").splitlines(); c2 = sums()
root_logins("A, user at the console", P[0], CLI)
after = files(); d = differing(before, after)
expect("E, files changed by the logins", d, not d)
v = [a == b for a, b in zip(sums(), c2)]; expect("E, RustDesk.toml and RustDesk2.toml byte-identical", v, v == [True, True], True)
v = identity() == idkey and idkey[0] == ID; expect("E, ID and key pair unchanged on disk", v, v)
v = after["RustDesk2.toml"].get("trusted_devices_v2") == "00placeholder"; expect("E, trusted devices unchanged on disk", v, v)
sh(f"sudo sed -i '' -e '/^trusted_devices_v2/d' {ROOTCFG}/RustDesk2.toml", True)
user_server(signal.SIGCONT); time.sleep(6)
# B. root's server restarted, the password changed before anything connected to it
for i, wait in ((1, False), (2, True)):
    old = [p for u, p in servers() if u == 0]; sh(f"sudo kill -9 {old[0]}"); t = time.time()
    while not any(u == 0 and p not in old for u, p in servers()): time.sleep(0.05)
    while wait and not any(o and o[0] == 0 and o[1] not in old for _, o in regs(t)): time.sleep(0.2)
    log(f"B{i} changed", round(time.time() - t, 1), "s after the kill:", change(f"--password {P[i]}", "RustDesk.toml", "password"))
    user_server(signal.SIGSTOP)
    root_logins(f"B{i}, root's server restarted, " + ("change after its first registration" if wait else "change at once"), P[i], P[i - 1])
    user_server(signal.SIGCONT); time.sleep(6)
# C. several logins at the same moment, the first ones after a change
log("change:", change(f"--password {P[3]}", "RustDesk.toml", "password")); user_server(signal.SIGSTOP)
addrs = []
for _ in range(80):
    try: a = punch(HOST, ID, KEY)
    except Exception: time.sleep(1); continue
    if server_uid(a[1]) == {0}: addrs.append(a)
    else: time.sleep(1)
    if len(addrs) == 4: break


def one(a):
    try: c = Conn(HOST, ID, KEY, P[3], a); return "accepted as " + served_by(c)
    except Exception as e: return str(e)


with ThreadPoolExecutor(4) as x: got = list(x.map(one, addrs))
expect("C, 4 logins at once with the new password", dict(Counter(got)), got == ["accepted as root"] * 4, True)
root_logins("C, afterwards", P[3], P[2])
time.sleep(61)  # past "Please try 1 minute later", which wrong passwords before this can cause
# F. connections that have their salt already when the password changes
gate = threading.Event(); waiting = []


def late(pw):
    def answer(): waiting.append(pw); gate.wait(60); return pw
    for _ in range(60):
        try: a = punch(HOST, ID, KEY)
        except Exception: time.sleep(1); continue
        if server_uid(a[1]) != {0}: time.sleep(1); continue
        try: c = Conn(HOST, ID, KEY, answer, a); return "accepted as " + served_by(c)
        except Exception as e: return str(e)
    return "no route"


NEWF = "e2e-Throwaway-10"
with ThreadPoolExecutor(2) as x:
    fs = [x.submit(late, p) for p in (NEWF, P[3])]
    for _ in range(600):
        if len(waiting) == 2: break
        time.sleep(0.1)
    log("F waiting at the password prompt:", len(waiting)); user_server(signal.SIGCONT)
    log("change:", change(f"--password {NEWF}", "RustDesk.toml", "password")); gate.set()
    r = [f.result() for f in fs]
expect("F, waiting since before the change: new password", r[0], r[0] == "accepted as root", True)
expect("F, waiting since before the change: old password", r[1], r[1].startswith("login: "), True)
P[3] = NEWF; time.sleep(61)
# D. a password set at the login window outlives an unrelated change that the user makes
chown(0); time.sleep(3); log("== D, change at the login window:", cli(f"--password {P[4]}"))
r, _ = login(0, P[4]); expect("D, password set at the login window", r, r == "accepted as root")
chown(UID); time.sleep(8)
log("change:", change("--option enable-camera Y", "RustDesk2.toml", "option")); user_server(signal.SIGSTOP)
time.sleep(61); root_logins("D1, after an option changed", P[4], P[3]); user_server(signal.SIGCONT); time.sleep(6)
# D2. the same with a change of the user's key confirmation, which root's service stores with the user's password
h = sh(f"sudo shasum {ROOTCFG}/RustDesk.toml"); before = files()
log("server name changed:", cli("--option custom-rendezvous-server hbbs.test"))
for _ in range(40):
    if sh(f"sudo shasum {ROOTCFG}/RustDesk.toml") != h: break
    time.sleep(1)
log("D2 changed in root's files:", differing(before, files())); time.sleep(61)
user_server(signal.SIGSTOP)
for n, pw in (("the password set at the login window", P[4]), ("the user's password", P[3])):
    r, _ = login(0, pw); pwsteps.append((f"D2, after the key confirmation changed: {n}", r, "reported only")); log(f"  D2 {n}: {r}")
user_server(signal.SIGCONT); time.sleep(2)
# G. 2FA with trusted devices, on by default, set before root's server starts
import base64, hashlib, hmac, client
from nacl.secret import SecretBox
SECRET = os.urandom(20)


def totp():
    d = hmac.new(SECRET, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest(); o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** 6:06d}"


uuid = re.search(r'"IOPlatformUUID" = "(.*?)"', sh("ioreg -rd1 -c IOPlatformExpertDevice")).group(1)
enc = b"00" + base64.b64encode(b"\x01" + bytes(SecretBox(uuid.encode()[:32].ljust(32, b"\0")).encrypt(SECRET)))
info = json.dumps(dict(name="e2e", secret=list(enc), digits=6, created_at=int(time.time() * 1000)))
G = [f"e2e-Throwaway-{i}" for i in (11, 12)]
log("== G", console(), servers()); time.sleep(4)
change(f"--password {G[0]}", "RustDesk.toml", "password"); change(f"--option 2fa '{info}'", "RustDesk2.toml", "2fa")
old = [p for u, p in servers() if u == 0]; sh(f"sudo kill -9 {old[0]}"); t = time.time()
while not any(o and o[0] == 0 and o[1] not in old for _, o in regs(t)) and time.time() - t < 60: time.sleep(0.2)
client.TOTP = totp
user_server(signal.SIGSTOP)
r, _ = login(0, G[0]); expect("G, 2FA, password from before root's server started", r, r == "accepted as root after 2FA")
user_server(signal.SIGCONT); time.sleep(4)
log("change:", change(f"--password {G[1]}", "RustDesk.toml", "password")); user_server(signal.SIGSTOP)
r, _ = login(0, G[1]); expect("G, 2FA, new password", r, r == "accepted as root after 2FA", True)
r, _ = login(0, G[0]); expect("G, 2FA, old password", r, r.startswith("rejected"), True)
user_server(signal.SIGCONT); time.sleep(4)
# H. the password is cleared
log("== H:", change("--password ''", "RustDesk.toml", "password")); user_server(signal.SIGSTOP)
for n, pw in (("last password", G[1]), ("password root's server had loaded", G[0])):
    r, _ = login(0, pw); expect(f"H, password cleared: {n}", r, r.startswith("rejected"), True)
user_server(signal.SIGCONT); time.sleep(2)
# 9. not installed: never held back
hold.clear()
sh(f"launchctl bootout gui/{UID}/com.carriez.RustDesk_server")
sh("mkdir -p /tmp/portable && cp -R /Applications/RustDesk.app /tmp/portable/")
if CONSOLE_FIX:
    for u, p in servers(): sh(f"sudo kill -STOP {p}")
chown(502); t = time.time()
port = subprocess.Popen(["/tmp/portable/RustDesk.app/Contents/MacOS/RustDesk", "--server"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(45)
who = Counter(o for _, o in regs(t)); mine = (UID, port.pid) in who
log("portable --server while uid 502 has the console:", dict(who), "registers" if mine else "DOES NOT REGISTER")
if not mine: failures.append("portable")
port.kill(); chown(UID)

out = ["", f"### {BUILD}", "| step | registrations by uid | new logins reached | only the console's server | held connections |", "|---|---|---|---|---|"]
for x in results: out.append(f"| {x['phase']} | {x['registers_by_uid']} | {x['logins_reached']} | {'yes' if x['only_expected'] else '**no**'} | {x['held']} |")
out += ["", "| password step | result | as wanted |", "|---|---|---|"] + [f"| {a} | {b} | {c} |" for a, b, c in pwsteps]
out += ["", f"one login per second for 60 s, user at the console: `{dict(Counter(each))}`"]
out += ["", f"hand-over: `{json.dumps(flips)}`", "", f"portable registers: {mine}", "", f"failures: {failures}"]
print("\n".join(out)); open(os.environ.get("GITHUB_STEP_SUMMARY", "/dev/null"), "a").write("\n".join(out))
competing = [x for x in results if x["phase"].startswith("user has the console") and not x["only_expected"]]
sys.stdout.flush()
stale = [x for x in pwsteps if x[2] == "**no**"]
if not CONSOLE_FIX and not competing: failures.append("competition not reproduced")
if not REFRESH_FIX and not stale: failures.append("stale password not reproduced")
print("failures:", failures, flush=True)
os._exit(1 if failures else 0)
