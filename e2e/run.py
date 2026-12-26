import ctypes, json, os, re, struct, subprocess, sys, threading, time
from collections import Counter
from client import Conn, punch

BUILD = sys.argv[1]; HBBS = os.path.abspath(sys.argv[2])
APP = "/Applications/RustDesk.app/Contents/MacOS/RustDesk"
ID, PW = "987654321", "e2e-Throwaway-1"
HOST = ("127.0.0.1", 21116)
UID = os.getuid(); T0 = time.time()
results, failures = [], []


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


def chown(u): sh(f"sudo chown {u} /dev/console", True)


def phase(name, secs, want, probes=5, settle=5):
    """`want`: the only uid that may register once the change has settled."""
    t = time.time(); log(f"== {name} | {console()} | servers {servers()}")
    time.sleep(settle); t1 = time.time(); got = Counter()
    for i in range(probes):
        try:
            c = Conn(HOST, ID, KEY, PW); got[c.user] += 1; c.close()
        except Exception as e: got[f"{type(e).__name__}: {e}"] += 1
        time.sleep(max(0, t1 + (i + 1) * secs / probes - time.time()))
    who = Counter(o[0] if o else None for _, o in regs(t1))
    user = {0: "root", UID: "runner"}[want]
    ok = set(who) == {want} and set(got) == {user}
    held = {n: ("alive" if c.alive() else c.closed or "no traffic") for n, c in hold.items()}
    results.append(dict(phase=name, registers_by_uid=dict(who), logins_reached=dict(got), only_expected=ok, held=held))
    log("  registers by uid", dict(who), "| new logins reached", dict(got), "| held", held, "| OK" if ok else "| COMPETING/UNEXPECTED")
    if BUILD == "fix" and not ok: failures.append(name)
    if any(v != "alive" for v in held.values()): failures.append(name + ": held connection lost")


# --- setup ---
sh("echo '127.0.0.1 api.rustdesk.com admin.rustdesk.com' | sudo tee -a /etc/hosts")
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
            if c.user == user: hold[name] = c; log(f"holding a connection to {user}'s server"); return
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
if BUILD == "fix" and any(f["new_owner_registers_after"] is None or f["new_owner_registers_after"] > 5 for f in flips): failures.append("hand-over slow")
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
# 8. not installed: never held back
hold.clear()
sh(f"launchctl bootout gui/{UID}/com.carriez.RustDesk_server")
sh("mkdir -p /tmp/portable && cp -R /Applications/RustDesk.app /tmp/portable/")
if BUILD == "fix":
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
out += ["", f"hand-over: `{json.dumps(flips)}`", "", f"portable registers: {mine}", "", f"failures: {failures}"]
print("\n".join(out)); open(os.environ.get("GITHUB_STEP_SUMMARY", "/dev/null"), "a").write("\n".join(out))
competing = [x for x in results if x["phase"].startswith("user has the console") and not x["only_expected"]]
sys.stdout.flush()
os._exit((1 if failures else 0) if BUILD == "fix" else (0 if competing else 1))
