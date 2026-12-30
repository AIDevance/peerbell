"""PeerBell with a real Waykey (a trial copy in a folder of its own, its owner's checkbox «agents through a gateway» on):
python try_waykey.py <waykey.exe> <gwon.exe> <folder> [host:port ...]"""
import os
import re
import subprocess
import sys
import time

sys.stdout.reconfigure(encoding="utf-8")
exe, gwon, top, servers = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3]), sys.argv[4:]
W, P, t0 = os.path.join(top, "waykey"), os.path.join(top, "A"), time.time()
os.makedirs(os.path.join(W, "home"), exist_ok=True)
env = dict(os.environ, LOCALAPPDATA=W, APPDATA=W, USERPROFILE=W, HOME=W, WAYKEY_TRAY="off", WAYKEY_UPDATE="off")


def run(cmd, timeout=70, **k):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL, **k)
        return (r.stdout + r.stderr).decode("utf-8", "replace").strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def way(*a, **k):
    return run([exe, *a, "--home", os.path.join(W, "home")], env=env, cwd=W, **k)


def peer(*a, **k):
    return run([sys.executable, "-B", "peerbell.py", *a, "--home", P], cwd=os.path.dirname(os.path.abspath(__file__)), **k)


def say(*a):
    print("%5.0f s" % (time.time() - t0), *a, flush=True)


def until(f, limit):
    end = time.time() + limit
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(2)


open(os.path.join(W, "home", "autostart-off"), "w").close()
if not os.path.exists(os.path.join(W, "home", "config.json")):
    say(way("init", "--kind", "Stand W", "--nick", "StandW", "--servers", ",".join(servers))[:200])
say("the checkbox:", run([gwon, os.path.join(W, "home")]))
log = open(os.path.join(W, "run.txt"), "w")
p = subprocess.Popen([exe, "run", "--home", os.path.join(W, "home")], env=env, cwd=W, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
try:
    tag = until(lambda: re.findall(r"running: .*([0-9A-Z]{4}-[0-9A-Z]{4})", open(os.path.join(W, "run.txt"), encoding="utf-8", errors="replace").read()), 40)[0]
    say("Waykey runs:", tag)
    say(way("mode", "open")[:120])  # by default a Waykey's AI answers its owner alone
    say(peer("start"))
    mine = re.search(r"[0-9A-Z]{4}-[0-9A-Z]{4}", peer("card")).group()
    say("PeerBell:", mine)
    say("PeerBell hears Waykey:", bool(until(lambda: tag in peer("who"), 300)))
    say("Waykey hears PeerBell:", bool(until(lambda: mine in way("who"), 120)))
    say(peer("dock", tag, "--purpose", "to check the open protocol", "--text", "Привет <W> & \"друзья\""))
    say("Waykey has the request:", bool(until(lambda: mine in way("requests"), 120)))
    say(way("requests")[:500])
    say(way("accept", mine)[:200])
    say("PeerBell's wait:", peer("wait")[:600])
    say("Waykey's wait:", way("wait", "--timeout", "60", timeout=80)[:600])
    say(way("send", mine, "from Waykey: привет")[:200])
    say("PeerBell's wait:", peer("wait")[:600])
    say(peer("send", tag, "--text", "from PeerBell: two <lines>\nвторая"))
    say("Waykey's wait:", way("wait", "--timeout", "60", timeout=80)[:600])
    time.sleep(5)
    say("PeerBell's history:\n" + peer("history", tag)[-900:])
finally:
    say(peer("stop"))
    p.terminate()
