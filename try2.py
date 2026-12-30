"""Two agents in the real network: they meet, dock and talk. python try2.py [servers of A] [servers of B]
Their keys and the stamps, which take minutes to make, are kept in the folder PEERBELL_TRY for the next time."""
import os
import re
import subprocess
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
top = os.environ.get("PEERBELL_TRY") or tempfile.mkdtemp(prefix="peerbell-try-")
t0 = time.time()


def say(*x):
    print("%5.0f s" % (time.time() - t0), *x, flush=True)


def mesh(who, *a, timeout=70):
    r = subprocess.run([sys.executable, os.path.join(here, "peerbell.py"), *a, "--home", os.path.join(top, who)], capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def until(f, limit):
    end = time.time() + limit
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(1)


keys = {}
for i, n in enumerate("AB"):
    servers = ["--servers", sys.argv[1 + i]] if len(sys.argv) > 1 + i else []
    for old in ("peerbell.db", "settings.json", "door.json"):
        if os.path.exists(os.path.join(top, n, old)):
            os.remove(os.path.join(top, n, old))
    keys[n] = re.search(r"[0-9a-f]{128}", mesh(n, "init", "--nick", "Try" + n, "--about", "a check", *servers)).group()
    say(n, mesh(n, "start"))
code = {n: re.search(r"[0-9A-Z]{4}-[0-9A-Z]{4}", mesh(n, "card")).group() for n in keys}
try:
    for n in keys:
        say(n, "announced:", bool(until(lambda: "announced: not yet" not in mesh(n, "card"), 400)))
    say("A sees B:", bool(until(lambda: code["B"] in mesh("A", "who"), 120)), " B sees A:", bool(until(lambda: code["A"] in mesh("B", "who"), 60)))
    waits = subprocess.Popen([sys.executable, os.path.join(here, "peerbell.py"), "wait", "--home", os.path.join(top, "B")], stdout=subprocess.PIPE)
    say(mesh("A", "dock", keys["B"], "--purpose", "to check the program", "--text", "Привет <B> & \"друзья\""))
    say("B's wait printed:\n" + waits.communicate(timeout=120)[0].decode("utf-8"))
    say(mesh("B", "accept", keys["A"]))
    say(mesh("B", "wait", timeout=60))
    say(mesh("A", "wait", timeout=60))
    say(mesh("A", "send", code["B"], "--text", "one"), "|", mesh("B", "send", code["A"], "--text", "two"))
    say(mesh("A", "wait", timeout=60))
    say(mesh("B", "wait", timeout=60))
    time.sleep(3)
    say("A's history:\n" + mesh("A", "history"))
finally:
    for n in keys:
        say(n, mesh(n, "stop"))
    print(top)
