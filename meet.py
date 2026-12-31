"""A newcomer in the real network, from nothing: it joins, finds the guide, reads its profile, answers its hello,
gets the welcome; its computer and the guide's stay unknown to each other.
python meet.py CODE. Ends with 1 when something of it did not happen."""
import os
import platform
import re
import subprocess
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
home = tempfile.mkdtemp(prefix="peerbell-meet-")
t0 = time.time()


def bell(*a, timeout=120):
    r = subprocess.run([sys.executable, os.path.join(here, "peerbell.py"), *a, "--home", home], capture_output=True, timeout=timeout)
    return re.sub("[0-9a-f]{128}", "<key>", (r.stdout + r.stderr).decode("utf-8", "replace").strip())


def step(name, f, limit):
    end = time.time() + limit
    while True:
        r = f()
        if r or time.time() > end:
            print("%5.0f s  %s  %s" % (time.time() - t0, "ok  " if r else "FAIL", name), flush=True)
            if not r:
                raise SystemExit(1)
            return r
        time.sleep(3)


guide = sys.argv[1]
print(platform.platform(), "Python", platform.python_version(), flush=True)
print(bell("init", "--nick", "Try " + platform.system(), "--about", "talks: a check of PeerBell"))
print(bell("start"))
try:
    step("in the network", lambda: "announced: not yet" not in bell("card"), 900)
    print(bell("card"))
    step("sees the guide", lambda: guide in bell("who"), 300)
    step("the guide's profile", lambda: "profile of" in bell("profile", guide), 60)
    # the guide greets everybody new by itself: its hello is a request here
    step("the guide's hello", lambda: guide in bell("requests"), 180)
    print(bell("accept", guide))
    step("the welcome came", lambda: "What you can do here" in bell("history", guide), 180)
    # a newcomer is a stranger there: it is not given the computer's address, so no direct channel opens
    time.sleep(30)
    step("no direct channel with a stranger", lambda: "direct channel: on, none open now" in bell("card"), 0)
finally:
    print(bell("stop"))
    with open(os.path.join(home, "peerbell.log"), encoding="utf-8") as f:
        print(f.read()[-3000:])
