"""The way out through the system's proxy: python -m unittest. Everything stays inside this computer."""
import json
import os
import socket
import tempfile
import threading
import unittest
from unittest import mock

import peerbell
import peerbell_core as mc


def server(serve):
    s = socket.create_server(("127.0.0.1", 0))

    def run():
        while True:
            try:
                a, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(a,), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    return s


class Proxy(unittest.TestCase):
    def setUp(self):
        self.asked = []
        self.listener = server(self.proxy)
        self.addCleanup(self.listener.close)

    def proxy(self, a):
        """Lets out to 1.1.1.1 alone and says back what it is told."""
        said = b""
        while b"\r\n\r\n" not in said:
            said += a.recv(1)
        self.asked.append(said.split(b"\r\n")[0].decode())
        if b"1.1.1.1" not in said:
            a.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        else:
            a.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            while d := a.recv(100):
                a.sendall(d)
        a.close()

    def test_the_ways(self):
        real, p = socket.create_connection, self.listener.getsockname()

        def out(to, *a, **k):  # this computer lets nothing out past itself
            if to[0] != "127.0.0.1":
                raise PermissionError(13, "not let out")
            return real(to, *a, **k)

        names = {"far.example": ["1.1.1.1"], "other.example": ["8.8.8.8"], "inside.example": ["1.1.1.1", "10.0.0.1"], "here.example": ["127.0.0.1"]}

        asked = socket.getaddrinfo

        def ask(host, *a, **k):
            return [(0, 0, 0, "", (x, 0)) for x in names[host]] if host in names else asked(host, *a, **k)

        with mock.patch("socket.create_connection", out), mock.patch("socket.getaddrinfo", ask):
            with mock.patch("peerbell.proxy", lambda: None), self.assertRaises(PermissionError):
                peerbell.connect("far.example", 4242, 3)
            with mock.patch("peerbell.proxy", lambda: p):
                s, ip, by = peerbell.connect("far.example", 4242, 3)
                s.sendall(b"hello")
                self.assertEqual((s.recv(100), ip, by), (b"hello", "1.1.1.1", p))
                s.close()
                self.assertEqual(self.asked, ["CONNECT 1.1.1.1:4242 HTTP/1.1"])  # the address looked at, not the name again
                for name in ("inside.example", "here.example"):  # a name that leads into a private network
                    with self.assertRaisesRegex(OSError, "private"):
                        peerbell.connect(name, p[1], 3)
                self.assertEqual(len(self.asked), 1)
                with self.assertRaises(OSError):
                    peerbell.connect("other.example", 1, 3)
                s, _, by = peerbell.connect(*p, 3, True)  # the owner's own server; what is reached straight does not go to the proxy
                s.close()
                self.assertIsNone(by)
            d = peerbell.door(p, "1.1.1.1", 4242)
            for said in (b"one", b"two"):  # and again after the connection has ended
                with real(d.getsockname(), 3) as s:
                    s.settimeout(5)
                    s.sendall(said)
                    self.assertEqual(s.recv(100), said)
                    s.shutdown(socket.SHUT_WR)
                    self.assertEqual(s.recv(100), b"")
            d.close()

    def test_closed_from_the_start(self):
        with tempfile.TemporaryDirectory() as home:
            with self.assertRaises(mc.Error):
                peerbell.init(home, "A", "", [], "codes", ["not a code"], False)
            self.assertFalse(os.path.exists(os.path.join(home, "settings.json")))
            peerbell.init(home, "A", "", [], "codes", ["abcd-efgh", "AB" * 64], False)
            with open(os.path.join(home, "settings.json"), encoding="utf-8") as f:
                s = json.load(f)
        self.assertEqual((s["direct"], s["first"]), (False, {"mode": "codes", "allow": ["ABCD-EFGH", "ab" * 64]}))

    def announces(self, up, seconds):
        """When the program announces itself; up(second) - the servers that work then. The clock is the test's own."""
        n, clock, said = peerbell.Network.__new__(peerbell.Network), [1e9], []

        class Stopped:
            def wait(self, s):
                clock[0] += s
                return clock[0] > 1e9 + seconds

        def announce():
            n.announced = clock[0]
            said.append(int(clock[0] - 1e9))

        n.home, n.stopped, n.ai, n.ai_wanted, n.ai_since, n.announced = "", Stopped(), 3, 3, 0, 0
        n.card, n.servers, n.announce = lambda: b"card", lambda: up(clock[0] - 1e9), announce
        with mock.patch("peerbell.time.time", lambda: clock[0]):
            n.announcing()
        return said

    def test_a_connection_that_breaks_does_not_make_it_shout(self):
        said = self.announces(lambda s: ["a"] if s % 6 < 4 else [], 1700)
        self.assertLessEqual(len(said), 8, said)
        self.assertTrue(all(b - a >= 2 * c for a, b, c in zip(said[1:], said[2:], [10, 20, 40, 80, 160, 320])), said)
        # servers that stay: each new one is told of, then every half an hour
        said = self.announces(lambda s: ["a", "b"] if s > 60 else ["a"], 4000)
        self.assertEqual(len(said), 4, said)
        self.assertLess(said[1], 65)

    def test_the_systems_setting(self):
        for said, want in (({"https": "http://127.0.0.1:10809"}, ("127.0.0.1", 10809)), ({"http": "http://p.example"}, ("p.example", 80)),
                           ({}, None), ({"https": "http://x:port"}, None)):
            for system in ("getproxies_registry", "getproxies_macosx_sysconf"):
                with mock.patch("urllib.request.getproxies_environment", lambda: {"no": "localhost"}), \
                        mock.patch("urllib.request.getproxies_registry", dict, create=True), \
                        mock.patch("urllib.request.getproxies_macosx_sysconf", dict, create=True), \
                        mock.patch("urllib.request." + system, lambda: said, create=True):
                    self.assertEqual(peerbell.proxy(), want)


if __name__ == "__main__":
    unittest.main()
