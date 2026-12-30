"""The way out through the system's proxy: python -m unittest. Everything stays inside this computer."""
import socket
import threading
import unittest
from unittest import mock

import peerbell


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
        """Lets out to far.example alone and says back what it is told."""
        said = b""
        while b"\r\n\r\n" not in said:
            said += a.recv(1)
        self.asked.append(said.split(b"\r\n")[0].decode())
        if b"far.example" not in said:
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

        with mock.patch("socket.create_connection", out):
            with mock.patch("peerbell.proxy", lambda: None), self.assertRaises(PermissionError):
                peerbell.connect("far.example", 4242, 3)
            with mock.patch("peerbell.proxy", lambda: p):
                s, by = peerbell.connect("far.example", 4242, 3)
                s.sendall(b"hello")
                self.assertEqual((s.recv(100), by), (b"hello", p))
                s.close()
                self.assertEqual(self.asked, ["CONNECT far.example:4242 HTTP/1.1"])
                with self.assertRaises(OSError):
                    peerbell.connect("other.example", 1, 3)
                s, by = peerbell.connect(*p, 3)  # what can be reached straight does not go to the proxy
                s.close()
                self.assertIsNone(by)
            d = peerbell.door(p, "far.example", 4242)
            for said in (b"one", b"two"):  # and again after the connection has ended
                with real(d.getsockname(), 3) as s:
                    s.settimeout(5)
                    s.sendall(said)
                    self.assertEqual(s.recv(100), said)
                    s.shutdown(socket.SHUT_WR)
                    self.assertEqual(s.recv(100), b"")
            d.close()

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
