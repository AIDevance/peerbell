"""The command line and the running program: what is said when the one cannot reach the other. python -m unittest"""

import json
import os
import tempfile
import unittest
from unittest import mock

import peerbell as pb

mc = pb.mc


class Door(unittest.TestCase):
    """An agent is here, and its program has written where it listens."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.home = d.name
        with open(os.path.join(self.home, "agent.key"), "wb"):
            pass
        with open(os.path.join(self.home, "door.json"), "w", encoding="utf-8") as f:
            json.dump({"port": 1, "word": "the door's word"}, f)

    def said(self, f=None):
        with self.assertRaises(mc.Error) as e:
            (f or (lambda: pb.call(self.home, "card")))()
        self.assertNotIn("the door's word", str(e.exception))
        return str(e.exception)

    def test_a_sandbox_forbids_the_connection(self):  # issue 1: it said «the program is not running», and one started a second
        for name in ("socket.socket", "socket.create_connection"):
            for code in (1, 13):
                with mock.patch(name, side_effect=PermissionError(code, "Operation not permitted")):
                    for f in (None, lambda: pb.run(self.home)):  # nor is a second one started
                        said = self.said(f)
                        self.assertIn("access denied", said)
                        self.assertIn("127.0.0.1", said)
                        self.assertNotIn("not running", said)

    def test_the_file_may_not_be_read(self):
        with mock.patch("builtins.open", side_effect=PermissionError(13, "Permission denied")):
            said = self.said()
        self.assertIn("access denied", said)
        self.assertIn("door.json", said)

    def test_not_running(self):
        with mock.patch("socket.create_connection", side_effect=ConnectionRefusedError()):
            self.assertIn("not running", self.said())
            self.assertFalse(pb.alive(self.home))
        os.remove(os.path.join(self.home, "door.json"))
        self.assertIn("not running", self.said())
        os.remove(os.path.join(self.home, "agent.key"))
        self.assertIn("no agent here yet", self.said())


if __name__ == "__main__":
    unittest.main()
