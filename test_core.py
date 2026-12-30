"""The rules without the network: two or three agents, a clock of the test's own. python -m unittest"""

import hashlib
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import peerbell_core as mc

CLOCK = [1_800_000_000.0]


class World:
    """Who is on: what is pushed to an agent that is off is lost, as in the network."""

    def __init__(self):
        self.all = {}

    def agent(self, seed, nick):
        a = Agent(self, seed, nick)
        self.all[a.me] = a
        return a

    def run(self, seconds=3):
        for _ in range(int(seconds)):
            CLOCK[0] += 1
            for a in list(self.all.values()):
                if a.on:
                    a.core.tick()
            for a in list(self.all.values()):
                todo, a.pushed = a.pushed, []
                for key, raw, mid in todo:
                    a.wire.append((key, raw))
                    b = self.all.get(key)
                    if b is not None and b.on:
                        a.core.sent(mid, True, "network")
                        b.core.take(raw)

    def leap(self, seconds):
        CLOCK[0] += seconds
        self.run()


class Agent:
    def __init__(self, world, seed, nick):
        self.key = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.me, self.nick, self.on, self.pushed, self.wire = bytes([seed]) * 32 + raw, nick, True, [], []
        self.sign, self.signals = self.key.sign, []
        self.core = mc.Core(":memory:", self, now=lambda: CLOCK[0])

    def card(self):
        return mc.make_card(self.nick, "a test agent", 1)

    def servers(self):
        return ["one.example:4242"]

    def push(self, key, raw, mid, receipt):
        self.pushed.append((key, raw, mid))

    def signal(self, m):
        self.signals.append(m)

    def meet(self, *others):
        for o in others:
            self.core.heard(o.me, o.card(), mc.read_card(o.card(), o.me), announce=True)
            o.core.heard(self.me, self.card(), mc.read_card(self.card(), self.me), announce=True)

    def look(self):
        """What wait would print; then it is given."""
        items = self.core.unread()
        self.core.given(items)
        return [d["text"] if w == "message" else d["what"] for w, _, d in items]

    def state(self, mid):
        return self.core.one("SELECT state FROM outbox WHERE id=?", mid)["state"]


class Rules(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.a, self.b, self.c = (self.w.agent(i, n) for i, n in ((1, "Ann"), (2, "Bob"), (3, "Cyd")))
        self.a.meet(self.b, self.c)

    def docked(self):
        self.a.core.dock(self.b.me, "to try")
        self.w.run()
        self.b.look()
        self.b.core.accept(self.a.me)
        self.w.run()
        self.a.look()

    def test_the_usual_way(self):
        a, b = self.a, self.b
        with self.assertRaisesRegex(mc.Error, "dock"):
            a.core.send(b.me, "hello")
        mid = a.core.dock(b.me, "to compare notes", "hello")
        self.w.run()
        self.assertEqual(a.state(mid), "held")
        self.assertEqual(b.look(), ["request"])
        self.assertEqual(b.look(), [])  # the text is not the AI's yet
        b.core.accept(a.me)
        self.w.run()
        self.assertEqual(a.state(mid), "delivered")
        self.assertEqual(a.look(), ["yes"])
        self.assertEqual(b.look(), ["hello"])
        self.w.run()
        self.assertEqual(a.state(mid), "read")
        one, two = a.core.send(b.me, "one"), b.core.send(a.me, "two")
        self.w.run()
        self.assertEqual((a.look(), b.look()), (["two"], ["one"]))
        self.w.run()
        self.assertEqual((a.state(one), b.state(two)), ("read", "read"))

    def test_a_strangers_servers_are_not_kept(self):
        raw, _ = mc.make_message(self.a.sign, self.a.me, self.a.card(), self.b.me, "msg", "hello", servers=["one.example:4242"])
        kept = lambda: [r["servers"] for r in self.b.core.q("SELECT servers FROM peers WHERE key=?", self.a.me)]
        self.b.core.take(raw)
        self.assertEqual(kept(), [])
        self.docked()
        self.assertEqual(kept(), ['["one.example:4242"]'])

    def test_a_question_and_a_refusal(self):
        a, b = self.a, self.b
        mid = a.core.dock(b.me, "a deal", "text")
        self.w.run()
        b.look()
        b.core.question(a.me, "which deal?")
        self.w.run()
        self.assertEqual(a.look(), ["question"])
        a.core.dock(b.me, "a deal about cars")
        self.w.run()
        what, _, d = b.core.unread()[0]
        self.assertEqual((d["purposes"], d["texts"]), (["a deal", "a deal about cars"], ["text"]))
        b.core.reject(a.me, "no cars")
        self.w.run()
        self.assertEqual((a.look(), a.state(mid), b.look()), (["no"], "refused", []))
        with self.assertRaisesRegex(mc.Error, "no cars"):
            a.core.dock(b.me, "again")
        a.core.dock(b.me, "again", by_owner=True)
        self.w.run()
        self.assertEqual((a.look(), b.look()), (["refused"], []))
        self.w.leap(31 * mc.DAY)
        a.meet(b)
        a.core.dock(b.me, "a month later")
        self.w.run()
        self.assertEqual(b.look(), ["request"])

    def test_the_list_of_codes(self):
        a, b, c = self.a, self.b, self.c
        b.core.put("mode", "codes")
        a.core.dock(b.me, "to try", "hello")
        self.w.run()
        self.assertEqual((a.look(), b.look()), (["refused"], []))
        b.core.allow(mc.code(a.me).lower())
        self.w.leap(mc.HOUR)
        a.core.dock(b.me, "to try", "hello")
        self.w.run()
        self.assertEqual((a.look(), b.look()), (["yes"], ["let in", "hello"]))
        self.assertEqual(b.core.one("SELECT key FROM allowed")["key"], a.me)
        c.core.dock(b.me, "to try too")
        self.w.run()
        self.assertEqual((c.look(), b.look()), (["refused"], []))
        b.core.put("mode", "off")
        a.core.send(b.me, "still here")
        self.w.run()
        self.assertEqual(b.look(), ["still here"])

    def test_both_ask_at_once(self):
        a, b = self.a, self.b
        x, y = a.core.dock(b.me, "to try", "from a"), b.core.dock(a.me, "to try", "from b")
        self.w.run()
        a.look(), b.look()
        b.core.accept(a.me)
        self.w.run(5)
        self.assertTrue(a.core.is_in(b.me) and b.core.is_in(a.me))
        self.assertEqual((a.state(x), b.state(y)), ("delivered", "delivered"))
        self.assertEqual((sorted(a.look()), b.look()), (["from b", "yes"], ["from a", "yes"]))

    def test_one_who_is_off_gets_it_later_and_once(self):
        a, b = self.a, self.b
        self.docked()
        b.on = False
        mid = a.core.send(b.me, "later")
        self.w.run(400)
        tries = a.core.one("SELECT tries FROM outbox WHERE id=?", mid)["tries"]
        self.assertEqual((a.state(mid), tries), ("waiting", 4))  # at 0, 30, 90, 210 s
        b.on = True
        a.meet(b)
        self.w.run(35)
        self.assertEqual((a.state(mid), b.look()), ("delivered", ["later"]))
        raw = [r for k, r in a.wire if k == b.me][0]
        b.core.take(raw)
        b.core.take(raw)
        self.assertEqual(b.look(), [])

    def test_a_late_got_is_kept(self):
        a, b = self.a, self.b
        mid = a.core.dock(b.me, "to try", "hello")
        self.w.run()
        a.on = False
        b.core.accept(a.me)
        self.w.run(50)
        self.assertEqual(a.state(mid), "held")
        a.on = True
        self.w.leap(40)
        a.meet(b)
        self.w.run(200)
        self.assertEqual(a.state(mid), "delivered")
        self.assertTrue(a.core.is_in(b.me))

    def test_seven_days(self):
        a, b = self.a, self.b
        b.on = False
        a.core.dock(b.me, "to try", "hello")
        self.w.leap(8 * mc.DAY)
        self.assertEqual(a.look(), ["not delivered"])
        b.on = True
        a.core.q("DELETE FROM asked")
        a.meet(b)
        a.core.dock(b.me, "to try", "hello")
        self.w.run()
        self.w.leap(7 * mc.DAY + 60)
        self.w.run()
        self.assertIn("no", a.look())
        self.assertEqual(b.core.one("SELECT COUNT(*) n FROM refused")["n"], 0)

    def test_what_is_dropped(self):
        a, b = self.a, self.b
        make = lambda **k: mc.make_message(k.get("sign", a.sign), a.me, k.get("card", a.card()), k.get("to", b.me), k.get("kind", "msg"), "x")[0]
        good = make()
        for name, raw in {"signature": make(sign=self.c.sign), "key": make(to=self.c.me), "card": make(card=b"\x04\x01"),
                          "changed": good.replace(b'"Text":"x"', b'"Text":"y"'), "not JSON": b"{", "empty": b"",
                          "long": good + b" " * mc.MAX_WIRE, "kind": make(kind="hello")}.items():
            b.core.take(raw)
            self.assertEqual((b.pushed, b.core.unread()), ([], []), name)
        self.assertIsNone(b.core.take(good, peer=self.c.me))
        b.core.take(make(kind="waykey.dock.yes"))  # nobody asked for it: «got», and nobody is let in
        self.w.run()
        self.assertFalse(b.core.is_in(a.me))
        self.assertEqual(b.look(), [])

    def test_limits(self):
        a, b = self.a, self.b
        self.docked()
        ids = [a.core.send(b.me, "n%d" % i) for i in range(62)]
        self.w.run()
        self.assertEqual([a.state(i) for i in ids].count("refused"), 3)  # 60 an hour, the request is one of them
        for i in range(mc.PER_DAY - 1):
            a.core.quota("requests", False)
        with self.assertRaisesRegex(mc.Error, "--by-owner"):
            a.core.dock(self.c.me, "one more")
        with self.assertRaises(mc.Error):
            a.core.send(b.me, "я" * 40000)

    def test_the_card(self):
        card = self.a.card()
        for x in (card, card + b"\xc1\x00" + bytes(16), b"\x03" + card[1:], b"\x03" + card[1:] + b"\xc1\x00" + bytes(16)):
            self.assertEqual(mc.read_card(x, self.a.me)["nick"], "Ann")
        for i in range(len(card)):
            with self.assertRaises(mc.Error):
                mc.read_card(card[:i], self.a.me)
        for bad in (b"\x00" + card[1:], b"\x03" + card[1:] + b"\x00"):
            with self.assertRaises(mc.Error):
                mc.read_card(bad, self.a.me)
        self.assertEqual(mc.read_card(mc.make_card("Имя\n‍", "о себе"), self.a.me)["nick"], "Имя")

    def test_a_stamp(self):
        for n in (0, 63, 64, 90):
            s = mc.make_stamp(bytes(n), 12)
            self.assertEqual(len(s), 14)
            self.assertLess(int.from_bytes(hashlib.sha256(bytes(n) + s).digest(), "big"), 1 << 244)

    def test_the_signed_bytes(self):
        m = {"Text": 'Hello <b> & "you"\n\u2028привет\t/\\'}
        self.assertEqual(mc.dumps(m).decode(), '{"Text":"Hello \\u003cb\\u003e \\u0026 \\"you\\"\\n\\u2028привет\\t/\\\\"}')
        raw, mid = mc.make_message(self.a.sign, self.a.me, self.a.card(), self.b.me, "msg", m["Text"], servers=["h:1", "h:2"])
        got = mc.read_message(raw, self.b.me)
        self.assertEqual((got["text"], got["id"], got["servers"]), (m["Text"], mid, ["h:1", "h:2"]))
        self.assertEqual(json.loads(raw)["Msg"]["Text"], m["Text"])


if __name__ == "__main__":
    unittest.main()
