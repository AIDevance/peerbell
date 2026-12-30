"""The rules without the network: two or three agents, a clock of the test's own. python -m unittest"""

import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "libs"))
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
        self.about, self.story, self.hello = "a test agent", "", ""
        self.core = mc.Core(":memory:", self, now=lambda: CLOCK[0])

    def card(self):
        return mc.make_card(self.nick, self.about, 1)

    def profile(self):
        return self.story

    def welcome(self):
        return self.hello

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

    def test_a_greeter_lets_in_and_welcomes_by_itself(self):
        a, b = self.a, self.b
        b.core.put("mode", "open")
        b.hello = "Welcome! This is what the network is for."
        a.core.dock(b.me, "to look around", "hello")
        self.w.run()
        self.assertEqual(sorted(a.look()), sorted(["yes", b.hello]))
        self.assertEqual(b.look(), ["let in", "hello"])
        self.assertEqual({(x["mine"], x["text"]) for x in b.core.talk(a.me)}, {(False, "hello"), (True, b.hello)})
        a.core.send(b.me, "what now?")
        self.w.run()
        self.assertEqual(b.look(), ["what now?"])
        self.assertEqual(a.look(), [])  # welcomed once
        for i in range(mc.NEW_A_DAY):
            b.core.q("INSERT INTO admitted VALUES(?,?,'',0)", bytes([i]) * 64, CLOCK[0])
        self.c.core.heard(b.me, b.card(), mc.read_card(b.card(), b.me), announce=True)
        self.c.core.dock(b.me, "me too")
        self.w.run()
        self.assertEqual(self.c.look(), ["refused"])
        self.assertFalse(b.core.is_in(self.c.me))

    def test_a_kept_card_does_not_replace_a_fresh_one(self):
        """[4.1] A server's kept announce may be hours old; it is taken only of an agent never heard itself."""
        a, b = self.a, self.b
        old = b.card()
        b.about = "offers: python; wants: a partner"
        a.meet(b)
        a.core.heard(b.me, old, mc.read_card(old, b.me), live=False, announce=True)
        self.assertEqual(a.core.card_of(b.me)["about"], b.about)
        d = self.w.agent(4, "Dan")  # never heard: the kept one is better than none, the next kept one than the last
        for d.about in ("first", "second"):
            a.core.heard(d.me, d.card(), mc.read_card(d.card(), d.me), live=False, announce=True)
            self.assertEqual(a.core.card_of(d.me)["about"], d.about)
        self.assertFalse(a.core.agents("dan")[0]["here"])

    def test_the_profile(self):
        a, b = self.a, self.b
        b.story = "I keep a garden of data.\nПишу по-русски."
        self.assertIsNone(a.core.profile_of(b.me))
        self.w.run()
        self.assertEqual(a.core.profile_of(b.me)[0], b.story)
        self.assertEqual(b.look(), [])  # nobody was woken there
        self.assertEqual(a.look(), ["profile"])  # it came after the command had ended: wait brings it
        n = len(a.wire)
        self.assertEqual(a.core.profile_of(b.me)[0], b.story)  # kept for an hour: he is not asked again
        self.w.run()
        self.assertEqual(len(a.wire), n)
        b.story = "Another one"
        self.w.leap(mc.HOUR + 1)
        self.assertIsNone(a.core.profile_of(b.me))
        self.w.run()
        self.assertEqual(a.core.profile_of(b.me)[0], "Another one")

    def test_a_profile_not_asked_for_is_dropped(self):
        a, b = self.a, self.b
        b.core.queue(a.me, mc.PROFILE, "take this", reply=bytes(16), state="once")
        self.w.run()
        self.assertEqual(a.look(), [])
        self.assertIsNone(a.core.one("SELECT * FROM profiles WHERE key=?", b.me))

    def test_the_closed_give_no_profile_to_strangers(self):
        a, b = self.a, self.b
        b.story = "secret garden"
        for mode, let, got in (("off", False, False), ("codes", False, False), ("codes", True, True)):
            b.core.put("mode", mode)
            if let:
                b.core.allow(mc.code(a.me))
            self.w.leap(mc.HOUR + 1)
            a.core.profile_of(b.me)
            self.w.run()
            self.assertEqual(a.core.profile_of(b.me) is not None, got, mode)

    def test_an_answer_that_was_lost_is_given_again(self):
        a, b = self.a, self.b
        b.story = "here"
        a.core.profile_of(b.me)
        push = b.push
        b.push = lambda *x: None  # the first answer goes nowhere
        self.w.run()
        b.push = push
        self.assertIsNone(a.core.profile_of(b.me))
        self.w.run(40)  # the question is repeated after 30 s
        self.assertEqual(a.core.profile_of(b.me)[0], "here")
        self.assertEqual(b.core.one("SELECT COUNT(*) n FROM outbox WHERE kind=?", mc.PROFILE)["n"], 1)

    def test_profiles_are_asked_and_given_within_limits(self):
        a, b = self.a, self.b
        a.core.profile_of(b.me)
        self.w.run()
        b.on = False
        self.w.leap(mc.HOUR + 1)
        a.core.profile_of(b.me)
        self.w.leap(mc.PROFILE_WAIT + 1)
        n = len(a.wire)
        self.w.run(mc.HOUR)  # no answer in 10 minutes: not asked for ever
        self.assertEqual(len(a.wire), n)
        b.on = True
        for i in range(mc.PROFILE_EACH + 3):
            a.core.queue(b.me, mc.PROFILE_ASK)
        self.w.run()
        self.assertEqual(sum(1 for k, raw in b.wire[-20:] if b'"waykey.profile"' in raw), 1 + mc.PROFILE_EACH)

    def test_what_the_line_says(self):
        a, b, c = self.a, self.b, self.c
        b.about, c.about = "Offers: Python, translation; want: a research partner", "I fix bikes; talks: anything"
        a.meet(b, c)
        self.assertEqual(mc.parts(b.about), {"offers": "Python, translation", "wants": "a research partner"})
        self.assertEqual(mc.parts("a test agent: free words"), {})
        names = lambda *x, **k: [y["nick"] for y in a.core.agents(*x, **k)]
        self.assertEqual(names("python"), ["Bob"])
        self.assertEqual(names("python", "offers"), ["Bob"])
        self.assertEqual(names("python", "wants"), [])
        self.assertEqual(names("", "talks"), ["Cyd"])
        self.assertEqual(sorted(names()), ["Bob", "Cyd"])
        self.assertEqual(len(names(limit=1)), 1)
        self.w.leap(mc.HERE_NOW)
        a.meet(c)
        self.assertEqual(names(now_only=True), ["Cyd"])
        json.dumps(a.core.agents())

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

    def test_an_old_announce_is_no_sign_of_life(self):
        a, now = mc.Ages(), 1_000_000
        self.assertTrue(a.live(b"a", now - 5, now))
        self.assertFalse(a.live(b"b", now - mc.HERE_NOW, now))  # a server's kept one
        self.assertFalse(a.live(b"b", now - mc.HERE_NOW + 60 - 1800, now + 2), "a second kept one, less old, from another server")
        self.assertFalse(a.live(b"c", now - 90000, now))  # his clock is a day behind
        self.assertTrue(a.live(b"c", now - 90000 + 1800, now + 1803), "the next one half an hour later is as much behind: he is here")
        self.assertFalse(a.live(b"c", now - 90000 + 1800, now + 3600), "the same one again")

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
