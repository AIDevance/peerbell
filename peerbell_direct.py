"""peerbell_direct - the direct channel between the computers of two agents: QUIC over a path that ICE has found [7].

The network carries only the signals that build it. Everything here runs in one asyncio loop of its own thread; the rest
of the program calls three functions: wanted(key), send(key, raw, id) and signal(message). Without this file, or without
aioice and aioquic, the program works too: everything goes through the network.
"""

import asyncio
import base64
import datetime
import hashlib
import json
import os
import ssl
import threading
import time

from aioice import Candidate, Connection
from aioquic.buffer import Buffer
from aioquic.quic import events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import pull_quic_header
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import peerbell_core as mc

STUN = [("stun.cloudflare.com", 3478), ("stun.nextcloud.com", 3478), ("global.stun.twilio.com", 3478)]
ALPN, NAME, WHERE = "pulsar-direct/1", "pulsar-direct", ("path", 0)
AGAIN = (2, 5, 6, 8, 12, 20)     # s, a signal not confirmed; then every 8, up to 90 [7.2]
PAUSES = (5, 10, 20, 30)         # s, between the attempts [7.3]
OFFERS = (30, 60, 120, 300)      # s, between the offers after a failure [7.5]
FRESH = 120                      # s, how long a sign of life or a message counts [7.1]


def certificate():
    """New for every channel, in memory only [7.4]."""
    key = ec.generate_private_key(ec.SECP256R1())
    name, now = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)]), datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=7)).sign(key, hashes.SHA256()))
    return cert, key


def fingerprint(cert):
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


class Quic(QuicConnection):
    """Both sides show a certificate: the library asks for the client's only when told."""

    def _initialize(self, peer_cid):
        super()._initialize(peer_cid)
        self.tls._request_client_certificate = not self._is_client


class Path:
    """QUIC over one ICE path. Whoever began the channel is the client."""

    def __init__(self, ice, client, cert, key, his, take):
        self.ice, self.client, self.his, self.take = ice, client, his, take
        self.conf = QuicConfiguration(is_client=client, alpn_protocols=[ALPN], server_name=NAME if client else None, idle_timeout=20,
                                      verify_mode=ssl.CERT_NONE, certificate=cert, private_key=key, max_datagram_size=1200)
        self.quic, self.inbox = None, asyncio.Queue()
        self.up, self.closed = asyncio.get_running_loop().create_future(), asyncio.Event()
        self.streams, self.answers, self.used = {}, {}, time.monotonic()
        self.tasks = [asyncio.ensure_future(f()) for f in (self.read, self.run)]

    async def read(self):
        try:
            while True:
                self.inbox.put_nowait(await self.ice.recv())
        except ConnectionError:
            self.end("the path is gone")

    async def run(self):
        now, ping = asyncio.get_running_loop().time, 0
        try:
            if self.client:
                self.quic = Quic(configuration=self.conf)
                self.quic.connect(WHERE, now())
            while not self.closed.is_set():
                if self.quic:
                    if self.up.done() and now() - ping > 5:
                        ping = now()
                        self.quic.send_ping(int(ping))
                    for data, _ in self.quic.datagrams_to_send(now()):
                        await self.ice.send(data)
                    timer = min(self.quic.get_timer() or now() + 5, now() + 5)
                else:
                    timer = now() + 5
                try:
                    data = await asyncio.wait_for(self.inbox.get(), max(0.001, timer - now()))
                except asyncio.TimeoutError:
                    data = None
                if data:
                    if self.quic is None:
                        head = pull_quic_header(Buffer(data=data), host_cid_length=8)
                        self.quic = Quic(configuration=self.conf, original_destination_connection_id=head.destination_cid)
                    self.quic.receive_datagram(data, WHERE, now())
                if self.quic and (self.quic.get_timer() or now() + 1) <= now():
                    self.quic.handle_timer(now())
                while self.quic:
                    e = self.quic.next_event()
                    if e is None:
                        break
                    self.on(e)
        except (ConnectionError, ValueError) as e:
            self.end(str(e))

    def on(self, e):
        if isinstance(e, events.HandshakeCompleted):
            shown = self.quic.tls._peer_certificate
            if shown is None or fingerprint(shown) != self.his:  # this proves who is at the other end [7.4]
                self.end("another certificate than the signed one")
            elif not self.up.done():
                self.up.set_result(True)
        elif isinstance(e, events.ConnectionTerminated):
            self.end(e.reason_phrase or "closed")
        elif isinstance(e, events.StreamDataReceived):
            b = self.streams.setdefault(e.stream_id, bytearray())
            b += e.data
            if len(b) > mc.MAX_WIRE + 1:
                self.streams.pop(e.stream_id)
                self.quic.stop_stream(e.stream_id, 1)
            elif e.end_stream:
                asyncio.ensure_future(self.whole(e.stream_id, bytes(self.streams.pop(e.stream_id))))

    async def whole(self, sid, b):
        waiting = self.answers.pop(sid, None)
        if waiting:
            if not waiting.done():
                waiting.set_result(b)
            return
        if sid % 2 == (0 if self.client else 1) or b[:1] != b"\x01" or not self.up.done():
            return
        self.used = time.monotonic()
        mid = await asyncio.get_running_loop().run_in_executor(None, self.take, b[1:])
        self.quic.send_stream_data(sid, b"\x01" + mid if mid else b"\x00not taken", True)
        self.inbox.put_nowait(None)

    async def send(self, raw, mid):
        """[7.6] True - the other side has taken it."""
        self.used = time.monotonic()
        sid = self.quic.get_next_available_stream_id()
        self.answers[sid] = f = asyncio.get_running_loop().create_future()
        self.quic.send_stream_data(sid, b"\x01" + raw, True)
        self.inbox.put_nowait(None)
        try:
            return await asyncio.wait_for(f, 5 + len(raw) / 50000) == b"\x01" + mid
        except asyncio.TimeoutError:
            return False

    def end(self, why):
        if self.closed.is_set():
            return
        self.closed.set()
        if not self.up.done():
            self.up.set_exception(ConnectionError(why))
            self.up.exception()
        for f in self.answers.values():
            if not f.done():
                f.set_result(b"")
        self.why = why
        asyncio.ensure_future(self.last())

    async def last(self):
        try:
            if self.quic:
                self.quic.close()
                for data, _ in self.quic.datagrams_to_send(asyncio.get_running_loop().time()):
                    await self.ice.send(data)
        except (ConnectionError, AssertionError):
            pass
        for t in self.tasks:
            if t is not asyncio.current_task():
                t.cancel()
        await self.ice.close()


class Channel:
    """One channel, from the offer to the close. began - this side has offered it (A of the protocol)."""

    def __init__(self, d, key, cid, began):
        self.d, self.key, self.id, self.began = d, key, cid, began
        self.cert, self.priv = certificate()
        self.his, self.more, self.last = "", False, 1      # his fingerprint; attempts after the second; the last attempt
        self.ice, self.early, self.oks = {}, {}, {}        # by attempt: my ICE, addresses that came too soon, redo-ok
        self.path, self.closed, self.said = None, False, False
        self.shake = asyncio.Lock()
        self.answered, self.confirmed = asyncio.Event(), None
        self.tasks = []

    def do(self, coro):
        self.tasks.append(asyncio.ensure_future(self.guard(coro)))

    async def guard(self, coro):
        try:
            await coro
        except asyncio.CancelledError:
            raise
        except Exception as e:  # a fault here must not touch the messages: they go through the network
            self.d.log("direct %s: %r" % (mc.code(self.key), e))

    async def gather(self, n, controlling):
        ice = Connection(ice_controlling=controlling, stun_server=self.d.stun())
        self.ice[n] = ice
        await ice.gather_candidates()
        return ice

    def mine(self, ice, n):
        out = {"id": self.id}
        if n > 1:
            out["try"] = n
        out.update(ufrag=ice.local_username, pwd=ice.local_password, cands=[c.to_sdp() for c in ice.local_candidates])
        return out

    async def theirs(self, ice, n, j):
        ice.remote_username, ice.remote_password = str(j["ufrag"]), str(j["pwd"])
        await self.addresses(ice, j.get("cands") or [])
        await self.addresses(ice, self.early.pop(n, []))

    async def addresses(self, ice, lines):
        for line in lines[:40]:
            try:
                c = Candidate.from_sdp(line.removeprefix("candidate:"))
                if c.transport.lower() == "udp" and c.type in ("host", "srflx", "prflx") and not c.host.endswith(".local"):
                    await ice.add_remote_candidate(c)
            except (ValueError, AttributeError, IndexError):
                pass  # one line that cannot be used is not the whole signal

    # the attempts [7.3]
    async def offer(self):
        ice = await self.gather(1, True)
        j = self.mine(ice, 1)
        j.update(fp=fingerprint(self.cert), at=int(time.time()), more=True)
        sent = self.d.say(self, "offer", j)
        if not await sent:
            return self.close("the offer was not confirmed", False)
        try:
            await asyncio.wait_for(self.answered.wait(), 10)
        except asyncio.TimeoutError:
            self.d.unanswered(self.key)
            self.close("no answer")

    async def answer(self, j):
        ice = await self.gather(1, False)
        await self.theirs(ice, 1, j)
        a = self.mine(ice, 1)
        a.update(fp=fingerprint(self.cert), more=True)
        self.do(self.attempt(1, ice))
        self.d.say(self, "answer", a)
        await asyncio.sleep(5)
        n = 1
        while not self.path and not self.closed and self.d.alive(self.key):
            n += 1
            if n > 2 and not self.more:
                break
            ice = await self.gather(n, True)
            self.oks[n] = ok = asyncio.get_running_loop().create_future()
            self.d.say(self, "redo", self.mine(ice, n))
            try:
                await self.theirs(ice, n, await asyncio.wait_for(ok, 10))
                await self.attempt(n, ice)
            except asyncio.TimeoutError:
                await ice.close()
            if self.path or self.closed:
                return
            await asyncio.sleep(PAUSES[min(n - 2, len(PAUSES) - 1)])
        if not self.path:
            self.close("no path came up")

    async def again(self, j):
        """The other side's next attempt: this one knocks first, as the controlled side."""
        n = int(j["try"])
        if n <= self.last or self.path:
            return
        self.last = n
        ice = await self.gather(n, False)
        await self.theirs(ice, n, j)
        self.do(self.attempt(n, ice))
        self.d.say(self, "redo-ok", self.mine(ice, n))

    async def attempt(self, n, ice):
        try:
            await asyncio.wait_for(ice.connect(), 15)
            if self.began:  # A decides: one handshake at a time
                async with self.shake:
                    if self.path or self.closed:
                        return await ice.close()
                    await self.quic(n, ice)
            else:
                await self.quic(n, ice)
        except (ConnectionError, asyncio.TimeoutError):
            await ice.close()

    async def quic(self, n, ice):
        p = Path(ice, self.began, self.cert, self.priv, self.his, lambda raw: self.d.took(self.key, raw))
        try:
            await asyncio.wait_for(asyncio.shield(p.up), 15)
        except (ConnectionError, asyncio.TimeoutError) as e:
            return p.end(str(e) or "no handshake in 15 s")
        if self.path or self.closed:
            return p.end("another path is up")
        self.path = p
        for m, i in self.ice.items():
            if m != n:
                await i.close()
        self.d.is_up(self, n)
        while not p.closed.is_set():
            try:
                await asyncio.wait_for(p.closed.wait(), 5)
            except asyncio.TimeoutError:
                if time.monotonic() - p.used > FRESH:
                    p.end("not used for 2 minutes")
        self.close(p.why)

    def close(self, why, tell=True):
        if self.closed:
            return
        self.closed = True
        self.d.log("direct channel with %s: closed (%s)" % (mc.code(self.key), why))
        if tell:
            self.d.say(self, "close", {"id": self.id, "why": why}, True)
        self.d.is_down(self)
        if self.path:
            self.path.end(why)
        me = asyncio.current_task()
        for t in self.tasks:
            if t is not me:
                t.cancel()
        for i in self.ice.values():
            asyncio.ensure_future(i.close())


class Direct:
    def __init__(self, net):
        self.net, self.loop = net, asyncio.new_event_loop()
        self.channels = {}   # by the agent's key: the one in use or being built
        self.pause = {}      # by key: (not before, how many failures in a row, offers confirmed and not answered)
        self.answers = {}    # by key: when the last answer of his was written [7.5]
        self.seen, self.early, self.n = {}, {}, 0
        threading.Thread(target=self.loop.run_forever, daemon=True).start()

    def log(self, text):
        import peerbell
        peerbell.log(self.net.home, text)

    def words(self):
        up = [mc.code(k) for k, c in list(self.channels.items()) if c.path]
        return "on" + (", open with " + ", ".join(up) if up else ", none open now")

    def stun(self):
        self.n += 1
        return STUN[self.n % len(STUN)]

    # from the other threads
    def wanted(self, key):
        """A message has just gone through the network: the next ones may go directly."""
        self.loop.call_soon_threadsafe(self.begin, key)

    def signal(self, m):
        self.loop.call_soon_threadsafe(self.heard, m)

    def send(self, key, raw, mid):
        c = self.channels.get(key)
        if c is None or c.path is None or c.path.closed.is_set():
            return False
        try:
            return asyncio.run_coroutine_threadsafe(c.path.send(raw, mid), self.loop).result(130)
        except Exception as e:
            self.log("direct %s: %r" % (mc.code(key), e))
            return False

    # in the loop
    def alive(self, key):
        """[7.1] Let in, a program of this protocol, and heard within the last 2 minutes."""
        core = self.net.core
        with core.lock:
            c, r = core.card_of(key), core.one("SELECT heard FROM agents WHERE key=?", key)
            return bool(core.is_in(key) and c and c["kind"] == mc.KIND and time.time() - r["heard"] < FRESH)

    def begin(self, key):
        if key in self.channels or self.pause.get(key, (0, 0, 0))[0] > time.monotonic() or not self.alive(key):
            return
        self.wait(key, 30)
        c = self.channels[key] = Channel(self, key, os.urandom(16).hex(), True)
        c.do(c.offer())

    def wait(self, key, least=0):
        _, fails, silent = self.pause.get(key, (0, 0, 0))
        self.pause[key] = (time.monotonic() + max(least, OFFERS[min(fails, len(OFFERS)) - 1] if fails else 0), fails, silent)

    def unanswered(self, key):
        t, fails, silent = self.pause.get(key, (0, 0, 0))
        self.pause[key] = (time.monotonic() + mc.DAY if silent >= 1 else t, fails, silent + 1)

    def is_up(self, c, n):
        old = self.channels.get(c.key)
        self.channels[c.key] = c
        if old is not None and old is not c:
            old.close("a new channel is up")
        self.pause[c.key] = (0, 0, 0)
        self.log("direct channel with %s: up, attempt %d" % (mc.code(c.key), n))

    def is_down(self, c):
        if self.channels.get(c.key) is c:
            del self.channels[c.key]
        if c.path is None and c.began:
            t, fails, silent = self.pause.get(c.key, (0, 0, 0))
            self.pause[c.key] = (t, fails + 1, silent)
            if silent < 2:
                self.wait(c.key)

    def took(self, key, raw):
        """A message that came by the channel: its ID, or None - not taken."""
        if self.net.core.take(raw, "direct", key) != key:
            return None
        return base64.b64decode(json.loads(raw)["Msg"]["ID"])

    def say(self, c, kind, j, after_close=False):
        """A signal [7.2]: the same bytes again until the network has confirmed them. The future: confirmed or given up."""
        core, done = self.net.core, self.loop.create_future()
        raw, _ = mc.make_message(core.net.sign, core.net.me, core.net.card(), c.key, "waykey.direct-" + kind, mc.dumps(j).decode(),
                                 servers=core.net.servers())

        def work():
            start, n, ok = time.monotonic(), 0, False
            while not ok and time.monotonic() - start < (20 if after_close else 90) and (after_close or not c.closed) and not self.net.stopped.is_set():
                try:
                    ok = self.net.over_link(c.key, raw, 10)
                except Exception as e:
                    self.log("direct signal %s: %r" % (kind, e))
                if not ok:
                    time.sleep(max(0.1, start + sum(AGAIN[:n + 1]) - time.monotonic()) if n < len(AGAIN) else 8)
                    n += 1
            self.loop.call_soon_threadsafe(lambda: done.done() or done.set_result(ok))

        threading.Thread(target=work, daemon=True).start()
        return done

    def heard(self, m):
        now = time.monotonic()
        self.seen = {k: t for k, t in self.seen.items() if now - t < 600}
        if m["id"] in self.seen:
            return
        self.seen[m["id"]] = now
        try:
            j = json.loads(m["text"])
            kind, cid, key = m["kind"][len("waykey.direct-"):], j["id"], m["key"]
            if not isinstance(cid, str) or len(cid) != 32:
                return
            self.pause[key] = self.pause.get(key, (0, 0, 0))[:2] + (0,)  # it has a direct channel
            c = self.channels.get(key)
            if kind == "offer":
                self.offered(m, key, cid, j, c)
            elif c is None or c.id != cid:
                if kind == "answer":  # of a channel closed here
                    self.answers[key] = m["at"]
                    self.say(Channel(self, key, cid, True), "close", {"id": cid, "why": "closed already"}, True)
                elif kind != "close":
                    self.early = {k: v for k, v in self.early.items() if now - v[0] < 30}
                    self.early.setdefault(cid, (now, []))[1].append(m)
            elif kind == "answer" and c.began and not c.answered.is_set():
                self.answers[key], c.his, c.more = m["at"], str(j["fp"]), j.get("more") is True
                c.answered.set()
                c.do(self.answered(c, j))
            elif kind == "cand":
                n = int(j.get("try") or 1)
                ice = c.ice.get(n)
                if ice is not None and ice.remote_username:
                    c.do(c.addresses(ice, j["cands"]))
                else:
                    c.early.setdefault(n, []).extend(j["cands"][:40])
            elif kind == "redo" and c.began:
                c.do(self.redo(c, j))
            elif kind == "redo-ok" and not c.began and int(j["try"]) in c.oks and not c.oks[int(j["try"])].done():
                c.oks[int(j["try"])].set_result(j)
            elif kind == "close":
                c.close("the other side: %s" % mc.clean(str(j.get("why", "")), True)[:100], False)
        except (ValueError, KeyError, TypeError, AttributeError):
            pass

    async def answered(self, c, j):
        await c.theirs(c.ice[1], 1, j)
        await c.attempt(1, c.ice[1])
        await asyncio.sleep(360)
        if not c.path:
            c.close("no path came up")

    async def redo(self, c, j):
        await asyncio.wait_for(c.answered.wait(), 30)  # it may come before the answer
        await c.again(j)

    def offered(self, m, key, cid, j, old):
        if m["at"] < self.answers.get(key, 0):  # written before the answer that is here already
            return
        if old is not None and old.began and not old.answered.is_set():  # both have offered: the lower key's offer stays
            if self.net.me < key:
                return
            old.close("the other side's offer stays", False)
        c = Channel(self, key, cid, False)
        c.his, c.more = str(j["fp"]), j.get("more") is True
        if self.channels.get(key) is None or self.channels[key].path is None:
            if self.channels.get(key) is not None:
                self.channels[key].close("a new offer", False)
            self.channels[key] = c
        c.do(c.answer(j))
        for x in self.early.pop(cid, (0, []))[1]:
            self.seen.pop(x["id"], None)
            self.heard(x)
