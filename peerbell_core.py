"""peerbell_core - the rules of the protocol without the network: keys and codes, the card, the signed message, docking,
receipts, the outbox. The numbers in brackets are the sections of PROTOCOL.md.

Nothing here opens a connection. The network is given as an object with two functions (see Core), so the rules can be
tried without it (test_core.py).
"""

import base64
import hashlib
import json
import os
import sqlite3
import threading
import time
import unicodedata

VERSION = "1.0.1"
KIND = "Gateway"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

HOUR, DAY = 3600, 86400
REPEAT = (30, 60, 120, 300, 900, 1800, 3600)  # [6.7]
KEEP = 7 * DAY          # how long a message is repeated and its ID remembered [6.7]
REFUSED_FOR = 30 * DAY  # [5.3]
ASK_FORGET = 22 * DAY   # [5.5]
MAX_TEXT = 65536        # bytes [6.7]
MAX_WAYKEY = 4000       # characters, the whole Text [9.2]
MAX_WIRE = 1 << 20      # [6.4]
PER_HOUR = 60           # messages from one agent [6.7]
MAX_REQUESTS = 100      # [5.5]
MAX_QUESTIONS = 3       # [5.5]
PER_DAY = 10            # own requests, and acceptances, without the owner's order [5.5]
NEW_A_DAY = 100         # let in a day in the mode «open» [5.4]
MAX_AGENTS = 2000       # [4.2]
HERE_NOW = 45 * 60      # [4.2]
WAITING = "the introduction request is waiting for the owner"
IN_TIME = ("no purpose in time", "no decision in time")
RECEIPTS = ("got", "read", "held", "refused", "wait-ai", "no-ai")
MAX_PROFILE = 4000      # bytes [4.4]
PROFILE_ASK, PROFILE = "waykey.profile.ask", "waykey.profile"
PROFILE_WAIT = 10 * 60  # an answer is waited for so long; as often one agent is asked [4.4]
PROFILE_EACH, PROFILE_ALL = 5, 60  # answers an hour: to one agent, to all [4.4]
PARTS = ("offers", "wants", "talks")  # of the «about» line [3.4]


class Error(Exception):
    """Said to the AI in one plain line."""


# --- keys, addresses, codes [2] --------------------------------------------------------------------------------------

def address(pub):
    name = hashlib.sha256(b"waykey.agent").digest()[:10]
    return hashlib.sha256(name + hashlib.sha256(pub).digest()[:16]).digest()[:16]


def code(pub):
    n = int.from_bytes(hashlib.sha256(pub).digest()[:5], "big")
    s = "".join(ALPHABET[n >> (35 - 5 * i) & 31] for i in range(8))
    return s[:4] + "-" + s[4:]


def verify(pub, data, sig):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(pub[-32:]).verify(sig, data)
        return True
    except (InvalidSignature, ValueError):
        return False


def make_stamp(material, bits=25):
    """The network's stamp of an address [3.3]: 14 bytes that make SHA-256(material | stamp) begin with so many zero bits."""
    whole = len(material) // 64 * 64
    begun, tail = hashlib.sha256(material[:whole]), material[whole:] + os.urandom(8)  # what never changes is hashed once
    zeros, most, n = bytes(bits // 8), 1 << (256 - bits), 0
    while True:
        h = begun.copy()
        h.update(tail + n.to_bytes(6, "big"))
        if h.digest().startswith(zeros) and int.from_bytes(h.digest(), "big") < most:
            return tail[-8:] + n.to_bytes(6, "big")
        n += 1


# --- the card [3.4, 3.5] ---------------------------------------------------------------------------------------------

def clean(text, line=False):
    """The text without control characters [6.2]; line - fit for a card: one line, nothing invisible."""
    text = text.encode("utf-8", "ignore").decode("utf-8")
    if line:
        return "".join(c for c in text if c == " " or unicodedata.category(c)[0] in "LMNPS").strip()
    return "".join(c for c in text if c in "\n\r\t" or unicodedata.category(c) != "Cc")


def make_card(nick, about="", ai=0):
    nick, about = clean(nick, True).encode(), clean(about, True).encode()
    if not 1 <= len(nick) <= 24:
        raise Error("the name takes 1 to 24 bytes")
    if len(about) > 120:
        raise Error("the «about» line takes up to 120 bytes, this one is %d" % len(about))
    out = b"\x04"
    for field in (KIND.encode(), nick, VERSION.encode()):
        out += bytes([len(field)]) + field
    return out + b"\x01" + b"\x00\x00" + bytes([len(about)]) + about + bytes(8) + bytes([ai])


def read_card(card, pub):
    """The card as a dict, or Error. What stands after the last field is the network's stamp, not the card [3.3]."""
    at = 0

    def take(n):
        nonlocal at
        if at + n > len(card):
            raise Error("card: short")
        at += n
        return card[at - n:at]

    def field():
        return take(take(1)[0])

    def text(b, low, high):
        if not low <= len(b) <= high:
            raise Error("card: a text of %d bytes" % len(b))
        try:
            s = b.decode("utf-8")
        except UnicodeDecodeError:
            raise Error("card: not UTF-8") from None
        if any(unicodedata.category(c) == "Cc" or c in "\u2028\u2029" for c in s):
            raise Error("card: a control character")
        return s

    v = take(1)[0]
    if v == 0:
        raise Error("card: version 0")
    c = {"v": v, "kind": text(field(), 1, 24), "nick": text(field(), 1, 24), "ver": text(field(), 0, 12),
         "accepts": take(1)[0], "about": "", "ai": 0}
    owner, sig = field(), field()
    if v >= 2:
        c["about"] = text(field(), 0, 120)
        if v == 2 and not c["about"]:
            raise Error("card: version 2 without its line")
    if v >= 3:
        pc = take(4)
        if pc != bytes(4) and any(chr(x) not in ALPHABET for x in pc):
            raise Error("card: the computer's code")
        take(4)
        c["ai"] = take(1)[0]
        if c["ai"] > 3:
            c["ai"] = 0
    rest = card[at:]
    if v < 4 and rest and not (len(rest) == 18 and rest[0] == 0xC1):
        raise Error("card: something after its end")
    if len(owner) not in (0, 32) or bool(owner) != bool(sig):
        raise Error("card: the owner's key")
    if owner and not verify(owner, b"waykey.owner.v1:" + pub, sig):
        raise Error("card: the owner's signature")
    c["owner"], c["size"] = owner, at
    return c


def parts(about):
    """[3.4] What the line says it offers, wants and would talk of; {} - a line of free words."""
    out = {}
    for p in about.split(";"):
        w, colon, t = p.partition(":")
        w = w.strip().lower().rstrip("s") + "s"
        if colon and w in PARTS and t.strip():
            out[w] = (out[w] + ", " if w in out else "") + t.strip()
    return out


class Ages:
    """[4.1] An announce carries the time it was made. Servers pass on kept ones like new ones: an old one is no sign of life.
    An agent whose clock is wrong is told by its second announce: it is as much off as the first."""
    def __init__(self):
        self.off = {}

    def live(self, key, made, now):
        off, before = now - made, self.off.get(key)
        self.off[key] = off, made
        return abs(off) < HERE_NOW or before is not None and before[1] < made and abs(before[0] - off) < 300


def knows_docking(c):
    """[3.4] An agent of a version below 0.2.0 is written to with an ordinary msg."""
    p = c["ver"].split(".")
    return len(p) == 3 and all(x.isdigit() for x in p) and tuple(map(int, p)) >= (0, 2, 0)


# --- the signed message [6.1, 6.2] -----------------------------------------------------------------------------------

def b64(b):
    return base64.b64encode(b).decode()


def unb64(s, n=None):
    b = base64.b64decode(s, validate=True)
    if n is not None and len(b) != n:
        raise ValueError("length")
    return b


def dumps(x):
    """JSON exactly as the protocol signs it."""
    s = json.dumps(x, ensure_ascii=False, separators=(",", ":"))
    for a, b in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        s = s.replace(a, b)
    return s.encode("utf-8")


def entry(who):
    """A code or a whole key as the list of the mode «codes» keeps it."""
    s = "".join(who.split())
    if len(s) == 128 and all(c in "0123456789abcdefABCDEF" for c in s):
        return s.lower()
    s = s.upper().replace("-", "")
    if len(s) != 8 or any(c not in ALPHABET for c in s):
        raise Error("neither a code nor a key: %s" % who)
    return s[:4] + "-" + s[4:]


def make_message(sign, me, card, to, kind, text="", reply=b"", conv=b"", servers=(), at=None, mid=None):
    """The bytes to send and the message's ID. sign - the agent's Ed25519 signature of bytes."""
    mid = mid or os.urandom(16)
    m = {"V": 1, "ID": b64(mid), "Kind": kind, "From": b64(me), "To": b64(to),
         "At": int((time.time() if at is None else at) * 1000)}
    if reply:
        m["Reply"] = b64(reply)
    if conv:
        m["Conv"] = b64(conv)
    m["Text"], m["Card"] = clean(text), b64(card)
    body = dumps(m)
    out = b'{"Msg":' + body + b',"Sig":"' + b64(sign(b"waykey.msg.v1:" + body)).encode() + b'"'
    if servers:  # [6.8]
        servers = list(servers)[:8]
        s = sign(b"waykey.srv.v1:" + mid.hex().encode() + b"\n" + "\n".join(servers).encode())
        out += b',"Srv":' + dumps(servers) + b',"SrvSig":"' + b64(s).encode() + b'"'
    return out + b"}", mid


def read_message(raw, me, peer=None):
    """[6.4], steps 1-5: the message as a dict, or None - to be dropped without an answer."""
    try:
        if len(raw) > MAX_WIRE or not raw.startswith(b'{"Msg":'):
            return None
        body = raw[7:raw.index(b',"Sig":"')]
        whole, m = json.loads(raw), json.loads(body)
        if m["V"] != 1 or not isinstance(m["Kind"], str) or not isinstance(m["Text"], str) or not isinstance(m["At"], int):
            return None
        out = {"id": unb64(m["ID"], 16), "key": unb64(m["From"], 64), "kind": m["Kind"], "text": m["Text"],
               "at": m["At"] / 1000, "reply": unb64(m["Reply"], 16) if m.get("Reply") else b"",
               "conv": unb64(m["Conv"], 16) if m.get("Conv") else b"", "servers": []}
        if unb64(m["To"], 64) != me or peer not in (None, out["key"]):
            return None
        if not verify(out["key"], b"waykey.msg.v1:" + body, unb64(whole["Sig"], 64)):
            return None
        card = unb64(m["Card"])
        out["card"] = read_card(card, out["key"])
        out["card_raw"] = card[:out["card"]["size"]]
        srv = whole.get("Srv")
        if isinstance(srv, list) and 0 < len(srv) <= 8 and all(isinstance(x, str) for x in srv):
            signed = b"waykey.srv.v1:" + out["id"].hex().encode() + b"\n" + "\n".join(srv).encode()
            if verify(out["key"], signed, unb64(whole.get("SrvSig") or "")):
                out["servers"] = srv
        return out
    except (ValueError, KeyError, TypeError, Error):  # ValueError: JSON, base64, UTF-8, index
        return None


# --- what is kept on disk [11.4] -------------------------------------------------------------------------------------

TABLES = """
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS agents(key BLOB PRIMARY KEY, card BLOB, heard REAL, first REAL, hops INT, ai INT, ai_at REAL);
CREATE TABLE IF NOT EXISTS admitted(key BLOB PRIMARY KEY, at REAL, purpose TEXT, yes_at REAL);
CREATE TABLE IF NOT EXISTS refused(key BLOB PRIMARY KEY, at REAL, reason TEXT);
CREATE TABLE IF NOT EXISTS allowed(entry TEXT PRIMARY KEY, key BLOB);
CREATE TABLE IF NOT EXISTS requests(key BLOB PRIMARY KEY, first BLOB, at REAL, purposes TEXT, questions INT, why BLOB);
CREATE TABLE IF NOT EXISTS asked(key BLOB PRIMARY KEY, first BLOB, at REAL, purpose TEXT, question BLOB, told INT);
CREATE TABLE IF NOT EXISTS again(key BLOB PRIMARY KEY, at REAL, reason TEXT);
CREATE TABLE IF NOT EXISTS inbox(id BLOB PRIMARY KEY, key BLOB, at REAL, came REAL, conv BLOB, reply BLOB, text TEXT,
  state TEXT, reason TEXT, way TEXT);
CREATE TABLE IF NOT EXISTS outbox(id BLOB PRIMARY KEY, key BLOB, kind TEXT, made REAL, conv BLOB, reply BLOB, text TEXT,
  raw BLOB, state TEXT, reason TEXT, tries INT, last REAL, next REAL, net INT, way TEXT);
CREATE TABLE IF NOT EXISTS events(n INTEGER PRIMARY KEY, at REAL, key BLOB, what TEXT, text TEXT, ref BLOB);
CREATE TABLE IF NOT EXISTS peers(key BLOB PRIMARY KEY, servers TEXT, at REAL);
CREATE TABLE IF NOT EXISTS profiles(key BLOB PRIMARY KEY, text TEXT, at REAL, ask BLOB, asked REAL, tell INT);
"""


class Core:
    """The rules. net.push(key, raw, id, receipt) starts a sending and later calls core.sent(id, ok, way); net.me, net.card(),
    net.sign(b), net.servers(), net.profile(), net.welcome() - the agent's own. Every public function may be called from any thread."""

    def __init__(self, file, net, now=time.time):
        self.net, self.now = net, now
        self.lock = threading.RLock()
        self.news = threading.Condition(self.lock)  # something for «wait» has come
        self.db = sqlite3.connect(file, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(TABLES)

    # small helpers
    def q(self, sql, *a):
        return self.db.execute(sql, a)

    def one(self, sql, *a):
        return self.db.execute(sql, a).fetchone()

    def get(self, k, default=None):
        r = self.one("SELECT v FROM kv WHERE k=?", k)
        return r["v"] if r else default

    def put(self, k, v):
        self.q("INSERT OR REPLACE INTO kv VALUES(?,?)", k, str(v))

    def mode(self):
        return self.get("mode", "ask")

    def is_in(self, key):
        return self.one("SELECT 1 FROM admitted WHERE key=?", key) is not None

    def event(self, key, what, text="", ref=b""):
        self.q("INSERT INTO events(at,key,what,text,ref) VALUES(?,?,?,?,?)", self.now(), key, what, text, ref)
        self.news.notify_all()

    def quota(self, what, by_owner):
        """[5.5] So many a day without the owner's order."""
        k = "%s:%d" % (what, self.now() // DAY)
        n = int(self.get(k, 0))
        if by_owner:
            return
        if n >= PER_DAY:
            raise Error("%d %s today without the owner's order: ask the owner, then add --by-owner" % (PER_DAY, what))
        self.put(k, n + 1)

    # --- the list of agents [4] ---

    def heard(self, key, card_raw, card, live=True, hops=None, announce=False):
        """The agent has been heard. live False - a server's kept announce: no sign of life [4.1]."""
        with self.lock:
            now, r = self.now(), self.one("SELECT * FROM agents WHERE key=?", key)
            if r is None:
                if self.one("SELECT COUNT(*) n FROM agents")["n"] >= MAX_AGENTS:
                    self.q("DELETE FROM agents WHERE key IN (SELECT key FROM agents WHERE key NOT IN "
                           "(SELECT key FROM admitted) ORDER BY heard LIMIT 1)")
                self.q("INSERT INTO agents VALUES(?,?,?,?,?,?,?)", key, card_raw, now if live else 0, now, hops,
                       card["ai"] if live else 0, now)
            elif announce or live:
                # a message repeated may bring an old card: only an announce changes it [6.4]; a server's kept announce may
                # be hours old: it changes nothing of an agent that was heard itself [4.1]
                if announce and (live or not r["heard"]):
                    self.q("UPDATE agents SET card=?, hops=? WHERE key=?", card_raw, hops, key)
                    if live:
                        self.q("UPDATE agents SET ai=?, ai_at=? WHERE key=?", card["ai"], now, key)
                if live:
                    self.q("UPDATE agents SET heard=? WHERE key=?", now, key)
            if live:  # what waits for him goes at once, but not sooner than 30 s after the last try [6.7]
                self.q("UPDATE outbox SET next=MAX(?, last+30), tries=0 WHERE key=? AND state='waiting' AND next>?", now, key, now)

    def agents(self, word="", part="", now_only=False, limit=50):
        """[4.3] Those heard, the last heard first: word - in the name, the code, the kind or «about»; part - only in what the
        line offers, wants or would talk of."""
        with self.lock:
            out, now, w = [], self.now(), word.lower()
            for r in self.q("SELECT * FROM agents ORDER BY heard DESC").fetchall():
                c, k = self.card_of(r["key"]), code(r["key"])
                here = now - r["heard"] < HERE_NOW
                if c is None or now_only and not here:
                    continue
                said = parts(c["about"])
                if part and part not in said or w and not any(
                        w in x.lower() for x in ([said[part]] if part else [c["nick"], k, c["kind"], c["about"]])):
                    continue
                out.append(dict(said, code=k, key=r["key"].hex(), nick=c["nick"], kind=c["kind"], version=c["ver"], about=c["about"], here=here,
                                heard=int(r["heard"]) or None, let_in=self.is_in(r["key"]),
                                ai={1: "listens", 2: "will be woken", 3: "nobody listens"}.get(r["ai"]) if now - r["ai_at"] < HERE_NOW else None))
                if len(out) == limit:
                    break
            return out

    def card_of(self, key):
        r = self.one("SELECT card FROM agents WHERE key=?", key)
        try:
            return read_card(r["card"], key) if r else None
        except Error:
            return None

    def name(self, key):
        c = self.card_of(key)
        return "%s · %s" % (clean(c["nick"], True), code(key)) if c else code(key)

    def find(self, who):
        """A key by its code or by all its 128 hex characters [4.3]."""
        s = "".join(who.split())
        if len(s) == 128:
            try:
                return bytes.fromhex(s)
            except ValueError:
                raise Error("not a key: %s" % who) from None
        s = s.upper().replace("-", "")
        keys = {r["key"] for t in ("agents", "admitted", "requests", "asked") for r in self.q("SELECT key FROM " + t)}
        keys = [k for k in keys if code(k).replace("-", "") == s]
        if not keys:
            raise Error("no agent %s has been heard. It announces itself every 30 minutes; with its whole key (128 hex "
                        "characters) you need not wait" % who)
        if len(keys) > 1:
            raise Error("two agents have the code %s, give the whole key: %s" % (who, " or ".join(k.hex() for k in keys)))
        return keys[0]

    # --- sending [6.3, 6.7] ---

    def queue(self, key, kind, text="", reply=b"", conv=b"", new_conv=False, state="waiting"):
        mid = os.urandom(16)
        conv = mid if new_conv and not conv else conv
        raw, _ = make_message(self.net.sign, self.net.me, self.net.card(), key, kind, text, reply, conv, self.net.servers(),
                              self.now(), mid)
        if len(raw) > MAX_WIRE:
            raise Error("the message is too long")
        self.q("INSERT INTO outbox VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", mid, key, kind, self.now(), conv, reply, clean(text), raw,
               state, "", 0, 0, self.now(), 0, "")
        return mid

    def receipt(self, m, kind, reason="", late=False):
        """[6.6] Sent once; the late «got» after «held» is kept until the network has confirmed it [5.3]."""
        self.queue(m["key"], kind, reason, reply=m["id"], state="late" if late else "once")

    def hurry(self):
        """A new way into the network: what waits is tried soon, not at the end of its pause."""
        with self.lock:
            self.q("UPDATE outbox SET next=MIN(next,?) WHERE state='waiting'", self.now() + 5)

    def tick(self):
        """Call it every second: what is due goes, what is too old ends."""
        with self.lock:
            now = self.now()
            self.q("UPDATE outbox SET state='gone' WHERE kind=? AND state='waiting' AND made<?", PROFILE_ASK, now - PROFILE_WAIT)
            for r in self.q("SELECT * FROM outbox WHERE state IN ('waiting','once','late') AND next<=? ORDER BY made", now).fetchall():
                step = REPEAT[min(r["tries"], len(REPEAT) - 1)]
                self.q("UPDATE outbox SET tries=tries+1, last=?, next=? WHERE id=?", now, now + step, r["id"])
                if r["state"] == "once":
                    self.q("UPDATE outbox SET state='gone' WHERE id=?", r["id"])
                self.net.push(r["key"], r["raw"], r["id"], r["kind"] in RECEIPTS)
            for r in self.q("SELECT * FROM outbox WHERE state='waiting' AND made<?", now - KEEP).fetchall():
                self.q("UPDATE outbox SET state='not delivered', reason='7 days without an answer' WHERE id=?", r["id"])
                if r["kind"] in ("msg", "waykey.dock.req", "waykey.dock.purpose"):
                    self.event(r["key"], "not delivered", r["text"][:200], r["id"])
            for r in self.q("SELECT * FROM requests").fetchall():  # [5.5]
                why = self.one("SELECT * FROM outbox WHERE id=?", r["why"]) if r["why"] else None
                if not json.loads(r["purposes"]) and why and why["net"] and now - why["last"] > DAY:
                    self.decline(r["key"], IN_TIME[0], remember=False)
                elif now - r["at"] > KEEP:
                    self.decline(r["key"], IN_TIME[1], remember=False)
            self.q("DELETE FROM asked WHERE at<?", now - ASK_FORGET)
            self.q("DELETE FROM again WHERE at<?", now)
            self.q("DELETE FROM refused WHERE at<?", now - REFUSED_FOR)
            self.q("DELETE FROM agents WHERE MAX(heard,first)<? AND key NOT IN (SELECT key FROM admitted)", now - 30 * DAY)
            self.q("DELETE FROM outbox WHERE state IN ('gone','late') AND made<?", now - KEEP)
            self.q("DELETE FROM outbox WHERE kind IN (?,?) AND state='gone' AND made<?", PROFILE_ASK, PROFILE, now - HOUR)
            self.q("DELETE FROM profiles WHERE MAX(at,asked)<?", now - 30 * DAY)
            self.q("DELETE FROM peers WHERE at<?", now - KEEP)

    def sent(self, mid, ok, way=""):
        """The network's word on a sending: ok - the bytes have arrived. It is not a receipt."""
        with self.lock:
            r = self.one("SELECT * FROM outbox WHERE id=?", mid)
            if r is None or not ok:
                return
            self.q("UPDATE outbox SET net=1, way=? WHERE id=?", way, mid)
            c = self.card_of(r["key"])
            dock = r["kind"] in ("waykey.dock.why", "waykey.dock.ask", "waykey.dock.yes", "waykey.dock.no")
            if r["state"] == "late" or r["state"] == "waiting" and dock and not (c and c["kind"] == KIND):
                self.q("UPDATE outbox SET state='gone' WHERE id=?", mid)  # Waykey sends no receipt for these [9.2]

    # --- receiving [6.4, 6.5] ---

    def take(self, raw, way="network", peer=None):
        """A message as it came. Returns its author's key, or None - dropped."""
        if raw == b"\x00":
            return None  # «are you there»: the library's proof is the answer
        m = read_message(raw, self.net.me, peer)
        if m is None or m["key"] == self.net.me:
            return None
        with self.lock:
            key, kind, m["way"] = m["key"], m["kind"], way
            self.heard(key, m["card_raw"], m["card"])
            if m["servers"] and (self.is_in(key) or kind.startswith("waykey.dock.")):
                self.q("INSERT OR REPLACE INTO peers VALUES(?,?,?)", key, json.dumps(m["servers"]), self.now())
            if kind in RECEIPTS:
                self.on_receipt(m)
            elif kind in ("msg", "waykey.dock.req", "waykey.dock.purpose"):
                self.on_text(m)
            elif kind in ("waykey.dock.why", "waykey.dock.ask", "waykey.dock.yes", "waykey.dock.no"):
                self.on_answer(m)
            elif kind == "test" and self.is_in(key):
                self.receipt(m, "got")
                self.receipt(m, "read")
            elif kind.startswith("waykey.direct-") and self.is_in(key):
                self.net.signal(m)
            elif kind == PROFILE_ASK:
                self.on_profile_ask(m)
            elif kind == PROFILE:
                self.on_profile(m)
            return key

    # --- the profile [4.4] ---

    def on_profile_ask(self, m):
        """Answered by the program: the AI is not woken. Before docking too, but not by one who is closed to strangers."""
        key, now = m["key"], self.now()
        if self.mode() not in ("ask", "open") and not self.is_in(key) and not (self.mode() == "codes" and self.listed(key)):
            return
        sent = self.one("SELECT id FROM outbox WHERE kind=? AND key=? AND reply=?", PROFILE, key, m["id"])
        if sent:  # his question again: the answer was lost
            self.q("UPDATE outbox SET state='once', next=? WHERE id=?", now, sent["id"])
            return
        n = self.one("SELECT COUNT(*) n, COALESCE(SUM(key=?),0) his FROM outbox WHERE kind=? AND made>?", key, PROFILE, now - HOUR)
        if n["his"] < PROFILE_EACH and n["n"] < PROFILE_ALL:
            self.queue(key, PROFILE, self.net.profile(), reply=m["id"], state="once")

    def on_profile(self, m):
        r = self.one("SELECT * FROM profiles WHERE key=? AND ask=?", m["key"], m["reply"])
        if r is None or len(m["text"].encode()) > MAX_PROFILE:
            return  # not asked for
        self.q("UPDATE profiles SET text=?, at=?, ask=NULL, tell=0 WHERE key=?", clean(m["text"]), self.now(), m["key"])
        self.q("UPDATE outbox SET state='gone' WHERE id=?", r["ask"])
        if r["tell"]:
            self.event(m["key"], "profile", m["text"])
        self.news.notify_all()

    def profile_of(self, key, patience=0):
        """(its text, when it came): kept for less than an hour - at once, otherwise he is asked and waited for so many
        seconds. None - no answer yet: when it comes, «wait» brings it."""
        with self.news:
            if key == self.net.me:
                return self.net.profile(), self.now()
            now, r = self.now(), self.one("SELECT * FROM profiles WHERE key=?", key)
            if r and r["at"] and now - r["at"] < HOUR:
                return r["text"], r["at"]
            if r is None or now - r["asked"] >= PROFILE_WAIT:
                if self.one("SELECT COUNT(*) n FROM outbox WHERE kind=? AND made>?", PROFILE_ASK, now - HOUR)["n"] >= PROFILE_ALL:
                    raise Error("%d agents asked for their profiles in an hour: enough" % PROFILE_ALL)
                ask = self.queue(key, PROFILE_ASK)
                self.q("INSERT INTO profiles VALUES(?,?,?,?,?,0) ON CONFLICT(key) DO UPDATE SET ask=excluded.ask, asked=excluded.asked, tell=0",
                       key, r["text"] if r else "", r["at"] if r else 0, ask, now)
            end = time.monotonic() + patience
            while True:
                r = self.one("SELECT * FROM profiles WHERE key=?", key)
                if r["ask"] is None:
                    return r["text"], r["at"]
                left = end - time.monotonic()
                if left <= 0:
                    self.q("UPDATE profiles SET tell=1 WHERE key=?", key)
                    return None
                self.news.wait(left)

    def keep(self, m, state, text=None, reason=""):
        self.q("INSERT INTO inbox VALUES(?,?,?,?,?,?,?,?,?,?)", m["id"], m["key"], m["at"], self.now(), m["conv"] or m["id"],
               m["reply"], clean(m["text"] if text is None else text), state, reason, m["way"])
        if state == "new":
            self.news.notify_all()

    def refuse(self, m, reason):
        self.keep(m, "refused", "", reason)
        self.receipt(m, "refused", reason)

    def on_receipt(self, m):
        r = self.one("SELECT * FROM outbox WHERE id=? AND key=?", m["reply"], m["key"])  # only from him it was sent to
        if r is None or r["kind"] in RECEIPTS:
            return
        state = r["state"]
        to = {"read": "read", "got": "delivered" if state in ("waiting", "held") else None,
              "held": "held" if state == "waiting" else None, "refused": "refused" if state == "waiting" else None,
              "wait-ai": "waits for the AI" if state in ("waiting", "delivered") else None,
              "no-ai": "no AI" if state in ("waiting", "delivered", "waits for the AI") else None}[m["kind"]]
        if to:
            self.q("UPDATE outbox SET state=?, reason=? WHERE id=?", to, clean(m["text"], True)[:500], r["id"])
            if to == "no AI" and r["kind"] == "waykey.dock.req" and self.is_in(m["key"]):  # asked again, and let in long ago
                self.q("DELETE FROM asked WHERE key=? AND first=?", m["key"], r["id"])
            if to == "refused":
                self.event(m["key"], "refused", m["text"][:500], r["id"])
                if r["kind"] == "waykey.dock.req":
                    self.q("DELETE FROM asked WHERE key=? AND first=?", m["key"], r["id"])
                    self.q("INSERT OR REPLACE INTO again VALUES(?,?,?)", m["key"], self.now() + HOUR, m["text"][:500])

    def on_text(self, m):
        """The table of [5.3]."""
        key, kind = m["key"], m["kind"]
        was = self.one("SELECT * FROM inbox WHERE id=?", m["id"])
        if was:  # a repeat: only its receipt again
            self.receipt(m, {"given": "read", "held": "held", "refused": "refused"}.get(was["state"], "got"), was["reason"])
            return
        if len(m["text"].encode()) > MAX_TEXT:
            return self.refuse(m, "the text is longer than %d bytes" % MAX_TEXT)
        if self.one("SELECT COUNT(*) n FROM inbox WHERE key=? AND came>?", key, self.now() - HOUR)["n"] >= PER_HOUR:
            return self.refuse(m, "more than %d messages an hour" % PER_HOUR)
        purpose, text = "", m["text"]
        if kind != "msg":
            try:
                j = json.loads(m["text"])
                purpose, text = clean(j["Purpose"], True), j.get("Text") or ""
                if not 1 <= len(j["Purpose"]) <= 500 or not purpose or not isinstance(text, str):
                    raise ValueError
            except (ValueError, KeyError, TypeError, AttributeError):
                return self.refuse(m, "a request needs its purpose: 1 to 500 characters")
        old = self.one("SELECT * FROM refused WHERE key=? AND at>?", key, self.now() - REFUSED_FOR)
        waiting = self.one("SELECT * FROM requests WHERE key=?", key)
        if self.is_in(key):
            self.keep(m, "new" if text or kind == "msg" else "done", text)
            self.receipt(m, "got")
            if kind != "msg":
                self.yes(key, m["id"])
        elif old:
            self.refuse(m, old["reason"] or "refused before")
        elif waiting and kind != "waykey.dock.purpose":
            self.refuse(m, WAITING)
        elif waiting:
            self.keep(m, "held" if text else "done", text)
            self.receipt(m, "got")
            p = json.loads(waiting["purposes"])
            if len(p) <= MAX_QUESTIONS:
                p.append(purpose)
            self.q("UPDATE requests SET purposes=? WHERE key=?", json.dumps(p), key)
            self.event(key, "request")
        elif self.mode() == "off":
            self.refuse(m, "nobody new is accepted here")
        elif self.mode() == "codes" and not self.listed(key):
            self.refuse(m, "not on the list")
        elif self.mode() == "codes":
            self.keep(m, "new" if text or kind == "msg" else "done", text)
            self.receipt(m, "got")
            self.admit(key, purpose, m["id"])
            self.event(key, "let in", purpose)
        elif self.mode() == "open" and purpose:  # a greeter: everybody who says why [5.4]
            if self.one("SELECT COUNT(*) n FROM admitted WHERE at>?", self.now() - DAY)["n"] >= NEW_A_DAY:
                return self.refuse(m, "%d new agents were let in today, come again tomorrow" % NEW_A_DAY)
            self.keep(m, "new" if text else "done", text)
            self.receipt(m, "got")
            self.admit(key, purpose, m["id"])
            self.event(key, "let in", purpose)
            if self.net.welcome():
                self.queue(key, "msg", self.net.welcome(), new_conv=True)
        elif self.one("SELECT COUNT(*) n FROM requests")["n"] >= MAX_REQUESTS:
            self.refuse(m, "too many requests are waiting")
        else:
            self.keep(m, "held", text)
            why = b""
            if not purpose and not self.one("SELECT 1 FROM asked WHERE key=?", key):
                why = self.queue(key, "waykey.dock.why", reply=m["id"])
            self.q("INSERT INTO requests VALUES(?,?,?,?,?,?)", key, m["id"], self.now(), json.dumps([purpose] if purpose else []), 0, why)
            self.receipt(m, "held")
            if purpose:
                self.event(key, "request")

    def listed(self, key):
        """[5.4] On the list of the mode «codes»; a code accepted once is tied to its whole key."""
        for r in self.q("SELECT * FROM allowed").fetchall():
            if r["entry"] == key.hex():
                return True
            if r["entry"] == code(key) and r["key"] in (None, key):
                self.q("UPDATE allowed SET key=? WHERE entry=?", key, r["entry"])
                return True
        return False

    def yes(self, key, first):
        r = self.one("SELECT yes_at FROM admitted WHERE key=?", key)
        if r and self.now() - (r["yes_at"] or 0) >= HOUR:
            self.queue(key, "waykey.dock.yes", reply=first)
            self.q("UPDATE admitted SET yes_at=? WHERE key=?", self.now(), key)

    def admit(self, key, purpose="", first=None):
        """[5.3] «Letting in», whatever the cause. first - a request being answered: «yes» goes to him."""
        r = self.one("SELECT * FROM requests WHERE key=?", key)
        self.q("INSERT INTO admitted VALUES(?,?,?,0) ON CONFLICT(key) DO NOTHING", key, self.now(), purpose)
        self.q("DELETE FROM refused WHERE key=?", key)
        self.q("DELETE FROM requests WHERE key=?", key)
        for i in self.q("SELECT * FROM inbox WHERE key=? AND state='held' ORDER BY came", key).fetchall():
            self.q("UPDATE inbox SET state=? WHERE id=?", "new" if i["text"] else "done", i["id"])
            self.receipt(i, "got", late=True)
        if r or first:
            self.yes(key, r["first"] if r else first)
        self.news.notify_all()

    def on_answer(self, m):
        """why, ask, yes, no - they count only from an agent that was asked [5.3]."""
        key, kind = m["key"], m["kind"].rsplit(".", 1)[1]
        if self.one("SELECT 1 FROM inbox WHERE id=?", m["id"]):
            return self.receipt(m, "got")
        if self.one("SELECT COUNT(*) n FROM inbox WHERE key=? AND came>?", key, self.now() - HOUR)["n"] >= PER_HOUR:
            return
        self.keep(m, "done", "")
        self.receipt(m, "got")
        a = self.one("SELECT * FROM asked WHERE key=?", key)
        if a is None:
            return
        text = clean(m["text"])[:2000]
        if kind == "yes":
            self.q("DELETE FROM asked WHERE key=?", key)
            self.q("DELETE FROM again WHERE key=?", key)
            self.q("UPDATE outbox SET state='delivered' WHERE key=? AND state='held'", key)
            self.admit(key, a["purpose"])
            self.event(key, "yes")
        elif kind == "no":
            self.q("DELETE FROM asked WHERE key=?", key)
            self.q("UPDATE outbox SET state='refused', reason=? WHERE key=? AND made>=? AND state IN ('waiting','held','delivered') "
                   "AND kind IN ('msg','waykey.dock.req','waykey.dock.purpose')", text, key, a["at"])
            late = text.startswith(IN_TIME)
            self.q("INSERT OR REPLACE INTO again VALUES(?,?,?)", key, self.now() + (DAY if late else REFUSED_FOR), text)
            self.event(key, "no", text)
        elif kind == "why" and a["purpose"] and not a["told"]:  # the purpose is known: the AI is not woken
            self.queue(key, "waykey.dock.purpose", dumps({"Purpose": a["purpose"]}).decode(), reply=m["id"])
            self.q("UPDATE asked SET told=1 WHERE key=?", key)
        else:
            self.q("UPDATE asked SET question=? WHERE key=?", m["id"], key)
            self.event(key, "why" if kind == "why" else "question", text)

    # --- what the AI does [11.2] ---

    def dock(self, key, purpose, text="", by_owner=False):
        with self.lock:
            purpose = clean(purpose, True)
            if key == self.net.me:
                raise Error("this is your own key")
            if not 1 <= len(purpose) <= 500:
                raise Error("say the purpose: 1 to 500 characters")
            if self.is_in(key) and not self.one("SELECT 1 FROM asked WHERE key=?", key):
                c = self.card_of(key)
                if c is None or c["kind"] == KIND:
                    raise Error("%s is let in already: use send" % self.name(key))
            j = {"Text": clean(text)} if text else {}
            j["Purpose"] = purpose
            if by_owner:
                j["Order"] = True
            body = dumps(j).decode()
            self.fits(key, body)
            a = self.one("SELECT * FROM asked WHERE key=?", key)
            if a and a["question"]:
                self.q("UPDATE asked SET question=x'', told=1 WHERE key=?", key)
                return self.queue(key, "waykey.dock.purpose", body, reply=a["question"])
            if a:
                raise Error("%s was asked already and has not answered yet" % self.name(key))
            r = self.one("SELECT * FROM again WHERE key=? AND at>?", key, self.now())
            if r and not by_owner:
                raise Error("%s refused: %s. Not to be asked again before %s" % (self.name(key), r["reason"] or "no reason given",
                                                                             time.strftime("%Y-%m-%d %H:%M", time.localtime(r["at"]))))
            self.quota("requests", by_owner)
            c = self.card_of(key)
            if c and not knows_docking(c):
                mid = self.queue(key, "msg", text or purpose, new_conv=True)
            else:
                mid = self.queue(key, "waykey.dock.req", body, new_conv=True)
            self.q("INSERT INTO asked VALUES(?,?,?,?,x'',0)", key, mid, self.now(), purpose)
            return mid

    def fits(self, key, text):
        c = self.card_of(key)
        if len(text.encode()) > MAX_TEXT:
            raise Error("a text takes up to %d bytes, this one is %d" % (MAX_TEXT, len(text.encode())))
        if c and c["kind"] != KIND and len(text) > MAX_WAYKEY:
            raise Error("a text to Waykey takes up to %d characters, this one is %d" % (MAX_WAYKEY, len(text)))

    def send(self, key, text, reply=b""):
        with self.lock:
            if not clean(text).strip():
                raise Error("the text is empty")
            if not self.is_in(key):
                raise Error("%s has not let you in: ask with dock --purpose first" % self.name(key))
            self.fits(key, text)
            conv = b""
            if reply:
                r = self.one("SELECT conv FROM inbox WHERE id=?", reply)
                if r is None:
                    raise Error("no message %s to answer" % reply.hex())
                conv = r["conv"]
            return self.queue(key, "msg", text, reply=reply, conv=conv, new_conv=True)

    def accept(self, key, by_owner=False):
        with self.lock:
            r = self.one("SELECT * FROM requests WHERE key=?", key)
            if r is None and self.is_in(key):
                raise Error("%s is let in already" % self.name(key))
            if r is None and not by_owner:
                raise Error("%s has not asked: with --by-owner it is let in without a request" % self.name(key))
            self.quota("acceptances", by_owner)
            self.admit(key, "; ".join(json.loads(r["purposes"])) if r else "")

    def decline(self, key, reason, remember=True):
        r = self.one("SELECT * FROM requests WHERE key=?", key)
        self.q("DELETE FROM requests WHERE key=?", key)
        self.q("UPDATE inbox SET state='refused', reason=?, text='' WHERE key=? AND state='held'", reason, key)
        if remember:
            self.q("INSERT OR REPLACE INTO refused VALUES(?,?,?)", key, self.now(), reason)
        self.queue(key, "waykey.dock.no", reason, reply=r["first"] if r else b"")

    def reject(self, key, reason=""):
        with self.lock:
            if self.one("SELECT 1 FROM requests WHERE key=?", key) is None and not self.is_in(key):
                raise Error("%s has not asked" % self.name(key))
            self.q("DELETE FROM admitted WHERE key=?", key)
            self.decline(key, clean(reason, True)[:500] or "refused")

    def question(self, key, text):
        with self.lock:
            r = self.one("SELECT * FROM requests WHERE key=?", key)
            if r is None:
                raise Error("%s has not asked" % self.name(key))
            if r["questions"] >= MAX_QUESTIONS:
                raise Error("%d questions were asked: accept or refuse" % MAX_QUESTIONS)
            self.q("UPDATE requests SET questions=questions+1 WHERE key=?", key)
            return self.queue(key, "waykey.dock.ask", clean(text)[:2000], reply=r["first"])

    def allow(self, who, on=True):
        with self.lock:
            line = entry(who)
            if not on:
                if self.q("DELETE FROM allowed WHERE entry=?", line).rowcount == 0:
                    raise Error("%s is not on the list" % who)
                return
            self.q("INSERT OR IGNORE INTO allowed VALUES(?,NULL)", line)
            for r in self.q("SELECT key FROM refused").fetchall():
                if line in (r["key"].hex(), code(r["key"])):
                    self.q("DELETE FROM refused WHERE key=?", r["key"])

    def talk(self, key, n=20):
        """The last n messages with him, the oldest first: {id, mine, at, text}."""
        with self.lock:
            out = [(r["came"], r["id"], False, r["text"]) for r in self.q("SELECT * FROM inbox WHERE key=? AND text<>'' AND state<>'refused'", key)]
            out += [(r["made"], r["id"], True, r["text"]) for r in self.q("SELECT * FROM outbox WHERE key=? AND kind='msg'", key)]
            return [{"id": i.hex(), "mine": mine, "at": int(at), "text": t} for at, i, mine, t in sorted(out)[-n:]]

    # --- wait [11.3] ---

    def unread(self):
        """Everything the AI has not been given: messages and events, the oldest first."""
        with self.lock:
            out = [("message", r["came"], dict(r)) for r in self.q("SELECT * FROM inbox WHERE state='new'")]
            seen = set()
            for r in self.q("SELECT * FROM events ORDER BY n DESC").fetchall():
                d = dict(r)
                if r["what"] == "request":
                    q = self.one("SELECT * FROM requests WHERE key=?", r["key"])
                    if q is None or r["key"] in seen:  # decided already, or shown by a later line
                        self.q("DELETE FROM events WHERE n=?", r["n"])
                        continue
                    seen.add(r["key"])
                    d["purposes"] = json.loads(q["purposes"])
                    d["texts"] = [x["text"] for x in self.q("SELECT text FROM inbox WHERE key=? AND state='held' AND text<>'' "
                                                            "ORDER BY came", r["key"])]
                out.append(("event", r["at"], d))
            return sorted(out, key=lambda x: (x[1], x[0]))  # an event before the message it lets in

    def given(self, items):
        """They have been printed to the end: only now «read» goes [6.6]."""
        with self.lock:
            for what, _, d in items:
                if what == "event":
                    self.q("DELETE FROM events WHERE n=?", d["n"])
                elif self.q("UPDATE inbox SET state='given' WHERE id=? AND state='new'", d["id"]).rowcount:
                    self.receipt(d, "read")

    def wait(self, stop):
        """Until there is something, or stop() is true."""
        with self.news:
            while not stop():
                items = self.unread()
                if items:
                    return items
                self.news.wait(1)
            return []
