"""The numbers of the protocol's section 10, from this program: python vectors.py [file for json]. Never use these keys."""

import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "libs"))
import RNS  # noqa: E402

import peerbell_core as mc  # noqa: E402


def key(name):
    return b"".join(hashlib.sha256(b"waykey mesh test key %s %s" % (name, part)).digest() for part in (b"X25519", b"Ed25519"))


a, b = RNS.Identity.from_bytes(key(b"A")), RNS.Identity.from_bytes(key(b"B"))
pub, card = a.get_public_key(), mc.make_card("Example", "Test agent", 1)
servers, at, mid = ["one.example.org:4242", "192.0.2.7:4965"], 1798620000, bytes(range(16))
text = 'Hello <b> & "you"\nПривет'
raw, _ = mc.make_message(a.sign, pub, card, b.get_public_key(), "msg", text, conv=mid, servers=servers, at=at, mid=mid)
wire = json.loads(raw)
out = {
    "private": key(b"A").hex(), "pub": pub.hex(),
    "name_hash": hashlib.sha256(b"waykey.agent").digest()[:10].hex(), "id_hash": hashlib.sha256(pub).digest()[:16].hex(),
    "address": mc.address(pub).hex(),
    "code_bytes": hashlib.sha256(pub).digest()[:5].hex(), "code": mc.code(pub),
    "card": card.hex(), "card_stamped": (card + bytes(range(14))).hex(),
    "to": b.get_public_key().hex(), "to_private": key(b"B").hex(), "wire": raw.decode(),
}
out.update({k: wire.get(k) for k in wire if k not in ("Msg",)})
print(json.dumps(out, ensure_ascii=False, indent=1))
if len(sys.argv) > 1:
    with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
