"""Generate tests/vectors/core_vectors.json from the Python reference implementation.

Every known-answer test in src/core comes from here, so the vectors are reproducible:

    uvx --from magic-wormhole==0.25.0 python tests/vectors/core_gen_vectors.py \
        > tests/vectors/core_vectors.json

What is covered:
  * derive_key / derive_phase_key / the verifier (wormhole._key, wormhole.util.HKDF)
  * secretbox seal with a fixed nonce (nacl.secret.SecretBox, exactly what encrypt_data does
    minus the random nonce)
  * SPAKE2 symmetric: Python plays one side with a random scalar; the other side's scalar is
    forced to the value curve25519-dalek's `Scalar::random` derives from 64 fixed bytes
    (little-endian, reduced mod L), so the Rust side can replay it with a fixed RNG and must
    arrive at the same message and the same shared key.
  * the "pake" and "version" phase bodies' JSON encoding (json.dumps defaults).
  * NFC: upstream feeds SPAKE2 `util.to_bytes(code)` and `util.to_bytes(appid)`, which
    NFC-normalise first, so a decomposed "cafe\u0301" and a composed "caf\u00e9" are the same
    password. The SPAKE2 cases include both spellings (and a decomposed appid), and "nfc" lists
    raw input bytes against the bytes Python actually hashes.
"""
import json
from binascii import hexlify

from nacl.secret import SecretBox
from spake2 import SPAKE2_Symmetric
from spake2 import ed25519_group
from wormhole import _key
from wormhole.util import dict_to_bytes, to_bytes

APPID = "lothar.com/wormhole/text-or-file-xfer"
L = 2**252 + 27742317777372353535851937790883648493


def h(b):
    return hexlify(b).decode("ascii")


key = bytes(range(32))
other_key = bytes(range(100, 132))

derive = []
for k in (key, other_key):
    for purpose, length in [
        (b"", 32),
        (b"wormhole:verifier", 32),
        (APPID.encode() + b"/transit-key", 32),
        (b"transit_sender", 32),
        (b"short", 16),
        (b"long", 64),
    ]:
        derive.append({"key": h(k), "purpose": h(purpose), "length": length,
                       "out": h(_key.derive_key(k, purpose, length))})

phase = []
for side, ph in [("abcdef0123", "pake"), ("abcdef0123", "version"),
                 ("0011223344", "0"), ("0011223344", "1"), ("ffffffffff", "123")]:
    phase.append({"key": h(key), "side": side, "phase": ph,
                  "out": h(_key.derive_phase_key(key, side, ph))})

secretbox = []
for pt in [b"", b"hello", json.dumps({"app_versions": {}}).encode(), bytes(range(256))]:
    nonce = bytes(range(24, 48))
    sealed = SecretBox(key).encrypt(pt, nonce)
    assert _key.decrypt_data(key, bytes(sealed)) == pt
    secretbox.append({"key": h(key), "nonce": h(nonce), "plaintext": h(pt),
                      "sealed": h(bytes(sealed))})

# ---- SPAKE2 ----
rust_entropy = bytes((i * 7 + 3) % 256 for i in range(64))
rust_scalar = int.from_bytes(rust_entropy, "little") % L
spake = []
SPAKE_CASES = [
    ("4-purple-sausages", APPID),
    ("7-crossover-clockwork", APPID),
    ("4-caf\u00e9-test", APPID),           # composed
    ("4-cafe\u0301-test", APPID),          # decomposed: must give the same key as composed
    ("4-purple-sausages", "example.com/cafe\u0301"),  # decomposed appid
]
for code, appid in SPAKE_CASES:
    py = SPAKE2_Symmetric(to_bytes(code), idSymmetric=to_bytes(appid))
    py_msg = py.start()

    real_random_scalar = ed25519_group._Ed25519Group.random_scalar
    ed25519_group._Ed25519Group.random_scalar = lambda self, entropy_f: rust_scalar
    try:
        rs = SPAKE2_Symmetric(to_bytes(code), idSymmetric=to_bytes(appid))
        rs_msg = rs.start()
    finally:
        ed25519_group._Ed25519Group.random_scalar = real_random_scalar
    k1 = py.finish(rs_msg)
    k2 = rs.finish(py_msg)
    assert k1 == k2
    spake.append({"code": code, "appid": appid, "rust_entropy": h(rust_entropy),
                  "rust_msg": h(rs_msg), "python_msg": h(py_msg), "key": h(k1),
                  "verifier": h(_key.derive_key(k1, b"wormhole:verifier"))})

nfc = [{"input": h(text.encode()), "output": h(to_bytes(text))}
       for text in ["4-purple-sausages", "4-caf\u00e9-test", "4-cafe\u0301-test",
                    "1-\u212b-x", "1-a\u0328\u0301-b", "example.com/cafe\u0301"]]

encoding = {
    "pake_body": dict_to_bytes({"pake_v1": "abcd"}).decode(),
    "version_body": dict_to_bytes({"app_versions": {}}).decode(),
}

print(json.dumps({"derive_key": derive, "derive_phase_key": phase, "secretbox": secretbox,
                  "spake2": spake, "nfc": nfc, "encoding": encoding}, indent=1))
