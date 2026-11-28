"""Generate known-answer vectors for wormhole-rs's transit layer from the Python reference.

Run from the repo root:

    uvx --from magic-wormhole==0.25.0 python tests/vectors/transit_vectors.py > tests/vectors/transit.json

Everything here calls upstream's own functions (wormhole.transit, wormhole._hints,
wormhole.util.HKDF, nacl SecretBox), so the Rust tests compare against what Python actually
puts on the wire rather than against our reading of the docs.
"""
import json
from binascii import hexlify, unhexlify

import wormhole
from nacl.secret import SecretBox
from wormhole import transit
from wormhole._hints import encode_hint, parse_hint, parse_hint_argv, DirectTCPV1Hint, RelayV1Hint
from wormhole.util import HKDF

KEY = bytes(range(32))  # fixed transit key; any 32 bytes will do
SIDE = "0123456789abcdef"  # transit sides are 8 random bytes, hex


def h(b):
    return hexlify(b).decode("ascii")


def record_vectors(key, info, plaintexts):
    """Encrypt each plaintext exactly as Connection.send_record does, nonces counting from 0."""
    box = SecretBox(HKDF(key, SecretBox.KEY_SIZE, CTXinfo=info))
    out = []
    for n, pt in enumerate(plaintexts):
        nonce = unhexlify(f"{n:048x}")
        encrypted = box.encrypt(pt, nonce)
        length = unhexlify(f"{len(encrypted):08x}")
        out.append({"nonce": n, "plaintext": h(pt), "frame": h(length + encrypted)})
    return out


def hint_argv_vectors():
    cases = [
        "tcp:relay.example.org:4001",
        "tcp:10.0.0.1:4001",
        "tcp:[2001:db8::1]:4001",
        "tcp:host:4001:priority=2.5",
        "tcp:host:4001:priority=x",
        "tcp:host",
        "tcp:host:port",
        "udp:host:4001",
        "nocolon",
        "tcp:[nothex]:4001",
    ]
    out = []
    for c in cases:
        import io
        parsed = parse_hint_argv(c, stderr=io.StringIO())
        out.append({"input": c, "parsed": None if parsed is None else
                    {"hostname": parsed.hostname, "port": parsed.port, "priority": parsed.priority}})
    return out


def main():
    plaintexts = [b"", b"hello", b"\x00" * 100, bytes(range(256)) * 4]
    vectors = {
        "generator": f"magic-wormhole {wormhole.__version__}",
        "transit_key": h(KEY),
        "side": SIDE,
        "sender_handshake": h(transit.build_sender_handshake(KEY)),
        "receiver_handshake": h(transit.build_receiver_handshake(KEY)),
        "relay_handshake": h(transit.build_sided_relay_handshake(KEY, SIDE)),
        "sender_records": record_vectors(KEY, b"transit_record_sender_key", plaintexts),
        "receiver_records": record_vectors(KEY, b"transit_record_receiver_key", plaintexts),
        "hint_argv": hint_argv_vectors(),
        # What Python sends for a typical transit message: one direct hint and the default relay.
        "encoded_hints": [
            encode_hint(DirectTCPV1Hint("192.168.1.5", 40000, 0.0)),
            encode_hint(RelayV1Hint((DirectTCPV1Hint("transit.magic-wormhole.io", 4001, 0.0),))),
        ],
        "abilities": transit.Common(None).get_connection_abilities(),
    }
    print(json.dumps(vectors, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
