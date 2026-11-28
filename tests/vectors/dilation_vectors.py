"""Generate known-answer vectors for wormhole-rs's dilation layer from the Python reference.

Run from the repo root:

    uvx --with 'magic-wormhole[dilate]==0.25.0' --from magic-wormhole==0.25.0 \
        python tests/vectors/dilation_vectors.py > tests/vectors/dilation.json

Everything goes through upstream's own code: `wormhole._key.derive_key` for the dilation
key, `connector.build_sided_relay_handshake`, `connector.build_noise` (the `noiseprotocol`
package) and the real `_Framer`/`_Record` state machines from `_dilation/connection.py`
writing into a fake transport, so the Rust tests compare against the exact bytes Python puts
on the wire. Noise ephemerals are pinned with `set_keypair_from_private_bytes` so the
handshake is reproducible; Rust pins the same ones with snow's
`fixed_ephemeral_key_for_testing_only`.
"""
import json
from binascii import hexlify

from twisted.internet.interfaces import ITransport
from zope.interface import implementer

from wormhole._key import derive_key
from wormhole._dilation import connector, manager
from wormhole._dilation.connection import (
    _Framer, _Record, encode_record, parse_record,
    KCM, Ping, Pong, Open, Data, Close, Ack,
)
from wormhole._dilation.roles import LEADER, FOLLOWER
from wormhole.util import dict_to_bytes
from noise.connection import Keypair

PAKE_KEY = bytes(range(32))           # stands in for the SPAKE2 output
SIDE = "0123456789abcdef"             # dilation sides are 8 random bytes, hex
LEADER_EPHEMERAL = bytes([0x11] * 32)
FOLLOWER_EPHEMERAL = bytes([0x22] * 32)


def h(b):
    return hexlify(b).decode("ascii")


@implementer(ITransport)
class Capture:
    """Just enough of a Twisted transport for _Framer: remembers what was written."""

    def __init__(self):
        self.written = b""

    def write(self, data):
        self.written += data

    def take(self):
        data, self.written = self.written, b""
        return data


def make_side(role, dilation_key, ephemeral):
    noise = connector.build_noise()
    noise.set_psks(dilation_key)
    if role is LEADER:
        noise.set_as_initiator()
        out_prologue, in_prologue = connector.PROLOGUE_LEADER, connector.PROLOGUE_FOLLOWER
    else:
        noise.set_as_responder()
        out_prologue, in_prologue = connector.PROLOGUE_FOLLOWER, connector.PROLOGUE_LEADER
    noise.set_keypair_from_private_bytes(Keypair.EPHEMERAL, ephemeral)
    transport = Capture()
    framer = _Framer(transport, out_prologue, in_prologue)
    record = _Record(framer, noise, role)
    if role is LEADER:
        record.set_role_leader()
    else:
        record.set_role_follower()
    return transport, record


def feed(record, data):
    return list(record.add_and_unframe(data))


def connection_vectors(dilation_key):
    """One complete L2 conversation, byte for byte, in the order Python produces it."""
    lt, leader = make_side(LEADER, dilation_key, LEADER_EPHEMERAL)
    ft, follower = make_side(FOLLOWER, dilation_key, FOLLOWER_EPHEMERAL)
    steps = []

    leader.connectionMade()
    follower.connectionMade()
    leader_prologue, follower_prologue = lt.take(), ft.take()
    steps.append({"from": "leader", "what": "prologue", "bytes": h(leader_prologue)})
    steps.append({"from": "follower", "what": "prologue", "bytes": h(follower_prologue)})

    # The leader sends its Noise handshake as soon as it sees the follower's prologue.
    assert feed(leader, follower_prologue) == []
    steps.append({"from": "leader", "what": "noise handshake 1", "bytes": h(lt.take())})
    # The follower reads the prologue and handshake together, answers, and sends its KCM.
    tokens = feed(follower, leader_prologue + bytes.fromhex(steps[-1]["bytes"]))
    assert len(tokens) == 1  # the Handshake token
    follower.send_record(KCM())
    reply = ft.take()
    steps.append({"from": "follower", "what": "noise handshake 2 + KCM", "bytes": h(reply)})
    tokens = feed(leader, reply)
    assert [type(t).__name__ for t in tokens] == ["Handshake", "KCM"], tokens

    # After selection the leader sends its KCM, then ordinary records flow both ways.
    leader_records = [KCM(), Ping(b"\x01\x02\x03\x04"), Open(0, 1, "echo"),
                      Data(1, 1, b"hello"), Close(2, 1)]
    for r in leader_records:
        leader.send_record(r)
        steps.append({"from": "leader", "what": type(r).__name__, "bytes": h(lt.take())})
    big = Data(3, 1, bytes(i % 251 for i in range(70000)))  # needs two Noise messages
    leader.send_record(big)
    steps.append({"from": "leader", "what": "Data 70000 bytes", "bytes": h(lt.take()),
                  "payload_len": len(big.data)})
    follower_records = [Pong(b"\x01\x02\x03\x04"), Ack(0), Ack(1)]
    for r in follower_records:
        follower.send_record(r)
        steps.append({"from": "follower", "what": type(r).__name__, "bytes": h(ft.take())})

    # Check the follower really decodes what the leader sent (sanity for the vectors).
    leader_bytes = b"".join(bytes.fromhex(s["bytes"]) for s in steps[4:10])
    decoded = feed(follower, leader_bytes)
    assert decoded == leader_records + [big], decoded
    return steps


def record_vectors():
    records = [KCM(), Ping(b"\xde\xad\xbe\xef"), Pong(b"\x00\x00\x00\x00"),
               Open(7, 0x01020304, "fowl"), Open(8, 3, ""), Data(9, 3, b""),
               Data(4294967295, 4294967294, b"payload"), Close(10, 3), Ack(10)]
    out = []
    for r in records:
        encoded = encode_record(r)
        assert parse_record(encoded) == r
        fields = {k: (h(v) if isinstance(v, bytes) else v) for k, v in r._asdict().items()}
        out.append({"type": type(r).__name__, "fields": fields, "encoded": h(encoded)})
    return out


def shared_version_vectors():
    cases = [(["ged"], ["ged"]), (["ged"], []), (["ged"], ["highdrake", "ged"]),
             (["a", "b", "c"], ["c", "b"]), (["a"], ["b"])]
    return [{"ours": o, "theirs": t, "best": manager._find_shared_versions(o, t)}
            for o, t in cases]


def main():
    dilation_key = derive_key(PAKE_KEY, b"dilation-v1", 32)
    versions_body = dict_to_bytes({
        "can-dilate": manager.DILATION_VERSIONS,
        "dilation-abilities": connector.Connector.get_connection_abilities(),
        "app_versions": {},
    })
    print(json.dumps({
        "pake_key": h(PAKE_KEY),
        "dilation_key": h(dilation_key),
        "side": SIDE,
        "relay_handshake": h(connector.build_sided_relay_handshake(dilation_key, SIDE)),
        "prologue_leader": h(connector.PROLOGUE_LEADER),
        "prologue_follower": h(connector.PROLOGUE_FOLLOWER),
        "noise_protocol": connector.NOISEPROTO.decode(),
        "leader_ephemeral": h(LEADER_EPHEMERAL),
        "follower_ephemeral": h(FOLLOWER_EPHEMERAL),
        "dilation_versions": manager.DILATION_VERSIONS,
        "dilation_abilities": connector.Connector.get_connection_abilities(),
        "version_body": versions_body.decode(),
        "shared_versions": shared_version_vectors(),
        "records": record_vectors(),
        "connection": connection_vectors(dilation_key),
    }, indent=1))


if __name__ == "__main__":
    main()
