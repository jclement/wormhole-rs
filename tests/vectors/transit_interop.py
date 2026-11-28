"""Python end of the transit interop test (tests/transit_interop_python.rs, #[ignore]d).

Runs upstream's TransitSender/TransitReceiver against wormhole-rs, exchanging the "transit"
messages over stdin/stdout instead of a wormhole:

    uvx --from magic-wormhole==0.25.0 python tests/vectors/transit_interop.py ROLE KEY_HEX RELAY NO_LISTEN

ROLE is "sender" or "receiver" (Python's role), KEY_HEX the 32-byte transit key, RELAY a
"tcp:host:port" relay or "-" for none, NO_LISTEN "1" to skip the listener (relay-only).

Protocol on stdout (one JSON object per line): our transit message, then
{"connected": "<description>"}. On stdin: the Rust side's transit message. Over the
record pipe: every record received is sent back reversed, until a record b"bye", which is
answered with b"done".
"""
import json
import sys
from binascii import unhexlify

from twisted.internet import defer, task, threads
from wormhole.transit import TransitReceiver, TransitSender


@defer.inlineCallbacks
def main(reactor, role, key_hex, relay, no_listen):
    cls = TransitSender if role == "sender" else TransitReceiver
    transit = cls(None if relay == "-" else relay, no_listen=(no_listen == "1"), reactor=reactor)
    # Set the key before get_connection_hints() starts the listener, as upstream's own CLI
    # effectively does (cmd_receive sets it first; cmd_send sets it in the same reactor turn,
    # before the peer can have the hints). Setting it later lets our connections reach a
    # keyless listener, which hangs them without a handshake and hides real bugs behind a
    # single remaining path.
    transit.set_transit_key(unhexlify(key_hex))
    hints = yield transit.get_connection_hints()
    print(json.dumps({"abilities-v1": transit.get_connection_abilities(), "hints-v1": hints}), flush=True)
    line = yield threads.deferToThread(sys.stdin.readline)
    transit.add_connection_hints(json.loads(line).get("hints-v1", []))
    pipe = yield transit.connect()
    print(json.dumps({"connected": pipe.describe()}), flush=True)
    while True:
        record = yield pipe.receive_record()
        if record == b"bye":
            break
        pipe.send_record(record[::-1])
    pipe.send_record(b"done")
    # Let the last record drain before closing the socket.
    yield task.deferLater(reactor, 0.5, lambda: None)
    pipe.close()


if __name__ == "__main__":
    task.react(main, sys.argv[1:])
