"""The Python half of tests/dilation_interop_python.rs: a dilated peer built on upstream's
own `w.dilate()` API (magic-wormhole 0.25.0), driven over stdin/stdout.

    uvx --with 'magic-wormhole[dilate]==0.25.0' --from magic-wormhole==0.25.0 \
        python tests/vectors/dilation_interop.py --relay-url ws://127.0.0.1:PORT/v1 [options]

What it does:

* creates a wormhole with `dilation=True`, allocates a code and prints `CODE <code>`;
* calls `w.dilate()`, prints `DILATED` once `when_dilated()` fires;
* listens for subprotocol `echo` and echoes every byte back (closing when the peer closes);
* opens its own `echo` subchannel to the peer, writes `--payload` deterministic bytes in
  paced chunks, checks they all come back, and prints `PY-OPEN-OK <n> <sha256>` (or
  `PY-OPEN-FAIL <why>`);
* with `--kill-at N`, drops its current L3 connection once after N echoed bytes have come
  back, to force a reconnection from the Python side (prints `PY-KILLED`);
* exits (closing the wormhole) when stdin says `quit` or reaches EOF.

Lines starting with `#` are diagnostics (status updates) for a human reading the log.
"""
import argparse
import hashlib
import sys

from twisted.internet import reactor, defer, task, stdio
from twisted.internet.protocol import Factory, Protocol
from twisted.protocols.basic import LineReceiver

import wormhole

APPID = "lothar.com/wormhole/text-or-file-xfer"


def out(line):
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def pattern(n):
    return bytes((i * 31 + 5) % 256 for i in range(n))


class Echo(Protocol):
    def dataReceived(self, data):
        self.transport.write(data)

    def connectionLost(self, why=None):
        out("# echo subchannel closed")


class Opener(Protocol):
    """Writes the payload in paced chunks and checks the echo."""

    def __init__(self, payload, done, kill):
        self.payload = payload
        self.received = bytearray()
        self.done = done
        self.kill = kill

    def connectionMade(self):
        chunks = [self.payload[i:i + 65536] for i in range(0, len(self.payload), 65536)]

        def write_next():
            if chunks:
                self.transport.write(chunks.pop(0))
                reactor.callLater(0.005, write_next)
        write_next()

    def dataReceived(self, data):
        self.received += data
        self.kill(len(self.received))
        if len(self.received) >= len(self.payload):
            self.transport.loseConnection()

    def connectionLost(self, why=None):
        if bytes(self.received) == self.payload:
            digest = hashlib.sha256(self.received).hexdigest()
            out(f"PY-OPEN-OK {len(self.received)} {digest}")
        else:
            out(f"PY-OPEN-FAIL got {len(self.received)} bytes, expected {len(self.payload)}")
        if not self.done.called:
            self.done.callback(None)


class Control(LineReceiver):
    delimiter = b"\n"

    def __init__(self, quit):
        self.quit = quit

    def lineReceived(self, line):
        if line.strip() == b"quit" and not self.quit.called:
            self.quit.callback(None)

    def connectionLost(self, why=None):
        if not self.quit.called:
            self.quit.callback(None)


@defer.inlineCallbacks
def main(reactor, args):
    w = wormhole.create(APPID, args.relay_url, reactor, dilation=True)
    w.allocate_code(2)
    code = yield w.get_code()
    out(f"CODE {code}")
    yield w.get_versions()

    def status(s):
        out(f"# status {s}")

    dw = w.dilate(transit_relay_location=args.transit_relay, no_listen=args.no_listen,
                  on_status_update=status)
    yield dw.listener_for("echo").listen(Factory.forProtocol(Echo))
    yield dw.when_dilated()
    out("DILATED")

    killed = []

    def maybe_kill(received):
        if args.kill_at and not killed and received >= args.kill_at:
            killed.append(True)
            out("PY-KILLED")
            dw._manager._connection.disconnect()  # private: forces a new generation

    opened = defer.Deferred()
    if args.payload:
        factory = Factory()
        factory.protocol = lambda: Opener(pattern(args.payload), opened, maybe_kill)
        yield dw.connector_for("echo").connect(factory)
    else:
        opened.callback(None)

    quit = defer.Deferred()
    stdio.StandardIO(Control(quit))
    yield opened
    yield quit
    yield w.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--relay-url", required=True)
    parser.add_argument("--transit-relay", default=None)
    parser.add_argument("--no-listen", action="store_true")
    parser.add_argument("--payload", type=int, default=1024 * 1024)
    parser.add_argument("--kill-at", type=int, default=0)
    task.react(main, (parser.parse_args(),))
