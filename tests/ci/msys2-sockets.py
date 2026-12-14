"""Exercise local MSYS Python sockets without contacting external hosts."""

import asyncio
import inspect
import socket
import sys
import traceback


def step(name, operation, *args):
    print("start", name, flush=True)
    result = operation(*args)
    print("ok", name, flush=True)
    return result


def exchange(sender, receiver):
    sender.settimeout(3)
    receiver.settimeout(3)
    step("send", sender.sendall, b"x")
    if step("recv", receiver.recv, 1) != b"x":
        raise RuntimeError("unexpected payload")


def pair():
    left, right = step("socketpair", socket.socketpair)
    with left, right:
        print("family", repr(left.family), repr(right.family))
        exchange(left, right)


async def tick():
    await asyncio.sleep(0)
    print("event loop", type(asyncio.get_running_loop()).__name__)


def event_loop():
    step("asyncio.run", asyncio.run, tick())


def loopback():
    family = socket.AF_INET
    print("family", repr(family))
    with step("listener.socket", socket.socket, family, socket.SOCK_STREAM) as listener:
        listener.settimeout(3)
        step("bind", listener.bind, ("127.0.0.1", 0))
        address = step("getsockname", listener.getsockname)
        step("listen", listener.listen, 1)
        with step("client.socket", socket.socket, family, socket.SOCK_STREAM) as client:
            client.settimeout(3)
            step("connect", client.connect, address)
            accepted, peer = step("accept", listener.accept)
            with accepted:
                if peer != client.getsockname():
                    raise RuntimeError("unexpected loopback peer")
                exchange(client, accepted)


print(sys.version, sys.platform, flush=True)
print("socketpair", socket.socketpair.__module__, inspect.signature(socket.socketpair), flush=True)
print("AF_UNIX", repr(getattr(socket, "AF_UNIX", None)), "AF_INET", repr(socket.AF_INET), flush=True)
try:
    {"socketpair": pair, "asyncio": event_loop, "loopback": loopback}[sys.argv[1]]()
except Exception as error:
    print(type(error).__name__, "errno", getattr(error, "errno", None),
          "winerror", getattr(error, "winerror", None), str(error), file=sys.stderr)
    traceback.print_exc()
    sys.exit(1)
print("PROBE-PASS")
