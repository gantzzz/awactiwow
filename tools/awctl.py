#!/usr/bin/env python3
"""Control-link client for the awactiwow console (see ControlLink in src/cli/control_link.cpp).

The console listens on a local UNIX socket while a run is live. Scripts can
watch decrypted protocol events and send experiment commands without
rebuilding anything.

Examples (run on the Pi, in the repository directory):
  python3 awctl.py watch                     # follow all events
  python3 awctl.py watch preferencessync     # only lines containing a filter
  python3 awctl.py send 'cmd=ping'           # raw protocol line
  python3 awctl.py ld 6 01                   # LinkDirector DeviceLinkState=1
  python3 awctl.py ld 5 01                   # PreferWiFi=1 experiment
  python3 awctl.py app com.apple.private.alloy.pbbridge 11 0a0110 c

Event shapes: ev=app_rx / ev=pc_rx / ev=unknown_cid / ev=ld_tx / ev=app_tx
/ ev=pong / ev=err. Hex payloads are lowercase without separators.
"""

import argparse
import os
import socket
import sys

def _default_socket() -> str:
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        return os.path.join(xdg, "awactiwow", "ctl.sock")
    return os.path.join("/tmp/awactiwow-%d" % os.getuid(), "ctl.sock")


DEFAULT_SOCKET = os.environ.get("AW_CTL_SOCKET", _default_socket())


def connect(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    return sock


def pump(sock, needle):
    """Print lines from the socket until it closes."""
    buffer = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            print("console closed the control link", file=sys.stderr)
            return 1
        buffer += chunk
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            text = line.decode("utf-8", "replace")
            if needle is None or needle in text:
                print(text, flush=True)


def send_lines(path, lines, follow):
    sock = connect(path)
    for line in lines:
        sock.sendall((line + "\n").encode())
    if follow:
        return pump(sock, None)
    sock.close()
    return 0


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--socket", default=DEFAULT_SOCKET, help=f"default {DEFAULT_SOCKET}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_watch = sub.add_parser("watch", help="print events, optionally filtered by substring")
    p_watch.add_argument("filter", nargs="?", default=None)

    p_send = sub.add_parser("send", help="send raw protocol line(s)")
    p_send.add_argument("line", nargs="+")
    p_send.add_argument("--follow", action="store_true", help="keep printing events afterwards")

    p_ld = sub.add_parser("ld", help="send a LinkDirector announcement")
    p_ld.add_argument("type", type=lambda value: int(value, 0))
    p_ld.add_argument("value", nargs="?", default="", help="hex value bytes (optional)")

    p_app = sub.add_parser("app", help="send an IDS app frame on an established lane")
    p_app.add_argument("service")
    p_app.add_argument("type", type=lambda value: int(value, 0))
    p_app.add_argument("hex", nargs="?", default="")
    p_app.add_argument("transport", nargs="?", default="c", choices=["c", "d"])

    args = parser.parse_args()

    try:
        if args.command == "watch":
            return pump(connect(args.socket), args.filter)
        if args.command == "send":
            return send_lines(args.socket, args.line, args.follow)
        if args.command == "ld":
            send_lines(args.socket, [f"cmd=ld type={args.type} value={args.value}"], False)
            print("sent")
            return 0
        if args.command == "app":
            send_lines(
                args.socket,
                [f"cmd=app service={args.service} type={args.type} hex={args.hex} class={args.transport}"],
                False,
            )
            print("sent")
            return 0
    except (FileNotFoundError, ConnectionRefusedError, OSError) as error:
        print(f"control link unavailable ({error}); is the console running?", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
