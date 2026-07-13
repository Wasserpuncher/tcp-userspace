"""A one-file HTTP server running on the from-scratch TCP stack.

This is the demo that makes the point: run it as root against a TUN device,
then point a real `curl` at it. curl has no idea it isn't talking to the kernel.
Every SYN, ACK, sequence number and FIN in that conversation is handled by the
Python in tcpstack/, not by Linux.

The event loop is deliberately small: read a packet from the TUN device, decode
the IP and TCP headers, feed the segment to the right Connection, and write back
whatever segments the Connection wants to send. A SYN with no connection yet
starts a new one; a request that ends with a blank line gets an HTTP reply.
"""

from __future__ import annotations

import sys

from .connection import Connection, State
from .packet import ACK, FIN, PSH, RST, SYN, IPv4, TCP


BODY = (
    b"<!doctype html><meta charset=utf-8>"
    b"<title>tcp-userspace</title>"
    b"<h1>Served by a TCP stack written in Python</h1>"
    b"<p>Every packet in this response was handled in userspace: the handshake,"
    b" the sequence numbers, the retransmits, the teardown. The kernel only"
    b" moved bytes to and from a TUN device.</p>"
)


def http_response() -> bytes:
    return (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"Content-Length: " + str(len(BODY)).encode() + b"\r\n"
        b"Connection: close\r\n"
        b"\r\n" + BODY
    )


def serve(tun, our_ip: str, port: int = 8080) -> None:
    """Blocking event loop over a TUN device. Handles one connection at a time,
    which is all a demo needs."""
    conns: dict[tuple, Connection] = {}

    while True:
        raw = tun.read_packet()
        if not raw or raw[0] >> 4 != 4:            # IPv4 only
            continue
        ip = IPv4.decode(raw)
        if ip.proto != 6:
            continue
        seg = TCP.decode(ip.payload)
        if not seg.verify_checksum(ip.src, ip.dst, ip.payload):
            continue
        if seg.dst_port != port:
            continue

        key = (ip.src, seg.src_port)
        conn = conns.get(key)

        if seg.syn and not seg.ack_flag and conn is None:
            conn = Connection(local_port=port, remote_port=seg.src_port, is_client=False)
            conn.listen()
            conns[key] = conn

        if conn is None:
            continue

        replies = conn.on_segment(seg)

        # Once a full request header has arrived, answer it and close.
        if conn.state == State.ESTABLISHED and b"\r\n\r\n" in conn.data and not conn._closing:
            conn._closing = True
            replies += conn.send(http_response())
            replies += conn.close()

        for reply in replies:
            out = IPv4(src=our_ip, dst=ip.src,
                       payload=reply.encode(our_ip, ip.src))
            tun.write_packet(out.encode())

        if conn.state in (State.TIME_WAIT, State.LAST_ACK, State.CLOSED):
            conns.pop(key, None)


def main(argv: list[str] | None = None) -> int:
    import argparse
    from .tun import Tun

    p = argparse.ArgumentParser(prog="tcpstack.httpd",
                                description="HTTP server on a from-scratch TCP stack.")
    p.add_argument("--dev", default="tun0")
    p.add_argument("--ip", default="10.9.0.2", help="the address this stack answers on")
    p.add_argument("--port", type=int, default=8080)
    args = p.parse_args(argv)

    print(f"serving on {args.ip}:{args.port} via {args.dev}")
    print(f"try:  curl http://{args.ip}:{args.port}/")
    with Tun(args.dev) as tun:
        serve(tun, args.ip, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
