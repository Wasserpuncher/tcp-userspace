"""A full HTTP request and response, over the in-memory link.

Drives the same exchange the TUN demo does with real curl -- SYN, request,
response, teardown -- but through the testable link, so the whole thing runs in
CI with no root and no TUN device. Then, over a lossy link, checks the response
still arrives intact.
"""

import random

import pytest

from tcpstack.connection import Connection, State
from tcpstack.httpd import http_response
from tcpstack.link import Link
from tests.test_connection import make_pair, pump, pump_lossy, handshake, handshake_lossy


def serve_side(server: Connection) -> list:
    """The server's application logic, factored out of the TUN loop: once a
    request header has fully arrived, reply and close."""
    out = []
    if server.state == State.ESTABLISHED and b"\r\n\r\n" in server.data and not server._closing:
        server._closing = True
        out += server.send(http_response())
        out += server.close()
    return out


def test_http_get_and_response_over_a_perfect_link():
    link = Link()
    client, server = make_pair()
    handshake(link, client, server)

    request = b"GET / HTTP/1.1\r\nHost: 10.9.0.2\r\n\r\n"
    for seg in client.send(request):
        link.send("a", seg)

    for _ in range(50):
        pump(link, client, server)
        for seg in serve_side(server):
            link.send("b", seg)
        if link.idle():
            break

    assert server.data == request
    assert client.data.startswith(b"HTTP/1.1 200 OK")
    assert b"TCP stack written in Python" in client.data


@pytest.mark.parametrize("seed", range(8))
def test_http_response_survives_a_lossy_link(seed):
    link = Link(drop=0.25, reorder=0.20, duplicate=0.10, rng=random.Random(seed))
    client, server = make_pair()
    handshake_lossy(link, client, server)

    request = b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n"
    for seg in client.send(request):
        link.send("a", seg)

    response = http_response()
    for _ in range(800):
        pump_lossy(link, client, server)
        for seg in serve_side(server):
            link.send("b", seg)
        for seg in client.poll_retransmit():
            link.send("a", seg)
        for seg in server.poll_retransmit():
            link.send("b", seg)
        if client.data == response:
            break

    assert client.data == response, f"seed {seed}: got {len(client.data)}/{len(response)} bytes"
