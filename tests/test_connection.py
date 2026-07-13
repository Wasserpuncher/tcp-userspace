"""Two from-scratch TCP stacks, talking to each other.

The interesting tests run the whole conversation -- handshake, data, teardown --
across a Link that drops, reorders and duplicates segments. Reliable delivery
over an unreliable channel is the entire promise of TCP, so that is what gets
tested: whatever the channel does to the segments, the bytes arrive in order and
exactly once.
"""

import random

import pytest

from tcpstack.connection import Connection, State
from tcpstack.link import Link


def make_pair():
    client = Connection(local_port=40000, remote_port=80, is_client=True, iss=1000)
    server = Connection(local_port=80, remote_port=40000, is_client=False, iss=9000)
    server.listen()
    return client, server


def pump(link, client, server, max_rounds=200):
    """Move segments back and forth until the link goes quiet."""
    for _ in range(max_rounds):
        for seg in link.deliver_to_b():
            for reply in server.on_segment(seg):
                link.send("b", reply)
        for seg in link.deliver_to_a():
            for reply in client.on_segment(seg):
                link.send("a", reply)
        if link.idle():
            break


def handshake(link, client, server):
    link.send("a", client.connect())          # SYN
    pump(link, client, server)


def test_three_way_handshake_reaches_established():
    link = Link()
    client, server = make_pair()
    handshake(link, client, server)
    assert client.state == State.ESTABLISHED
    assert server.state == State.ESTABLISHED
    # Sequence numbers must line up: each side expects the other's next byte.
    assert client.rcv_nxt == (server.iss + 1) & 0xFFFFFFFF
    assert server.rcv_nxt == (client.iss + 1) & 0xFFFFFFFF


def test_data_transfer_over_a_perfect_link():
    link = Link()
    client, server = make_pair()
    handshake(link, client, server)

    payload = b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"
    for seg in client.send(payload):
        link.send("a", seg)
    pump(link, client, server)

    assert server.data == payload


def test_bidirectional_transfer():
    link = Link()
    client, server = make_pair()
    handshake(link, client, server)

    for seg in client.send(b"ping"):
        link.send("a", seg)
    pump(link, client, server)
    for seg in server.send(b"pong response"):
        link.send("b", seg)
    pump(link, client, server)

    assert server.data == b"ping"
    assert client.data == b"pong response"


@pytest.mark.parametrize("seed", range(12))
def test_reliable_delivery_over_a_lossy_link(seed):
    """The real test. Drop 30 %, reorder 20 %, duplicate 10 % -- and still get
    every byte, in order, exactly once. Retransmission is what makes this work,
    so we resend the unacknowledged queue between rounds."""
    rng = random.Random(seed)
    link = Link(drop=0.30, reorder=0.20, duplicate=0.10, rng=rng)
    client, server = make_pair()
    handshake_lossy(link, client, server)

    assert client.state == State.ESTABLISHED
    assert server.state == State.ESTABLISHED

    message = b"".join(f"chunk-{i:03d};".encode() for i in range(20))
    # Send it in several segments, the way a real send would be chopped up.
    for i in range(0, len(message), 16):
        for seg in client.send(message[i:i + 16]):
            link.send("a", seg)

    # Pump with retransmission until the whole message has arrived.
    for _ in range(500):
        pump_lossy(link, client, server)
        if server.data == message:
            break
        for seg in client.poll_retransmit():
            link.send("a", seg)
        for seg in server.poll_retransmit():
            link.send("b", seg)

    assert server.data == message, (
        f"seed {seed}: got {len(server.data)}/{len(message)} bytes "
        f"(dropped={link.dropped}, reordered={link.reordered}, dup={link.duplicated})"
    )


def test_three_hundred_connections_over_a_hostile_link():
    """The number the README leads with, as a test.

    300 connections over a link that drops 35 %, reorders 25 % and duplicates
    15 %. Every one of them has to deliver every byte, in order, exactly once.
    Kept as one test rather than 300 parametrized cases because the claim is
    about the aggregate: not one of them is allowed to fail.
    """
    message = b"".join(f"chunk-{i:03d};".encode() for i in range(20))
    dropped = 0
    failures = []

    for seed in range(300):
        link = Link(drop=0.35, reorder=0.25, duplicate=0.15,
                    rng=random.Random(seed))
        client, server = make_pair()
        handshake_lossy(link, client, server)

        if client.state != State.ESTABLISHED or server.state != State.ESTABLISHED:
            failures.append(f"seed {seed}: handshake never completed")
            continue

        for i in range(0, len(message), 16):
            for seg in client.send(message[i:i + 16]):
                link.send("a", seg)

        for _ in range(500):
            pump_lossy(link, client, server)
            if server.data == message:
                break
            for seg in client.poll_retransmit():
                link.send("a", seg)
            for seg in server.poll_retransmit():
                link.send("b", seg)

        if server.data != message:
            failures.append(
                f"seed {seed}: {len(server.data)}/{len(message)} bytes")
        dropped += link.dropped

    assert not failures, f"{len(failures)}/300 connections failed: {failures[:5]}"
    # The link has to have actually been hostile, or the test proves nothing.
    assert dropped > 5000, f"only {dropped} segments dropped -- link too kind"


def handshake_lossy(link, client, server):
    link.send("a", client.connect())
    for _ in range(100):
        pump_lossy(link, client, server)
        if client.state == State.ESTABLISHED and server.state == State.ESTABLISHED:
            return
        for seg in client.poll_retransmit():
            link.send("a", seg)
        for seg in server.poll_retransmit():
            link.send("b", seg)


def pump_lossy(link, client, server, rounds=6):
    for _ in range(rounds):
        for seg in link.deliver_to_b():
            for reply in server.on_segment(seg):
                link.send("b", reply)
        for seg in link.deliver_to_a():
            for reply in client.on_segment(seg):
                link.send("a", reply)
