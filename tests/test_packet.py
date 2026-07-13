"""IP and TCP encoding, and the checksums -- checked against a known value."""

import pytest

from tcpstack.packet import (ACK, FIN, SYN, IPv4, TCP, checksum)


def test_checksum_matches_the_canonical_example():
    # The IPv4 header from Wikipedia's checksum article, checksum field zeroed.
    # The documented answer is 0xb861. If this is right, the arithmetic is right.
    header = bytes.fromhex("45000073000040004011" + "0000" + "c0a80001c0a800c7")
    assert checksum(header) == 0xB861


def test_a_header_with_its_checksum_filled_in_sums_to_zero():
    # That is the whole point of the checksum: the receiver sums the lot,
    # including the checksum field, and gets zero if nothing was corrupted.
    header = bytes.fromhex("45000073000040004011" + "b861" + "c0a80001c0a800c7")
    assert checksum(header) == 0


def test_ipv4_roundtrips():
    ip = IPv4("10.0.0.1", "10.0.0.2", b"payload")
    back = IPv4.decode(ip.encode())
    assert (back.src, back.dst, back.payload) == ("10.0.0.1", "10.0.0.2", b"payload")


def test_ipv4_header_checksum_is_valid_on_the_wire():
    raw = IPv4("192.168.1.1", "192.168.1.2", b"x" * 40).encode()
    assert checksum(raw[:20]) == 0


def test_tcp_roundtrips():
    seg = TCP(1234, 80, seq=1000, ack=2000, flags=SYN | ACK, payload=b"hi")
    back = TCP.decode(seg.encode("10.0.0.1", "10.0.0.2"))
    assert (back.src_port, back.dst_port) == (1234, 80)
    assert (back.seq, back.ack) == (1000, 2000)
    assert back.syn and back.ack_flag and not back.fin
    assert back.payload == b"hi"


def test_tcp_checksum_covers_the_pseudo_header():
    # A correct checksum verifies against the same src/dst it was built with...
    raw = TCP(40000, 80, seq=1, flags=ACK, payload=b"GET /").encode("1.1.1.1", "2.2.2.2")
    assert TCP.decode(raw).verify_checksum("1.1.1.1", "2.2.2.2", raw)
    # ...and fails against a different destination, because the destination
    # address is folded into the checksum. That cross-layer check is the point.
    assert not TCP.decode(raw).verify_checksum("1.1.1.1", "9.9.9.9", raw)


def test_corruption_is_detected():
    raw = bytearray(TCP(1, 2, flags=ACK, payload=b"important").encode("1.1.1.1", "2.2.2.2"))
    raw[24] ^= 0xFF          # flip a bit in the payload
    assert not TCP.decode(bytes(raw)).verify_checksum("1.1.1.1", "2.2.2.2", bytes(raw))


def test_flag_string_is_readable():
    assert TCP(1, 2, flags=SYN).flag_str() == "SYN"
    assert TCP(1, 2, flags=SYN | ACK).flag_str() == "SYN|ACK"
    assert TCP(1, 2, flags=FIN | ACK).flag_str() == "ACK|FIN"
