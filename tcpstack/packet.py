"""IPv4 and TCP, encoded and decoded by hand.

Two headers, both with a checksum, and the TCP checksum is the fiddly one: it
is computed not just over the TCP header and data but over a *pseudo-header*
made of fields borrowed from the IP layer -- source address, destination
address, protocol and TCP length. That is a deliberate cross-layer check, so
that a segment delivered to the wrong host or protocol fails the checksum
instead of being quietly accepted. Get the pseudo-header wrong and every
checksum you compute is wrong, which is a great way to have the peer silently
drop every segment you send.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

PROTO_TCP = 6

# TCP flag bits.
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10


def checksum(data: bytes) -> int:
    """The internet checksum (RFC 1071): one's-complement sum of 16-bit words."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


@dataclass
class IPv4:
    src: str
    dst: str
    payload: bytes = b""
    proto: int = PROTO_TCP
    ttl: int = 64
    ident: int = 0

    def encode(self) -> bytes:
        ihl = 5
        ver_ihl = (4 << 4) | ihl
        total_len = ihl * 4 + len(self.payload)
        header = struct.pack(
            ">BBHHHBBH4s4s",
            ver_ihl, 0, total_len, self.ident, 0, self.ttl, self.proto, 0,
            _ip_to_bytes(self.src), _ip_to_bytes(self.dst),
        )
        chk = checksum(header)
        header = header[:10] + struct.pack(">H", chk) + header[12:]
        return header + self.payload

    @staticmethod
    def decode(data: bytes) -> "IPv4":
        ver_ihl = data[0]
        ihl = (ver_ihl & 0x0F) * 4
        total_len, ident = struct.unpack_from(">HH", data, 2)
        ttl, proto = data[8], data[9]
        src = _bytes_to_ip(data[12:16])
        dst = _bytes_to_ip(data[16:20])
        return IPv4(src, dst, data[ihl:total_len], proto, ttl, ident)


@dataclass
class TCP:
    src_port: int
    dst_port: int
    seq: int = 0
    ack: int = 0
    flags: int = 0
    window: int = 65535
    payload: bytes = b""
    options: bytes = b""

    def _pseudo_header(self, src: str, dst: str, seg_len: int) -> bytes:
        return struct.pack(">4s4sBBH", _ip_to_bytes(src), _ip_to_bytes(dst),
                           0, PROTO_TCP, seg_len)

    def encode(self, src: str, dst: str) -> bytes:
        opts = self.options
        if len(opts) % 4:
            opts += b"\x00" * (4 - len(opts) % 4)      # options are 32-bit padded
        data_offset = 5 + len(opts) // 4
        header = struct.pack(
            ">HHIIBBHHH",
            self.src_port, self.dst_port, self.seq, self.ack,
            data_offset << 4, self.flags, self.window, 0, 0,
        )
        segment = header + opts + self.payload
        pseudo = self._pseudo_header(src, dst, len(segment))
        chk = checksum(pseudo + segment)
        segment = segment[:16] + struct.pack(">H", chk) + segment[18:]
        return segment

    @staticmethod
    def decode(data: bytes) -> "TCP":
        (src_port, dst_port, seq, ack, off_flags_hi, flags,
         window, _chk, _urg) = struct.unpack_from(">HHIIBBHHH", data, 0)
        data_offset = (off_flags_hi >> 4) * 4
        options = data[20:data_offset]
        return TCP(src_port, dst_port, seq, ack, flags, window,
                   data[data_offset:], options)

    def verify_checksum(self, src: str, dst: str, raw: bytes) -> bool:
        pseudo = self._pseudo_header(src, dst, len(raw))
        return checksum(pseudo + raw) == 0

    # -- readable flag helpers -------------------------------------------

    @property
    def syn(self) -> bool: return bool(self.flags & SYN)
    @property
    def ack_flag(self) -> bool: return bool(self.flags & ACK)
    @property
    def fin(self) -> bool: return bool(self.flags & FIN)
    @property
    def rst(self) -> bool: return bool(self.flags & RST)

    def flag_str(self) -> str:
        names = [(SYN, "SYN"), (ACK, "ACK"), (FIN, "FIN"),
                 (RST, "RST"), (PSH, "PSH")]
        return "|".join(n for bit, n in names if self.flags & bit) or "-"


def _ip_to_bytes(addr: str) -> bytes:
    return bytes(int(p) for p in addr.split("."))


def _bytes_to_ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)
