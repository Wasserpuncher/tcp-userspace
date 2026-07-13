"""A TUN device: the one place the stack meets the real network.

A TUN device is a virtual network interface that, instead of a wire, has a file
descriptor. Whatever the kernel routes to it, you read(); whatever you write()
to it, the kernel treats as having arrived from the network. So a TUN device
lets a userspace program *be* a host on the network -- which is exactly what a
userspace TCP stack needs.

Creating one needs CAP_NET_ADMIN (root), which is why this file is separate from
the state machine and why the interesting tests don't touch it: the protocol
logic is verified over an in-memory link instead. This is the part you run
yourself, with the setup in the README.
"""

from __future__ import annotations

import fcntl
import os
import struct

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000          # no 4-byte packet-info prefix on each frame


class Tun:
    def __init__(self, name: str = "tun0"):
        self.fd = os.open("/dev/net/tun", os.O_RDWR)
        ifr = struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(self.fd, TUNSETIFF, ifr)
        self.name = name

    def read_packet(self) -> bytes:
        return os.read(self.fd, 65535)

    def write_packet(self, data: bytes) -> None:
        os.write(self.fd, data)

    def close(self) -> None:
        os.close(self.fd)

    def __enter__(self) -> "Tun":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
