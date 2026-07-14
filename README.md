# tcp-userspace

**A TCP stack in pure Python. `curl` talks to it and never notices the kernel isn't involved.**

TCP is not a kernel feature. It is a protocol — a state machine, two sequence
numbers, and a rule that you keep resending until the other side admits it got
your bytes. This implements that from scratch, on top of a TUN device, so a
normal `curl http://10.9.0.2:8080/` gets its answer from Python: the handshake,
the sequence numbers, the retransmits and the teardown are all handled in
userspace. The kernel only moves bytes to and from a virtual interface.

## The one number that matters

Reliability is the whole promise of TCP, and the honest way to test it is to
take reliability *away from the channel* and see if the endpoints rebuild it.
So the test harness runs two from-scratch stacks against each other over a link
that is actively hostile:

```
300 connections, each over a link that drops 35%, reorders 25%, duplicates 15%
7,220 segments thrown away in flight
every byte delivered, in order, exactly once — 0 failures
```

That paragraph is a test, not a claim: `test_three_hundred_connections_over_a_hostile_link`
runs exactly those 300 connections on every CI run.

Drop more than a third of every segment, shuffle a quarter of the rest,
duplicate a sixth — and the file still arrives whole. That only works because
every unacknowledged byte is held and resent until an ACK for it comes back,
which is the one thing TCP does that a raw datagram socket does not.

```console
$ python -m pytest -q
33 passed
```

## curl doesn't know

<!-- readme-check: skip=needs-root-and-a-tun-device -->
```console
# terminal 1 — bring up a TUN device and run the server (needs root)
$ sudo ip tuntap add dev tun0 mode tun
$ sudo ip addr add 10.9.0.1/24 dev tun0
$ sudo ip link set tun0 up
$ sudo python -m tcpstack.httpd --dev tun0 --ip 10.9.0.2

# terminal 2 — a completely ordinary curl
$ curl http://10.9.0.2:8080/
<h1>Served by a TCP stack written in Python</h1>
```

`curl` opens a socket, does a three-way handshake, sends a request and reads a
reply exactly as it always does. On the other end there is no kernel TCP — there
is a `while` loop reading IP packets off a file descriptor and a Python object
tracking sequence numbers.

## How it fits together

Three layers, and only the last one touches root:

```
packet.py       IPv4 + TCP: encode, decode, and the checksums
connection.py   the RFC 793 state machine + retransmission — the reliability
tun.py          the TUN device — the only part that needs CAP_NET_ADMIN
httpd.py        a demo HTTP server that runs on top of the above
```

The state machine never touches the network. It consumes segments and produces
segments; something else moves them. In production that something is the TUN
device; in the tests it is an in-memory `Link` that can be told to drop and
reorder. **That separation is the whole trick** — it lets the hard part,
behaviour under loss, be tested deterministically with no root and no device.

## The parts that bite

Every one is a real correctness issue, and each has a test:

- **SYN and FIN each consume a sequence number**, even though they carry no
  data. Forget it and every ACK number is off by one for the rest of the
  connection.
- **A lost final ACK hangs the handshake.** If the client's ACK is dropped, the
  server retransmits its SYN+ACK — and the client, already ESTABLISHED, has to
  *re-ACK* it, or the server sits in SYN_RECEIVED forever. This was a real bug;
  the fix is a test. (It's the reason 5 of the first 12 lossy seeds failed.)
- **Out-of-order segments must be buffered, not dropped.** A segment that
  arrives early is held until the gap ahead of it fills, which is what lets the
  peer reorder and still deliver bytes in order.
- **The TCP checksum covers a pseudo-header** built from the IP source and
  destination. A segment delivered to the wrong host fails the checksum instead
  of being accepted. The checksum arithmetic is pinned to the canonical value
  `0xb861`.
- **Sequence numbers are 32-bit and wrap.** Comparing them needs modular
  "is a after b" arithmetic, not `<`.

## Verified without root

The protocol logic — handshake, data, teardown, retransmission, reordering —
is all tested over the in-memory link, so `python -m pytest` needs nothing
special and runs in CI. The TUN device is the part you run yourself, with the
three `ip` commands above. A full HTTP GET and response is exercised both ways:
over a perfect link and over a lossy one.

## Limits

- **One connection at a time** in the demo server, and a simplified teardown
  (no real TIME_WAIT timer). Enough to be correct, not enough to be a kernel.
- **No congestion control.** Retransmission gives reliability; there is no
  slow-start or windowing to be a good neighbour on a shared network.
- **No TCP options** beyond the header — no window scaling, no SACK, no MSS
  negotiation.
- **IPv4 only**, and the TUN half is Linux only.

## Install

<!-- readme-check: skip=clones-this-repo-into-itself -->
```console
$ git clone https://github.com/Wasserpuncher/tcp-userspace
$ cd tcp-userspace
$ python -m pytest -q          # the whole protocol, no root needed
```

Python 3.10+, no dependencies. Root and Linux only for the live TUN demo.

## License

MIT
