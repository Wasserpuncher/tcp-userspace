"""The TCP state machine: a connection is a state, two sequence numbers, and
a retransmission queue.

This is the claim the project makes -- that TCP is not a kernel feature but a
protocol you can implement, and that "reliable" is something the endpoints
*build* on top of an unreliable channel, not something the channel provides.
So the reliability lives here: every byte we send is held until the peer
acknowledges it, and anything unacknowledged when a timer fires is sent again.
Drop a segment, reorder two, duplicate one -- the state machine still delivers
the bytes in order, exactly once.

The state names and transitions are RFC 793. The connection does not touch the
network: it consumes segments and produces segments, and something else (a TUN
device, or an in-memory link in the tests) moves them. That separation is what
makes the hard part -- behaviour under loss -- testable without root.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, auto

from .packet import ACK, FIN, PSH, RST, SYN, TCP


class State(Enum):
    CLOSED = auto()
    SYN_SENT = auto()
    SYN_RECEIVED = auto()
    ESTABLISHED = auto()
    FIN_WAIT_1 = auto()
    FIN_WAIT_2 = auto()
    CLOSE_WAIT = auto()
    LAST_ACK = auto()
    CLOSING = auto()
    TIME_WAIT = auto()


@dataclass
class Unacked:
    seq: int
    data: bytes
    flags: int
    sends: int = 1          # how many times we've transmitted it


@dataclass
class Connection:
    """One end of a TCP connection. Feed it segments with `on_segment`; collect
    the segments it wants to send from the return value and from `poll`."""

    local_port: int
    remote_port: int
    is_client: bool
    iss: int = 100                       # initial send sequence (fixed => reproducible)
    state: State = State.CLOSED

    snd_nxt: int = 0                     # next sequence number to send
    snd_una: int = 0                     # oldest unacknowledged sequence number
    rcv_nxt: int = 0                     # next sequence number we expect

    recv_buffer: bytearray = field(default_factory=bytearray)
    _out_of_order: dict = field(default_factory=dict)
    _retransmit: list = field(default_factory=list)
    _closing: bool = False
    log: list = field(default_factory=list)

    # -- opening ---------------------------------------------------------

    def connect(self) -> TCP:
        """Client side: send the SYN that starts the three-way handshake."""
        self.snd_una = self.iss
        self.snd_nxt = self.iss
        seg = self._segment(SYN, b"")
        self.state = State.SYN_SENT
        self._track(seg, SYN, b"")
        return seg

    def listen(self) -> None:
        self.state = State.SYN_RECEIVED     # simplified: skip the passive LISTEN state

    # -- the state machine ----------------------------------------------

    def on_segment(self, seg: TCP) -> list[TCP]:
        """Handle one incoming segment. Returns the segments to send in reply."""
        if seg.rst:
            self.state = State.CLOSED
            return []

        out: list[TCP] = []
        # A valid ACK slides the send window forward and clears what it covers
        # from the retransmit queue -- that is the whole point of the ack.
        if seg.ack_flag:
            self._ack(seg.ack)

        if self.state == State.SYN_SENT:
            # Expect SYN+ACK. Reply with the ACK that finishes the handshake.
            if seg.syn and seg.ack_flag:
                self.rcv_nxt = (seg.seq + 1) & 0xFFFFFFFF
                self.state = State.ESTABLISHED
                out.append(self._segment(ACK, b""))
            return out

        # A SYN+ACK arriving after we're already established means our final
        # ACK was lost and the peer retransmitted its SYN+ACK. Re-ack it, or the
        # peer stays in SYN_RECEIVED forever. (Only the ack completes the
        # handshake, so this is not optional.)
        if seg.syn and seg.ack_flag and self.state == State.ESTABLISHED:
            out.append(self._segment(ACK, b""))
            return out

        if self.state == State.SYN_RECEIVED:
            if seg.syn and not seg.ack_flag:
                # We're the server: got the client's SYN, answer SYN+ACK.
                self.rcv_nxt = (seg.seq + 1) & 0xFFFFFFFF
                self.snd_una = self.iss
                self.snd_nxt = self.iss
                synack = self._segment(SYN | ACK, b"")
                self._track(synack, SYN | ACK, b"")
                return [synack]
            if seg.ack_flag:
                self.state = State.ESTABLISHED
                # fall through: this segment may also carry data
        # ESTABLISHED and the closing states all deliver data and FINs.
        if self.state in (State.ESTABLISHED, State.FIN_WAIT_1, State.FIN_WAIT_2):
            out += self._deliver(seg)

        if seg.fin and seg.seq == self.rcv_nxt - len(seg.payload) or (seg.fin and self._fin_in_order(seg)):
            pass  # handled inside _deliver via _consume_fin

        return out

    def _fin_in_order(self, seg: TCP) -> bool:
        return seg.seq == self.rcv_nxt

    def _deliver(self, seg: TCP) -> list[TCP]:
        """Accept in-order data, buffer out-of-order data, and ack what we have.

        A segment that arrives early (its seq is ahead of what we expect) is not
        dropped -- it is held until the gap fills. This is what lets the peer
        reorder segments and still have the bytes arrive in order.
        """
        out: list[TCP] = []
        data = seg.payload

        if data:
            if seg.seq == self.rcv_nxt:
                self.recv_buffer += data
                self.rcv_nxt = (self.rcv_nxt + len(data)) & 0xFFFFFFFF
                # A buffered later segment may now be exactly what we want next.
                self._drain_out_of_order()
                out.append(self._segment(ACK, b""))
            elif _after(seg.seq, self.rcv_nxt):
                self._out_of_order[seg.seq] = data
                # Duplicate-ack the gap, so the sender learns to retransmit.
                out.append(self._segment(ACK, b""))
            else:
                # Old data we've already got. Ack again; the earlier ack was lost.
                out.append(self._segment(ACK, b""))

        if seg.fin and seg.seq == self.rcv_nxt:
            self.rcv_nxt = (self.rcv_nxt + 1) & 0xFFFFFFFF     # FIN takes one seq
            out.append(self._segment(ACK, b""))
            if self.state == State.ESTABLISHED:
                self.state = State.CLOSE_WAIT
            elif self.state == State.FIN_WAIT_1:
                self.state = State.CLOSING if not self._our_fin_acked() else State.TIME_WAIT
            elif self.state == State.FIN_WAIT_2:
                self.state = State.TIME_WAIT
        return out

    def _drain_out_of_order(self) -> None:
        while self.rcv_nxt in self._out_of_order:
            data = self._out_of_order.pop(self.rcv_nxt)
            self.recv_buffer += data
            self.rcv_nxt = (self.rcv_nxt + len(data)) & 0xFFFFFFFF

    # -- sending data ----------------------------------------------------

    def send(self, data: bytes) -> list[TCP]:
        """Queue application data. Returns the segments to put on the wire."""
        seg = self._segment(ACK | PSH, data)
        self._track(seg, ACK | PSH, data)
        return [seg]

    def close(self) -> list[TCP]:
        seg = self._segment(FIN | ACK, b"")
        self._track(seg, FIN | ACK, b"")
        if self.state == State.ESTABLISHED:
            self.state = State.FIN_WAIT_1
        elif self.state == State.CLOSE_WAIT:
            self.state = State.LAST_ACK
        return [seg]

    def poll_retransmit(self) -> list[TCP]:
        """Everything still unacknowledged, resent. A real stack would gate this
        on a timer; here it is called explicitly so tests can drive it."""
        out = []
        for item in self._retransmit:
            item.sends += 1
            out.append(self._rebuild(item))
        return out

    # -- sequence-number bookkeeping ------------------------------------

    def _segment(self, flags: int, data: bytes) -> TCP:
        seg = TCP(self.local_port, self.remote_port, seq=self.snd_nxt,
                  ack=self.rcv_nxt, flags=flags, payload=data)
        return seg

    def _track(self, seg: TCP, flags: int, data: bytes) -> None:
        """Record a segment as unacknowledged and advance snd_nxt.

        SYN and FIN each consume one sequence number even though they carry no
        data -- forget that and the peer's ack numbers will be off by one for
        the rest of the connection."""
        span = len(data) + (1 if flags & (SYN | FIN) else 0)
        self._retransmit.append(Unacked(self.snd_nxt, data, flags))
        self.snd_nxt = (self.snd_nxt + span) & 0xFFFFFFFF

    def _rebuild(self, item: Unacked) -> TCP:
        return TCP(self.local_port, self.remote_port, seq=item.seq,
                   ack=self.rcv_nxt, flags=item.flags, payload=item.data)

    def _ack(self, ack: int) -> None:
        """Drop everything the peer has acknowledged from the retransmit queue."""
        self.snd_una = ack
        keep = []
        for item in self._retransmit:
            span = len(item.data) + (1 if item.flags & (SYN | FIN) else 0)
            end = (item.seq + span) & 0xFFFFFFFF
            if _after_or_equal(ack, end):
                continue            # fully acknowledged
            keep.append(item)
        self._retransmit = keep

    def _our_fin_acked(self) -> bool:
        return not any(i.flags & FIN for i in self._retransmit)

    @property
    def data(self) -> bytes:
        return bytes(self.recv_buffer)


# -- 32-bit sequence-number comparison (RFC 1323 style) ----------------------

def _after(a: int, b: int) -> bool:
    """Is sequence number a after b, accounting for wraparound?"""
    return ((a - b) & 0xFFFFFFFF) < 0x80000000 and a != b


def _after_or_equal(a: int, b: int) -> bool:
    return a == b or _after(a, b)
