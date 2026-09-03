#!/usr/bin/env python3
"""
Script:   smbcommands.py

Abstract:
    Carve a PCAP for SMB traffic and report which SMB commands occur in the
    capture. For every distinct SMB1 / SMB2 / SMB3 command the script reports
    the number of occurrences (split into requests and responses) together
    with the timestamp of the first and the last time the command was seen.

    Parsing is done with the standard library only (no tshark / Wireshark /
    Scapy dependency): classic libpcap and pcapng containers are read
    directly, TCP is reassembled per direction, NetBIOS Session Service
    framing is decoded and each SMB message header is inspected. SMB2
    compounded requests are unrolled so every chained command is counted.

Output:
    Three output styles are available; --json is the default.

    --json   A single JSON document on stdout:

             {
               "input":    { file / format / size },
               "summary":  { packet and message counters, capture window },
               "commands": [ { protocol, command, count, first_seen, ... } ]
             }

    --table  A column-aligned text table of the commands, preceded by a
             short capture summary. Meant for reading, not for parsing.

    --csv    One header row plus one row per command, for spreadsheets and
             further processing.

    With --debug, JSON progress records are written to stderr while the
    capture is being read, so stdout stays a single parseable document
    regardless of the chosen output style.

Usage:
    python smbcommands.py --input capture.pcap
    python smbcommands.py --input capture.pcap --table
    python smbcommands.py --input capture.pcap --csv --output smbcommands.csv
    python smbcommands.py --input capture.pcapng --json --debug

History:
    1.0.0  karl@lovink.net  Initial version

Copyright (C) 2026 Karl Lovink

License:  GNU General Public License v3.0 or later (GPL-3.0-or-later)
          This program is free software: you may redistribute it and/or
          modify it under the terms of the GNU General Public License, as
          published by the Free Software Foundation, either version 3 of
          the License, or (at your option) any later version. You should
          have received a copy of the License along with this program (see
          COPYING); if not, see <https://www.gnu.org/licenses/gpl-3.0.html>
"""

from __future__ import annotations

__version__ = "1.0.0"
__author__  = "Karl Lovink"
__email__   = "karl@lovink.net"
__license__ = "GPL-3.0-or-later"

import argparse
import csv
import datetime as dt
import errno
import io
import json
import os
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple


# ---------------------------------------------------------------------------
# SMB command tables
# ---------------------------------------------------------------------------

SMB2_COMMANDS = {
    0x00: "NEGOTIATE",
    0x01: "SESSION_SETUP",
    0x02: "LOGOFF",
    0x03: "TREE_CONNECT",
    0x04: "TREE_DISCONNECT",
    0x05: "CREATE",
    0x06: "CLOSE",
    0x07: "FLUSH",
    0x08: "READ",
    0x09: "WRITE",
    0x0A: "LOCK",
    0x0B: "IOCTL",
    0x0C: "CANCEL",
    0x0D: "ECHO",
    0x0E: "QUERY_DIRECTORY",
    0x0F: "CHANGE_NOTIFY",
    0x10: "QUERY_INFO",
    0x11: "SET_INFO",
    0x12: "OPLOCK_BREAK",
    0x13: "SERVER_TO_CLIENT_NOTIFICATION",
}

SMB1_COMMANDS = {
    0x00: "CREATE_DIRECTORY",
    0x01: "DELETE_DIRECTORY",
    0x02: "OPEN",
    0x03: "CREATE",
    0x04: "CLOSE",
    0x05: "FLUSH",
    0x06: "DELETE",
    0x07: "RENAME",
    0x08: "QUERY_INFORMATION",
    0x09: "SET_INFORMATION",
    0x0A: "READ",
    0x0B: "WRITE",
    0x0C: "LOCK_BYTE_RANGE",
    0x0D: "UNLOCK_BYTE_RANGE",
    0x0E: "CREATE_TEMPORARY",
    0x0F: "CREATE_NEW",
    0x10: "CHECK_DIRECTORY",
    0x11: "PROCESS_EXIT",
    0x12: "SEEK",
    0x13: "LOCK_AND_READ",
    0x14: "WRITE_AND_UNLOCK",
    0x1A: "READ_RAW",
    0x1B: "READ_MPX",
    0x1D: "WRITE_RAW",
    0x1E: "WRITE_MPX",
    0x20: "WRITE_COMPLETE",
    0x22: "SET_INFORMATION2",
    0x23: "QUERY_INFORMATION2",
    0x24: "LOCKING_ANDX",
    0x25: "TRANSACTION",
    0x26: "TRANSACTION_SECONDARY",
    0x27: "IOCTL",
    0x28: "IOCTL_SECONDARY",
    0x29: "COPY",
    0x2A: "MOVE",
    0x2B: "ECHO",
    0x2C: "WRITE_AND_CLOSE",
    0x2D: "OPEN_ANDX",
    0x2E: "READ_ANDX",
    0x2F: "WRITE_ANDX",
    0x31: "CLOSE_AND_TREE_DISC",
    0x32: "TRANSACTION2",
    0x33: "TRANSACTION2_SECONDARY",
    0x34: "FIND_CLOSE2",
    0x35: "FIND_NOTIFY_CLOSE",
    0x70: "TREE_CONNECT",
    0x71: "TREE_DISCONNECT",
    0x72: "NEGOTIATE",
    0x73: "SESSION_SETUP_ANDX",
    0x74: "LOGOFF_ANDX",
    0x75: "TREE_CONNECT_ANDX",
    0x7E: "SECURITY_PACKAGE_ANDX",
    0x80: "QUERY_INFORMATION_DISK",
    0x81: "SEARCH",
    0x82: "FIND",
    0x83: "FIND_UNIQUE",
    0x84: "FIND_CLOSE",
    0xA0: "NT_TRANSACT",
    0xA1: "NT_TRANSACT_SECONDARY",
    0xA2: "NT_CREATE_ANDX",
    0xA4: "NT_CANCEL",
    0xA5: "NT_RENAME",
    0xC0: "OPEN_PRINT_FILE",
    0xC1: "WRITE_PRINT_FILE",
    0xC2: "CLOSE_PRINT_FILE",
    0xC3: "GET_PRINT_QUEUE",
    0xD8: "READ_BULK",
    0xD9: "WRITE_BULK",
    0xDA: "WRITE_BULK_DATA",
    0xFE: "INVALID",
    0xFF: "NO_ANDX_COMMAND",
}

# Protocol identifiers found at the start of an SMB message.
SMB1_MAGIC = b"\xffSMB"
SMB2_MAGIC = b"\xfeSMB"
SMB2_TRANSFORM_MAGIC = b"\xfdSMB"      # SMB3 encrypted message
SMB2_COMPRESSION_MAGIC = b"\xfcSMB"    # SMB3.1.1 compressed message

SMB_PORTS = (139, 445)

# Link types we can decode (https://www.tcpdump.org/linktypes.html).
LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LOOP = 108
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class PacketMeta:
    frame_no: int
    timestamp: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    tcp_seq: int
    tcp_payload: bytes


@dataclass
class CommandStats:
    protocol: str
    command: str
    command_id: int
    count: int = 0
    requests: int = 0
    responses: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    first_frame: Optional[int] = None
    last_frame: Optional[int] = None

    def observe(self, timestamp: float, frame_no: int, is_response: bool) -> None:
        self.count += 1
        if is_response:
            self.responses += 1
        else:
            self.requests += 1
        if self.first_seen is None or timestamp < self.first_seen:
            self.first_seen = timestamp
            self.first_frame = frame_no
        if self.last_seen is None or timestamp >= self.last_seen:
            self.last_seen = timestamp
            self.last_frame = frame_no


# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------

def iso_utc(timestamp: Optional[float]) -> Optional[str]:
    """Render an epoch timestamp as ISO-8601 UTC, or None when unknown."""
    if timestamp is None or timestamp <= 0:
        return None
    try:
        moment = dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def now_iso() -> str:
    return dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ---------------------------------------------------------------------------
# Debug / progress reporting (JSON records on stderr)
# ---------------------------------------------------------------------------

class DebugReporter:
    """Emits JSON progress records on stderr so stdout stays a pure JSON doc."""

    INTERVAL_SECONDS = 5.0

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        self.started = time.monotonic()
        self.last_beat = self.started

    def emit(self, event: str, **fields) -> None:
        if not self.enabled:
            return
        record = {
            "timestamp": now_iso(),
            "event": event,
            "level": "debug",
            "elapsed_seconds": round(time.monotonic() - self.started, 3),
        }
        record.update(fields)
        print(json.dumps(record, ensure_ascii=False), file=sys.stderr, flush=True)

    def heartbeat(self, **fields) -> None:
        """Emit a progress record at most once per INTERVAL_SECONDS."""
        if not self.enabled:
            return
        now = time.monotonic()
        if now - self.last_beat < self.INTERVAL_SECONDS:
            return
        self.last_beat = now
        self.emit("progress", **fields)


# ---------------------------------------------------------------------------
# TCP reassembly
# ---------------------------------------------------------------------------

class TCPDirectionReassembler:
    """Reassembles a single TCP direction by sequence number.

    Sequence numbers are 32-bit and wrap around, so all comparisons use
    modulo-32 arithmetic. Out-of-order data is bounded: when a gap is never
    filled the oldest pending segments are dropped and the stream resyncs so
    the rest of the capture is still parsed.
    """

    SEQ_MOD = 1 << 32
    SEQ_HALF = 1 << 31
    PENDING_BYTES_CAP = 8 * 1024 * 1024
    PENDING_SEGS_CAP = 4096

    def __init__(self) -> None:
        self.next_seq: Optional[int] = None
        self.pending: List[Tuple[int, bytes]] = []
        self.pending_bytes = 0
        self.gaps_resynced = 0

    @classmethod
    def _seq_lt(cls, a: int, b: int) -> bool:
        return ((a - b) & (cls.SEQ_MOD - 1)) >= cls.SEQ_HALF

    @classmethod
    def _seq_le(cls, a: int, b: int) -> bool:
        return a == b or cls._seq_lt(a, b)

    @classmethod
    def _seq_diff(cls, a: int, b: int) -> int:
        d = (a - b) & (cls.SEQ_MOD - 1)
        if d >= cls.SEQ_HALF:
            d -= cls.SEQ_MOD
        return d

    def _insert_segment(self, seq: int, payload: bytes) -> None:
        if not payload:
            return
        self.pending.append((seq, payload))
        self.pending_bytes += len(payload)
        if (
            self.pending_bytes > self.PENDING_BYTES_CAP
            or len(self.pending) > self.PENDING_SEGS_CAP
        ):
            self.pending.sort(key=lambda x: self._seq_diff(x[0], self.next_seq or 0))
            while self.pending and (
                self.pending_bytes > self.PENDING_BYTES_CAP // 2
                or len(self.pending) > self.PENDING_SEGS_CAP // 2
            ):
                _, dropped = self.pending.pop(0)
                self.pending_bytes -= len(dropped)
            if self.pending:
                self.next_seq = self.pending[0][0] & (self.SEQ_MOD - 1)
                self.gaps_resynced += 1

    def _consume_contiguous(self) -> bytes:
        if self.next_seq is None:
            return b""

        emitted = bytearray()
        made_progress = True
        while made_progress:
            made_progress = False
            for idx, (seq, data) in enumerate(self.pending):
                end = (seq + len(data)) & (self.SEQ_MOD - 1)
                if self._seq_le(seq, self.next_seq) and self._seq_lt(self.next_seq, end):
                    start = self._seq_diff(self.next_seq, seq)
                    if start < 0:
                        break
                    chunk = data[start:]
                    emitted.extend(chunk)
                    self.next_seq = (self.next_seq + len(chunk)) & (self.SEQ_MOD - 1)
                    self.pending.pop(idx)
                    self.pending_bytes -= len(data)
                    made_progress = True
                    break

        return bytes(emitted)

    def add(self, seq: int, payload: bytes) -> bytes:
        if not payload:
            return b""

        seq &= self.SEQ_MOD - 1

        if self.next_seq is None:
            self.next_seq = seq

        seg_end = (seq + len(payload)) & (self.SEQ_MOD - 1)

        # Fully retransmitted data.
        if self._seq_le(seg_end, self.next_seq):
            return b""

        # Partial overlap on the left: trim the already-seen bytes.
        if self._seq_lt(seq, self.next_seq):
            trim = self._seq_diff(self.next_seq, seq)
            if 0 < trim < len(payload):
                payload = payload[trim:]
                seq = self.next_seq

        self._insert_segment(seq, payload)
        return self._consume_contiguous()


class NBSSParser:
    """Splits a TCP byte stream into NetBIOS Session Service messages."""

    def __init__(self) -> None:
        self.buffer = bytearray()

    def feed(self, data: bytes) -> List[bytes]:
        self.buffer.extend(data)
        frames: List[bytes] = []

        while True:
            if len(self.buffer) < 4:
                break

            msg_type = self.buffer[0]
            length = (self.buffer[1] << 16) | (self.buffer[2] << 8) | self.buffer[3]
            total = 4 + length
            if len(self.buffer) < total:
                break

            payload = bytes(self.buffer[4:total])
            del self.buffer[:total]

            # Only Session Message (0x00) carries SMB.
            if msg_type == 0x00 and payload:
                frames.append(payload)

        return frames


# ---------------------------------------------------------------------------
# Capture readers (classic libpcap and pcapng)
# ---------------------------------------------------------------------------

def _decode_ip_tcp(frame: bytes, offset: int, ether_type: Optional[int]) -> Optional[Tuple]:
    """Return (src_ip, src_port, dst_ip, dst_port, seq, payload) for TCP, else None."""
    if ether_type == 0x0800:  # IPv4
        if len(frame) < offset + 20:
            return None
        ip = frame[offset:]
        ver_ihl = ip[0]
        if ver_ihl >> 4 != 4:
            return None
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl:
            return None
        if ip[9] != 6:  # not TCP
            return None
        total_length = struct.unpack_from("!H", ip, 2)[0]
        if total_length < ihl:
            return None
        ip_payload = ip[ihl:total_length] if total_length <= len(ip) else ip[ihl:]
        src_ip = ".".join(str(b) for b in ip[12:16])
        dst_ip = ".".join(str(b) for b in ip[16:20])

    elif ether_type == 0x86DD:  # IPv6
        if len(frame) < offset + 40:
            return None
        ip = frame[offset:]
        if ip[0] >> 4 != 6:
            return None
        payload_length = struct.unpack_from("!H", ip, 4)[0]
        next_header = ip[6]
        cursor = 40
        # Walk the common extension headers to reach TCP.
        for _ in range(8):
            if next_header == 6:
                break
            if next_header not in (0, 43, 60):
                return None
            if len(ip) < cursor + 8:
                return None
            new_next = ip[cursor]
            cursor += (ip[cursor + 1] + 1) * 8
            next_header = new_next
        if next_header != 6:
            return None
        end = 40 + payload_length
        ip_payload = ip[cursor:end] if 0 < end <= len(ip) else ip[cursor:]
        src_ip = _format_ipv6(ip[8:24])
        dst_ip = _format_ipv6(ip[24:40])

    else:
        return None

    if len(ip_payload) < 20:
        return None

    src_port, dst_port, seq, _ack, offset_flags = struct.unpack_from("!HHIIH", ip_payload, 0)
    tcp_hlen = ((offset_flags >> 12) & 0xF) * 4
    if tcp_hlen < 20 or len(ip_payload) < tcp_hlen:
        return None

    payload = ip_payload[tcp_hlen:]
    if not payload:
        return None

    if src_port not in SMB_PORTS and dst_port not in SMB_PORTS:
        return None

    return (src_ip, src_port, dst_ip, dst_port, seq, payload)


def _format_ipv6(raw: bytes) -> str:
    groups = [f"{raw[i] << 8 | raw[i + 1]:x}" for i in range(0, 16, 2)]
    return ":".join(groups)


def _decode_link_layer(frame: bytes, linktype: int) -> Optional[Tuple[int, int]]:
    """Return (ether_type, network_layer_offset) for a captured frame."""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        ether_type = struct.unpack_from("!H", frame, 12)[0]
        offset = 14
        # 802.1Q / 802.1ad VLAN tags may be stacked.
        for _ in range(4):
            if ether_type not in (0x8100, 0x88A8, 0x9100):
                break
            if len(frame) < offset + 4:
                return None
            ether_type = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        return (ether_type, offset)

    if linktype == LINKTYPE_RAW:
        if not frame:
            return None
        version = frame[0] >> 4
        if version == 4:
            return (0x0800, 0)
        if version == 6:
            return (0x86DD, 0)
        return None

    if linktype in (LINKTYPE_NULL, LINKTYPE_LOOP):
        if len(frame) < 4:
            return None
        family = struct.unpack("<I", frame[:4])[0]
        if family not in (2, 24, 28, 30):
            family = struct.unpack(">I", frame[:4])[0]
        if family == 2:
            return (0x0800, 4)
        if family in (24, 28, 30):
            return (0x86DD, 4)
        return None

    if linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        return (struct.unpack_from("!H", frame, 14)[0], 16)

    if linktype == LINKTYPE_LINUX_SLL2:
        if len(frame) < 20:
            return None
        return (struct.unpack_from("!H", frame, 0)[0], 20)

    return None


class CaptureReader:
    """Iterates SMB-bearing TCP packets from a classic pcap or pcapng file.

    `bytes_read` tracks progress through the file so the caller can report it.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.format = "unknown"
        self.size_bytes = path.stat().st_size
        self.bytes_read = 0
        self.frames_total = 0
        self.frames_unsupported_link = 0

    def packets(self) -> Iterator[PacketMeta]:
        with open(self.path, "rb") as fh:
            head = fh.read(16)
            if len(head) < 16:
                raise RuntimeError("capture file is too small to be a pcap")
            if head[:4] == b"\x0a\x0d\x0d\x0a":
                self.format = "pcapng"
                yield from self._read_pcapng(fh, head)
                return
            rest = fh.read(8)
            if len(rest) < 8:
                raise RuntimeError("capture file is too small to be a pcap")
            self.format = "pcap"
            yield from self._read_classic(fh, head + rest)

    # -- classic libpcap ----------------------------------------------------

    def _read_classic(self, fh, global_header: bytes) -> Iterator[PacketMeta]:
        magic = global_header[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, sub_div = "<", 1_000_000
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, sub_div = ">", 1_000_000
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, sub_div = "<", 1_000_000_000
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, sub_div = ">", 1_000_000_000
        else:
            raise RuntimeError(
                f"unsupported capture format (magic 0x{magic.hex()}); "
                "expected classic pcap or pcapng"
            )

        (*_head, linktype) = struct.unpack(endian + "IHHIIII", global_header)
        record_fmt = endian + "IIII"
        self.bytes_read = 24
        frame_no = 0

        while True:
            record_header = fh.read(16)
            if len(record_header) < 16:
                break
            ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(record_fmt, record_header)
            frame = fh.read(incl_len)
            if len(frame) < incl_len:
                break
            self.bytes_read += 16 + incl_len
            frame_no += 1
            self.frames_total += 1

            meta = self._build_packet(frame, linktype, ts_sec + ts_sub / sub_div, frame_no)
            if meta is not None:
                yield meta

    # -- pcapng -------------------------------------------------------------

    def _read_pcapng(self, fh, first_block: bytes) -> Iterator[PacketMeta]:
        endian = self._pcapng_endian(first_block)
        total_length = struct.unpack_from(endian + "I", first_block, 4)[0]
        if total_length < 16:
            raise RuntimeError("invalid pcapng Section Header Block")
        fh.read(total_length - 16)
        self.bytes_read = total_length

        if_tsresol: List[float] = []
        if_linktype: List[int] = []
        frame_no = 0

        while True:
            header = fh.read(8)
            if len(header) < 8:
                break
            btype, blen = struct.unpack(endian + "II", header)

            # A new Section Header Block (e.g. merged captures) resets state.
            if btype == 0x0A0D0D0A:
                extra = fh.read(8)
                if len(extra) < 8:
                    break
                try:
                    endian = self._pcapng_endian(header + extra)
                except RuntimeError:
                    break
                blen = struct.unpack_from(endian + "I", header + extra, 4)[0]
                if blen < 16:
                    break
                fh.read(blen - 16)
                self.bytes_read += blen
                if_tsresol = []
                if_linktype = []
                continue

            if blen < 12:
                break
            body = fh.read(blen - 12)
            trailer = fh.read(4)
            if len(body) < blen - 12 or len(trailer) < 4:
                break
            self.bytes_read += blen

            if btype == 0x00000001:  # Interface Description Block
                if len(body) < 8:
                    continue
                linktype = struct.unpack_from(endian + "H", body, 0)[0]
                if_linktype.append(linktype)
                if_tsresol.append(self._pcapng_tsresol(body, endian))

            elif btype in (0x00000006, 0x00000002):  # Enhanced / Obsolete Packet Block
                if len(body) < 20:
                    continue
                if btype == 0x00000006:
                    iface_id = struct.unpack_from(endian + "I", body, 0)[0]
                else:
                    iface_id = struct.unpack_from(endian + "H", body, 0)[0]
                ts_high = struct.unpack_from(endian + "I", body, 4)[0]
                ts_low = struct.unpack_from(endian + "I", body, 8)[0]
                cap_len = struct.unpack_from(endian + "I", body, 12)[0]
                if 20 + cap_len > len(body):
                    continue
                resolution = if_tsresol[iface_id] if iface_id < len(if_tsresol) else 1e-6
                linktype = if_linktype[iface_id] if iface_id < len(if_linktype) else LINKTYPE_ETHERNET
                timestamp = ((ts_high << 32) | ts_low) * resolution
                frame_no += 1
                self.frames_total += 1
                meta = self._build_packet(body[20 : 20 + cap_len], linktype, timestamp, frame_no)
                if meta is not None:
                    yield meta

            elif btype == 0x00000003:  # Simple Packet Block (no timestamp)
                if len(body) < 4:
                    continue
                orig_len = struct.unpack_from(endian + "I", body, 0)[0]
                cap_len = min(orig_len, len(body) - 4)
                linktype = if_linktype[0] if if_linktype else LINKTYPE_ETHERNET
                frame_no += 1
                self.frames_total += 1
                meta = self._build_packet(body[4 : 4 + cap_len], linktype, 0.0, frame_no)
                if meta is not None:
                    yield meta

            # All other block types (NRB, ISB, custom, ...) are irrelevant here.

    @staticmethod
    def _pcapng_endian(block: bytes) -> str:
        bom = block[8:12]
        if bom == b"\x4d\x3c\x2b\x1a":
            return "<"
        if bom == b"\x1a\x2b\x3c\x4d":
            return ">"
        raise RuntimeError("unsupported pcapng byte-order magic")

    @staticmethod
    def _pcapng_tsresol(body: bytes, endian: str) -> float:
        resolution = 1e-6
        opt_off = 8
        while opt_off + 4 <= len(body):
            opt_code, opt_len = struct.unpack_from(endian + "HH", body, opt_off)
            opt_off += 4
            if opt_code == 0 and opt_len == 0:
                break
            if opt_off + opt_len > len(body):
                break
            if opt_code == 9 and opt_len >= 1:
                raw = body[opt_off]
                resolution = 2.0 ** (-(raw & 0x7F)) if raw & 0x80 else 10.0 ** (-raw)
            opt_off += opt_len + ((4 - (opt_len % 4)) % 4)
        return resolution

    # -- shared -------------------------------------------------------------

    def _build_packet(
        self, frame: bytes, linktype: int, timestamp: float, frame_no: int
    ) -> Optional[PacketMeta]:
        link = _decode_link_layer(frame, linktype)
        if link is None:
            self.frames_unsupported_link += 1
            return None

        ether_type, offset = link
        decoded = _decode_ip_tcp(frame, offset, ether_type)
        if decoded is None:
            return None

        src_ip, src_port, dst_ip, dst_port, seq, payload = decoded
        return PacketMeta(
            frame_no=frame_no,
            timestamp=timestamp,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            tcp_seq=seq,
            tcp_payload=payload,
        )


# ---------------------------------------------------------------------------
# SMB command inventory
# ---------------------------------------------------------------------------

class SMBCommandInventory:
    """Counts SMB commands and tracks when each was first and last seen."""

    def __init__(self) -> None:
        self.stats: Dict[Tuple[str, int], CommandStats] = {}
        # SMB messages seen on the wire; a single SMB2 message may carry a
        # compound chain, so the per-protocol command counters can be higher.
        self.smb_messages = 0
        self.smb1_commands = 0
        self.smb2_commands = 0
        self.encrypted_messages = 0
        self.compressed_messages = 0
        self.unknown_messages = 0
        self.malformed_messages = 0
        self.first_seen: Optional[float] = None
        self.last_seen: Optional[float] = None

    def _record(
        self,
        protocol: str,
        command_id: int,
        command_name: str,
        timestamp: float,
        frame_no: int,
        is_response: bool,
    ) -> None:
        key = (protocol, command_id)
        entry = self.stats.get(key)
        if entry is None:
            entry = CommandStats(protocol=protocol, command=command_name, command_id=command_id)
            self.stats[key] = entry
        entry.observe(timestamp, frame_no, is_response)

        if self.first_seen is None or timestamp < self.first_seen:
            self.first_seen = timestamp
        if self.last_seen is None or timestamp > self.last_seen:
            self.last_seen = timestamp

    def handle_message(self, meta: PacketMeta, smb: bytes) -> None:
        if len(smb) < 4:
            self.malformed_messages += 1
            return

        magic = smb[:4]
        if magic == SMB2_MAGIC:
            self.smb_messages += 1
            self._handle_smb2_compound(meta, smb)
        elif magic == SMB1_MAGIC:
            self.smb_messages += 1
            self._handle_smb1(meta, smb)
        elif magic == SMB2_TRANSFORM_MAGIC:
            # SMB3 encrypted message: the inner command is not readable.
            self.smb_messages += 1
            self.encrypted_messages += 1
            self._record("SMB3", -1, "ENCRYPTED_MESSAGE", meta.timestamp, meta.frame_no, False)
        elif magic == SMB2_COMPRESSION_MAGIC:
            # SMB3.1.1 compressed message: the inner command is not decoded.
            self.smb_messages += 1
            self.compressed_messages += 1
            self._record("SMB3", -2, "COMPRESSED_MESSAGE", meta.timestamp, meta.frame_no, False)
        else:
            self.unknown_messages += 1

    def _handle_smb2_compound(self, meta: PacketMeta, smb: bytes) -> None:
        """Unroll an SMB2 compound chain so every chained command is counted."""
        offset = 0
        total = len(smb)

        while offset + 64 <= total and smb[offset : offset + 4] == SMB2_MAGIC:
            next_command = struct.unpack_from("<I", smb, offset + 20)[0]
            if next_command == 0:
                part_end = total
            else:
                part_end = offset + next_command
                if part_end > total:
                    break

            self._handle_smb2(meta, smb[offset:part_end])

            if next_command == 0:
                break
            if next_command % 8 != 0:
                # SMB2 compound offsets are 8-byte aligned; anything else is bogus.
                self.malformed_messages += 1
                break
            offset = part_end

    def _handle_smb2(self, meta: PacketMeta, smb: bytes) -> None:
        if len(smb) < 64:
            self.malformed_messages += 1
            return

        self.smb2_commands += 1
        command_id = struct.unpack_from("<H", smb, 12)[0]
        flags = struct.unpack_from("<I", smb, 16)[0]
        is_response = (flags & 0x00000001) != 0
        name = SMB2_COMMANDS.get(command_id, f"UNKNOWN_0x{command_id:04x}")
        self._record("SMB2", command_id, name, meta.timestamp, meta.frame_no, is_response)

    def _handle_smb1(self, meta: PacketMeta, smb: bytes) -> None:
        if len(smb) < 33:
            self.malformed_messages += 1
            return

        self.smb1_commands += 1
        command_id = smb[4]
        flags = smb[9]
        is_response = (flags & 0x80) != 0
        name = SMB1_COMMANDS.get(command_id, f"UNKNOWN_0x{command_id:02x}")
        self._record("SMB1", command_id, name, meta.timestamp, meta.frame_no, is_response)

    def rows(self) -> List[Dict]:
        """Command rows, most frequent first, then protocol and command name."""
        ordered = sorted(
            self.stats.values(),
            key=lambda s: (-s.count, s.protocol, s.command),
        )
        rows: List[Dict] = []
        for entry in ordered:
            duration = None
            if entry.first_seen is not None and entry.last_seen is not None:
                duration = round(entry.last_seen - entry.first_seen, 6)
            # Pseudo-commands (encrypted / compressed messages) carry no id.
            command_id = entry.command_id if entry.command_id >= 0 else None
            if command_id is None:
                command_id_hex = None
            elif entry.protocol == "SMB1":
                command_id_hex = f"0x{command_id:02x}"
            else:
                command_id_hex = f"0x{command_id:04x}"
            rows.append(
                {
                    "protocol": entry.protocol,
                    "command": entry.command,
                    "command_id": command_id,
                    "command_id_hex": command_id_hex,
                    "count": entry.count,
                    "requests": entry.requests,
                    "responses": entry.responses,
                    "first_seen": iso_utc(entry.first_seen),
                    "first_seen_epoch": entry.first_seen,
                    "first_frame": entry.first_frame,
                    "last_seen": iso_utc(entry.last_seen),
                    "last_seen_epoch": entry.last_seen,
                    "last_frame": entry.last_frame,
                    "duration_seconds": duration,
                }
            )
        return rows


# ---------------------------------------------------------------------------
# Carving driver
# ---------------------------------------------------------------------------

def carve_commands(
    input_path: Path, debug: DebugReporter
) -> Tuple[SMBCommandInventory, CaptureReader, Dict]:
    inventory = SMBCommandInventory()
    reader = CaptureReader(input_path)

    reassemblers: Dict[Tuple[str, int, str, int], TCPDirectionReassembler] = {}
    nbss_parsers: Dict[Tuple[str, int, str, int], NBSSParser] = {}

    debug.emit(
        "start",
        input=input_path.name,
        path=str(input_path),
        size_bytes=reader.size_bytes,
    )

    smb_packets = 0
    smb_bytes = 0

    for packet in reader.packets():
        smb_packets += 1
        smb_bytes += len(packet.tcp_payload)

        dir_key = (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)

        reassembler = reassemblers.get(dir_key)
        if reassembler is None:
            reassembler = TCPDirectionReassembler()
            reassemblers[dir_key] = reassembler

        parser = nbss_parsers.get(dir_key)
        if parser is None:
            parser = NBSSParser()
            nbss_parsers[dir_key] = parser

        stream_data = reassembler.add(packet.tcp_seq, packet.tcp_payload)
        if stream_data:
            for message in parser.feed(stream_data):
                inventory.handle_message(packet, message)

        debug.heartbeat(
            input=input_path.name,
            format=reader.format,
            bytes_read=reader.bytes_read,
            bytes_total=reader.size_bytes,
            percent=(
                round(100.0 * reader.bytes_read / reader.size_bytes, 2)
                if reader.size_bytes
                else None
            ),
            frames_read=reader.frames_total,
            frame=packet.frame_no,
            smb_packets=smb_packets,
            tcp_directions=len(reassemblers),
            pending_bytes=sum(r.pending_bytes for r in reassemblers.values()),
            smb_messages=inventory.smb_messages,
            distinct_commands=len(inventory.stats),
            last_packet_time=iso_utc(packet.timestamp),
        )

    parse_stats = {
        "smb_tcp_packets": smb_packets,
        "smb_tcp_payload_bytes": smb_bytes,
        "tcp_directions": len(reassemblers),
        "reassembly_resyncs": sum(r.gaps_resynced for r in reassemblers.values()),
        "unassembled_bytes": sum(r.pending_bytes for r in reassemblers.values()),
        "trailing_stream_bytes": sum(len(p.buffer) for p in nbss_parsers.values()),
    }

    debug.emit(
        "complete",
        input=input_path.name,
        format=reader.format,
        frames_read=reader.frames_total,
        smb_packets=smb_packets,
        smb_messages=inventory.smb_messages,
        distinct_commands=len(inventory.stats),
    )

    return inventory, reader, parse_stats


def build_report(
    input_path: Path,
    inventory: SMBCommandInventory,
    reader: CaptureReader,
    parse_stats: Dict,
) -> Dict:
    return {
        "tool": "smbcommands.py",
        "version": __version__,
        "generated": now_iso(),
        "input": {
            "file": input_path.name,
            "path": str(input_path.resolve()),
            "format": reader.format,
            "size_bytes": reader.size_bytes,
        },
        "summary": {
            "frames_read": reader.frames_total,
            "frames_unsupported_linktype": reader.frames_unsupported_link,
            "smb_tcp_packets": parse_stats["smb_tcp_packets"],
            "smb_tcp_payload_bytes": parse_stats["smb_tcp_payload_bytes"],
            "tcp_directions": parse_stats["tcp_directions"],
            "reassembly_resyncs": parse_stats["reassembly_resyncs"],
            "unassembled_bytes": parse_stats["unassembled_bytes"],
            "trailing_stream_bytes": parse_stats["trailing_stream_bytes"],
            "smb_messages": inventory.smb_messages,
            "smb1_commands": inventory.smb1_commands,
            "smb2_commands": inventory.smb2_commands,
            "smb3_encrypted_messages": inventory.encrypted_messages,
            "smb3_compressed_messages": inventory.compressed_messages,
            "non_smb_messages": inventory.unknown_messages,
            "malformed_messages": inventory.malformed_messages,
            "distinct_commands": len(inventory.stats),
            "command_occurrences": sum(s.count for s in inventory.stats.values()),
            "first_seen": iso_utc(inventory.first_seen),
            "last_seen": iso_utc(inventory.last_seen),
        },
        "commands": inventory.rows(),
    }


# ---------------------------------------------------------------------------
# Output rendering: JSON, table and CSV
# ---------------------------------------------------------------------------

# Column order shared by the table and CSV renderers.
COLUMNS: List[Tuple[str, str]] = [
    ("protocol", "Protocol"),
    ("command", "Command"),
    ("command_id", "ID"),
    ("count", "Count"),
    ("requests", "Requests"),
    ("responses", "Responses"),
    ("first_seen", "First Seen"),
    ("last_seen", "Last Seen"),
    ("duration_seconds", "Duration (s)"),
    ("first_frame", "First Frame"),
    ("last_frame", "Last Frame"),
]

# Columns rendered right-aligned in the table (numeric values).
NUMERIC_COLUMNS = {
    "command_id",
    "count",
    "requests",
    "responses",
    "duration_seconds",
    "first_frame",
    "last_frame",
}


def _cell(value) -> str:
    """Render one field for table / CSV output; None becomes a dash."""
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.6f}"
    return str(value)


def _row_cells(row: Dict) -> List[str]:
    """Render one command row into display cells, in COLUMNS order.

    The command id is shown the way each dialect is normally read: hex for
    SMB1 (0x72), decimal for SMB2 (8), as Wireshark presents them.
    """
    cells: List[str] = []
    for key, _header in COLUMNS:
        if key == "command_id":
            if row.get("command_id") is None:
                cells.append("-")
            elif row.get("protocol") == "SMB1":
                cells.append(_cell(row["command_id_hex"]))
            else:
                cells.append(_cell(row["command_id"]))
        else:
            cells.append(_cell(row.get(key)))
    return cells


def render_json(report: Dict, compact: bool = False) -> str:
    return json.dumps(report, ensure_ascii=False, indent=None if compact else 2)


def render_csv(report: Dict) -> str:
    """One header row plus one row per command."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow([header for _key, header in COLUMNS])
    for row in report["commands"]:
        writer.writerow(_row_cells(row))
    return buffer.getvalue().rstrip("\n")


def render_table(report: Dict) -> str:
    """A capture summary followed by a column-aligned command table."""
    source = report["input"]
    summary = report["summary"]

    lines: List[str] = [
        f"SMB commands in {source['file']} "
        f"({source['format']}, {source['size_bytes']} bytes)",
        "",
        f"Frames read       : {summary['frames_read']}",
        f"SMB TCP packets   : {summary['smb_tcp_packets']} "
        f"in {summary['tcp_directions']} TCP direction(s)",
        f"SMB messages      : {summary['smb_messages']} "
        f"(SMB1: {summary['smb1_commands']}, SMB2: {summary['smb2_commands']}, "
        f"encrypted: {summary['smb3_encrypted_messages']}, "
        f"compressed: {summary['smb3_compressed_messages']})",
        f"Distinct commands : {summary['distinct_commands']} "
        f"in {summary['command_occurrences']} occurrence(s)",
        f"Capture window    : {_cell(summary['first_seen'])} .. "
        f"{_cell(summary['last_seen'])}",
        "",
    ]

    rows = report["commands"]
    if not rows:
        lines.append("No SMB commands found in this capture.")
        return "\n".join(lines)

    headers = [header for _key, header in COLUMNS]
    body = [_row_cells(row) for row in rows]

    widths = [len(header) for header in headers]
    for cells in body:
        for index, cell in enumerate(cells):
            widths[index] = max(widths[index], len(cell))

    def format_row(cells: List[str]) -> str:
        rendered = []
        for index, cell in enumerate(cells):
            key = COLUMNS[index][0]
            rendered.append(
                cell.rjust(widths[index])
                if key in NUMERIC_COLUMNS
                else cell.ljust(widths[index])
            )
        return " | ".join(rendered).rstrip()

    lines.append(format_row(headers))
    lines.append("-+-".join("-" * width for width in widths))
    lines.extend(format_row(cells) for cells in body)

    return "\n".join(lines)


def render_report(report: Dict, style: str, compact: bool = False) -> str:
    if style == "table":
        return render_table(report)
    if style == "csv":
        return render_csv(report)
    return render_json(report, compact=compact)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Carve a PCAP for SMB traffic and report the SMB commands present, "
            "their number of occurrences and when each was first and last seen. "
            "Output style is JSON (default), a text table or CSV."
        )
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Source capture file (classic pcap or pcapng).",
    )
    parser.add_argument(
        "--output",
        help="Write the report to this file instead of stdout.",
    )
    style = parser.add_mutually_exclusive_group()
    style.add_argument(
        "--json",
        dest="style",
        action="store_const",
        const="json",
        help="Report as a JSON document (default).",
    )
    style.add_argument(
        "--table",
        dest="style",
        action="store_const",
        const="table",
        help="Report as a column-aligned text table with a capture summary.",
    )
    style.add_argument(
        "--csv",
        dest="style",
        action="store_const",
        const="csv",
        help="Report as CSV: one header row plus one row per command.",
    )
    parser.set_defaults(style="json")
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Emit JSON progress records on stderr while reading the capture.",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="With --json, emit the document on a single line instead of indented.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    debug = DebugReporter(args.debug)

    input_path = Path(args.input)
    if not input_path.is_file():
        print(
            json.dumps({"error": "input is not a file", "input": str(input_path)}),
            file=sys.stderr,
        )
        return 2

    try:
        inventory, reader, parse_stats = carve_commands(input_path, debug)
    except (RuntimeError, OSError, struct.error) as exc:
        print(
            json.dumps({"error": str(exc), "input": str(input_path)}),
            file=sys.stderr,
        )
        return 1

    report = build_report(input_path, inventory, reader, parse_stats)
    text = render_report(report, args.style, compact=args.compact)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text + "\n", encoding="utf-8", newline="\n")
        debug.emit(
            "written",
            output=str(out_path.resolve()),
            style=args.style,
            bytes=len(text) + 1,
        )
    else:
        print(text)

    return 0


# Writing to a pipe whose reader has gone away raises EPIPE on POSIX and
# EINVAL on Windows, so both mean "nobody is reading our stdout any more".
CLOSED_PIPE_ERRNOS = {errno.EPIPE, errno.EINVAL}


def _silence_stdout() -> None:
    """Point stdout at the null device.

    Without this the interpreter's own flush at shutdown writes to the dead
    pipe again and prints a second, uncatchable "Exception ignored" error.
    """
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except OSError:
        pass


def run(argv: Optional[List[str]] = None) -> int:
    """Run main() and survive a reader that closes the pipe early.

    Piping into `more`, `less` or `head` and quitting closes our stdout, so
    the next write fails. Exit quietly instead of dumping a traceback. Any
    other OSError (a full disk while writing --output, say) is left to
    propagate, because that is a real failure worth showing.
    """
    try:
        rc = main(argv)
        sys.stdout.flush()
        return rc
    except OSError as exc:
        if exc.errno not in CLOSED_PIPE_ERRNOS:
            raise
        _silence_stdout()
        return 141  # shell convention for a process ended by SIGPIPE
    except KeyboardInterrupt:
        print(json.dumps({"error": "interrupted"}), file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
