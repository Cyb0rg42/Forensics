#!/usr/bin/env python3
"""
Script:   smbtimeline.py

Abstract:
    Build an SMB-only timeline from a PCAP file.
    Produces a chronological, per-packet timeline of SMB1 and SMB2 activity
    parsed directly from a PCAP. Tracks sessions, FileIds and authenticated
    user (via NTLMSSP) so each event row reports timestamp, src/dst IP,
    SMB command, operation detail, session, userid, filename and a payload
    preview. Output is CSV, plain text or JSON Lines.

Output fields:
    - human readable timestamp
    - src ip
    - dst ip
    - protocol
    - smb command
    - payload

    With --format json --payloaddecode every record additionally carries
    payload_length, payload_encoded (hex), payload_decoded (text),
    payload_encoding and payload_truncated for the commands that carry a
    payload.

Usage:
    python smbtimeline.py --pcap capture.pcap
    python smbtimeline.py --pcap capture.pcap --output timeline.csv
    python smbtimeline.py --pcap capture.pcap --smbcommand CREATE,READ,WRITE
    python smbtimeline.py --pcap capture.pcap --smbcommand READ_RSP
    python smbtimeline.py --pcap capture.pcap --format json --payloaddecode

History:
    1.0.0  karl@lovink.net  Initial version
    1.1.0  karl@lovink.net  Added --smbcommand to select which SMB commands
                            end up in the output
    1.2.0  karl@lovink.net  Added --payloaddecode to add the encoded and
                            decoded payload to the JSON output
    1.2.1  karl@lovink.net  Exit quietly when the output pipe is closed early
                            (piping into more/less/head and quitting)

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

__version__ = "1.2.1"
__author__  = "Karl Lovink"
__email__   = "karl@lovink.net"
__license__ = "GPL-3.0-or-later"

import argparse
import csv
import datetime as dt
import errno
import json
import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple


SMB2_COMMANDS = {
    0: "NEGOTIATE",
    1: "SESSION_SETUP",
    2: "LOGOFF",
    3: "TREE_CONNECT",
    4: "TREE_DISCONNECT",
    5: "CREATE",
    6: "CLOSE",
    7: "FLUSH",
    8: "READ",
    9: "WRITE",
    10: "LOCK",
    11: "IOCTL",
    12: "CANCEL",
    13: "ECHO",
    14: "QUERY_DIRECTORY",
    15: "CHANGE_NOTIFY",
    16: "QUERY_INFO",
    17: "SET_INFO",
    18: "OPLOCK_BREAK",
}

SMB1_COMMANDS = {
    0x72: "NEGOTIATE",
    0x73: "SESSION_SETUP_ANDX",
    0x74: "LOGOFF_ANDX",
    0x75: "TREE_CONNECT_ANDX",
    0x71: "TREE_DISCONNECT",
    0xA2: "NT_CREATE_ANDX",
    0xA0: "NT_TRANSACT",
    0xA4: "NT_CANCEL",
    0xA5: "NT_RENAME",
    0x2D: "OPEN_ANDX",
    0x2E: "READ_ANDX",
    0x2F: "WRITE_ANDX",
    0x04: "CLOSE",
    0x05: "FLUSH",
    0x06: "DELETE",
    0x07: "RENAME",
    0x08: "QUERY_INFORMATION",
    0x09: "SET_INFORMATION",
    0x0A: "READ",
    0x0B: "WRITE",
    0x10: "CHECK_DIRECTORY",
    0x32: "TRANSACTION2",
    0x33: "TRANSACTION2_SECONDARY",
    0x25: "TRANSACTION",
    0x26: "TRANSACTION_SECONDARY",
}

# SMB2 file-info classes (subset commonly seen).
SMB2_FILE_INFO_CLASS = {
    1: "FileDirectoryInformation",
    2: "FileFullDirectoryInformation",
    3: "FileBothDirectoryInformation",
    4: "FileBasicInformation",
    5: "FileStandardInformation",
    6: "FileInternalInformation",
    7: "FileEaInformation",
    8: "FileAccessInformation",
    9: "FileNameInformation",
    10: "FileRenameInformation",
    13: "FileDispositionInformation",
    14: "FilePositionInformation",
    16: "FileModeInformation",
    17: "FileAlignmentInformation",
    18: "FileAllInformation",
    19: "FileAllocationInformation",
    20: "FileEndOfFileInformation",
    21: "FileAlternateNameInformation",
    22: "FileStreamInformation",
    34: "FileNetworkOpenInformation",
    37: "FileIdBothDirectoryInformation",
    38: "FileIdFullDirectoryInformation",
    40: "FileNormalizedNameInformation",
}

SMB2_INFO_TYPES = {
    0x01: "FILE",
    0x02: "FILESYSTEM",
    0x03: "SECURITY",
    0x04: "QUOTA",
}

# Common FSCTL/IOCTL CtlCodes.
SMB2_CTL_CODES = {
    0x00060194: "FSCTL_DFS_GET_REFERRALS",
    0x0011400C: "FSCTL_PIPE_PEEK",
    0x00110018: "FSCTL_PIPE_WAIT",
    0x0011C017: "FSCTL_PIPE_TRANSCEIVE",
    0x001440F2: "FSCTL_SRV_COPYCHUNK",
    0x00144064: "FSCTL_SRV_ENUMERATE_SNAPSHOTS",
    0x00140078: "FSCTL_SRV_REQUEST_RESUME_KEY",
    0x001401D4: "FSCTL_LMR_REQUEST_RESILIENCY",
    0x001401FC: "FSCTL_QUERY_NETWORK_INTERFACE_INFO",
    0x000900A8: "FSCTL_GET_REPARSE_POINT",
    0x000900A4: "FSCTL_SET_REPARSE_POINT",
    0x000980C8: "FSCTL_DELETE_REPARSE_POINT",
    0x000900C0: "FSCTL_CREATE_OR_GET_OBJECT_ID",
    0x0009009C: "FSCTL_GET_OBJECT_ID",
    0x00098098: "FSCTL_SET_OBJECT_ID",
    0x000980BC: "FSCTL_SET_OBJECT_ID_EXTENDED",
    0x00140204: "FSCTL_VALIDATE_NEGOTIATE_INFO",
    0x00094264: "FSCTL_OFFLOAD_READ",
    0x00098268: "FSCTL_OFFLOAD_WRITE",
}

SMB1_TRANS2_SUBCOMMANDS = {
    0x00: "OPEN2",
    0x01: "FIND_FIRST2",
    0x02: "FIND_NEXT2",
    0x03: "QUERY_FS_INFORMATION",
    0x04: "SET_FS_INFORMATION",
    0x05: "QUERY_PATH_INFORMATION",
    0x06: "SET_PATH_INFORMATION",
    0x07: "QUERY_FILE_INFORMATION",
    0x08: "SET_FILE_INFORMATION",
    0x09: "FSCTL",
    0x0A: "IOCTL2",
    0x0B: "FIND_NOTIFY_FIRST",
    0x0C: "FIND_NOTIFY_NEXT",
    0x0D: "CREATE_DIRECTORY",
    0x0E: "SESSION_SETUP",
    0x10: "GET_DFS_REFERRAL",
    0x11: "REPORT_DFS_INCONSISTENCY",
}

SMB1_NT_TRANS_SUBCOMMANDS = {
    0x0001: "NT_TRANSACT_CREATE",
    0x0002: "NT_TRANSACT_IOCTL",
    0x0003: "NT_TRANSACT_SET_SECURITY_DESC",
    0x0004: "NT_TRANSACT_NOTIFY_CHANGE",
    0x0005: "NT_TRANSACT_RENAME",
    0x0006: "NT_TRANSACT_QUERY_SECURITY_DESC",
}


@dataclass
class PacketMeta:
    timestamp: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    tcp_seq: int
    tcp_payload: bytes


@dataclass
class TimelineEvent:
    timestamp_text: str
    src_ip: str
    dst_ip: str
    protocol: str
    smb_command: str
    operation: str
    session: str
    userid: str
    filename: str
    payload: str
    # Raw payload bytes, retained only when --payloaddecode is active and
    # capped at PAYLOAD_DECODE_MAX_BYTES; payload_bytes_length is the true
    # length before that cap.
    payload_bytes: bytes = b""
    payload_bytes_length: int = 0


class TCPDirectionReassembler:
    def __init__(self) -> None:
        self.next_seq: Optional[int] = None
        self.pending: List[Tuple[int, bytes]] = []

    def add(self, seq: int, payload: bytes) -> bytes:
        if not payload:
            return b""

        if self.next_seq is None:
            self.next_seq = seq

        if seq + len(payload) <= self.next_seq:
            return b""
        if seq < self.next_seq:
            payload = payload[self.next_seq - seq :]
            seq = self.next_seq

        self.pending.append((seq, payload))

        emitted = bytearray()
        while True:
            if self.next_seq is None:
                break
            found_idx = -1
            found_chunk = b""
            for idx, (start, data) in enumerate(self.pending):
                end = start + len(data)
                if start <= self.next_seq < end:
                    found_idx = idx
                    found_chunk = data[self.next_seq - start :]
                    break
            if found_idx < 0:
                break

            self.pending.pop(found_idx)
            emitted.extend(found_chunk)
            self.next_seq += len(found_chunk)

        return bytes(emitted)


class NBSSParser:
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

            if msg_type == 0x00 and payload:
                frames.append(payload)

        return frames


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Create SMB-only timeline from a PCAP.")
    parser.add_argument("--pcap", required=True, help="Path to source PCAP file")
    parser.add_argument(
        "--output",
        help="Optional output CSV path. If omitted, timeline is printed to stdout as CSV.",
    )
    parser.add_argument(
        "--format",
        choices=["csv", "text", "json"],
        default="csv",
        help="Output format: csv (default), text, or json.",
    )
    parser.add_argument(
        "--smbcommand",
        action="append",
        metavar="LIST",
        help=(
            "Only keep these SMB commands in the output. Comma separated and "
            "case insensitive, e.g. --smbcommand CREATE,READ,WRITE. A bare "
            "command name keeps both the request and the response; append "
            "_REQ or _RSP to keep only one direction (READ_RSP). May be given "
            "more than once. Without this option every command is written."
        ),
    )
    parser.add_argument(
        "--payloaddecode",
        action="store_true",
        help=(
            "Decode the payload of the SMB commands that carry one and add "
            "payload_encoded (hex), payload_decoded (text), payload_encoding, "
            "payload_length and payload_truncated to every record. Requires "
            f"--format json. At most {PAYLOAD_DECODE_MAX_BYTES} payload bytes "
            "are kept per event."
        ),
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print diagnostic counters and reasons for skipped packets to stderr.",
    )
    parser.add_argument(
        "--ports-only",
        action="store_true",
        help="Fast pass: only count SMB packets and unique flows, skip NBSS/SMB decoding.",
    )
    return parser.parse_args()


def format_timestamp(ts: float) -> str:
    try:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo("Europe/Amsterdam")
    except Exception:
        tz = dt.timezone.utc
    dt_obj = dt.datetime.fromtimestamp(ts, tz=tz)
    return dt_obj.strftime("%Y-%m-%d %H:%M:%S.%f %Z")


def preview_bytes(data: bytes, max_len: int = 64) -> str:
    if not data:
        return ""
    if len(data) <= max_len:
        return data.hex()
    return f"{data[:max_len].hex()}... (len={len(data)})"


# ---------------------------------------------------------------------------
# Payload decoding (--payloaddecode, JSON output only)
# ---------------------------------------------------------------------------

# Upper bound on the payload bytes kept per event. SMB reads and writes carry
# up to 64 KiB each, which would make the timeline unusable, so the retained
# slice is capped and every truncated record says so.
PAYLOAD_DECODE_MAX_BYTES = 512

# Set from main(); when False no payload bytes are retained at all, so the
# default run keeps its original memory profile.
PAYLOAD_DECODE_ENABLED = False


def retain_payload(data: bytes) -> Tuple[bytes, int]:
    """Return (capped bytes, true length) for later decoding."""
    if not PAYLOAD_DECODE_ENABLED or not data:
        return b"", 0
    return data[:PAYLOAD_DECODE_MAX_BYTES], len(data)


def _sanitize_text(text: str) -> str:
    """Replace control characters, keeping tab / newline / carriage return."""
    return "".join(
        ch if ch in "\t\r\n" or ord(ch) >= 32 else "." for ch in text
    ).replace("\x00", ".")


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\r\n")
    return printable / len(text)


def decode_payload_bytes(data: bytes) -> Tuple[str, str]:
    """Best-effort decode of a payload slice.

    Returns (encoding_label, text). SMB carries filenames and many strings as
    UTF-16LE, so that is tried first, then UTF-8; anything else falls back to
    the printable-ASCII rendering used in a hex dump's right-hand column.
    """
    if not data:
        return ("empty", "")

    # UTF-16LE shows up as a NUL in most odd-numbered byte positions.
    if len(data) >= 4 and len(data) % 2 == 0:
        odd_nulls = sum(1 for i in range(1, len(data), 2) if data[i] == 0)
        if odd_nulls / (len(data) // 2) > 0.7:
            try:
                text = data.decode("utf-16le")
                if _printable_ratio(text) > 0.8:
                    return ("utf-16le", _sanitize_text(text))
            except UnicodeDecodeError:
                pass

    try:
        text = data.decode("utf-8")
        if _printable_ratio(text) > 0.8:
            return ("utf-8", _sanitize_text(text))
    except UnicodeDecodeError:
        pass

    return (
        "binary",
        "".join(chr(b) if 32 <= b < 127 else "." for b in data),
    )


DEBUG_STATS: Dict[str, int] = {}
DEBUG_ENABLED = False
DEBUG_PROGRESS_FILE = None  # type: Optional[object]
DEBUG_PROGRESS_TOTAL = 0
DEBUG_PROGRESS_NEXT = 0
DEBUG_PROGRESS_STEP = 256 * 1024 * 1024  # 256 MiB
import time as _time
_DEBUG_T0 = 0.0


def _dbg(key: str, n: int = 1) -> None:
    if DEBUG_ENABLED:
        DEBUG_STATS[key] = DEBUG_STATS.get(key, 0) + n


def _dbg_progress() -> None:
    """Print a progress line every DEBUG_PROGRESS_STEP bytes processed."""
    global DEBUG_PROGRESS_NEXT
    if not DEBUG_ENABLED or DEBUG_PROGRESS_FILE is None:
        return
    try:
        pos = DEBUG_PROGRESS_FILE.tell()
    except Exception:
        return
    if pos < DEBUG_PROGRESS_NEXT:
        return
    DEBUG_PROGRESS_NEXT = pos + DEBUG_PROGRESS_STEP
    elapsed = _time.time() - _DEBUG_T0
    pct = (pos / DEBUG_PROGRESS_TOTAL * 100.0) if DEBUG_PROGRESS_TOTAL else 0.0
    mb = pos / (1024 * 1024)
    rate = (mb / elapsed) if elapsed > 0 else 0.0
    kept = DEBUG_STATS.get("smb_packets_kept", 0)
    frames = DEBUG_STATS.get("frames_total", 0)
    print(
        f"[debug] progress: {mb:.0f} MiB ({pct:.1f}%) elapsed={elapsed:.1f}s "
        f"rate={rate:.1f} MiB/s frames={frames} smb_kept={kept}",
        file=sys.stderr,
        flush=True,
    )


def _process_ethernet_frame(
    frame: bytes, ts: float
) -> Optional[PacketMeta]:
    _dbg("frames_total")
    _dbg_progress()
    flen = len(frame)
    if flen < 14:
        _dbg("skip_eth_short")
        return None
    ether_type = (frame[12] << 8) | frame[13]
    l2_off = 14

    # Strip up to two stacked VLAN tags.
    for _ in range(2):
        if ether_type in (0x8100, 0x88A8, 0x9100) and flen >= l2_off + 4:
            ether_type = (frame[l2_off + 2] << 8) | frame[l2_off + 3]
            l2_off += 4
            _dbg("vlan_stripped")
        else:
            break

    if ether_type == 0x0800:
        # IPv4 fast path: only do work if it's TCP on an SMB port.
        if flen < l2_off + 20:
            _dbg("skip_ip_short")
            return None
        ver_ihl = frame[l2_off]
        if (ver_ihl >> 4) != 4:
            _dbg("skip_ipv4_bad_header")
            return None
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or flen < l2_off + ihl + 4:
            _dbg("skip_ipv4_bad_header")
            return None
        if frame[l2_off + 9] != 6:
            _dbg(f"skip_ipv4_proto_{frame[l2_off + 9]}")
            return None

        # Peek TCP source/destination ports BEFORE doing more work.
        tcp_off = l2_off + ihl
        src_port = (frame[tcp_off] << 8) | frame[tcp_off + 1]
        dst_port = (frame[tcp_off + 2] << 8) | frame[tcp_off + 3]
        if src_port not in (445, 139) and dst_port not in (445, 139):
            _dbg("skip_not_smb_port")
            return None

        total_length = (frame[l2_off + 2] << 8) | frame[l2_off + 3]
        if total_length < ihl + 20:
            _dbg("ipv4_total_length_zero_or_short")
            ip_end = flen
        else:
            ip_end = l2_off + total_length
            if ip_end > flen:
                ip_end = flen

        if ip_end - tcp_off < 20:
            _dbg("skip_tcp_too_short")
            return None

        src_ip = f"{frame[l2_off+12]}.{frame[l2_off+13]}.{frame[l2_off+14]}.{frame[l2_off+15]}"
        dst_ip = f"{frame[l2_off+16]}.{frame[l2_off+17]}.{frame[l2_off+18]}.{frame[l2_off+19]}"

        seq = struct.unpack_from("!I", frame, tcp_off + 4)[0]
        offset_flags = (frame[tcp_off + 12] << 8) | frame[tcp_off + 13]
        tcp_hlen = ((offset_flags >> 12) & 0xF) * 4
        if ip_end - tcp_off < tcp_hlen or tcp_hlen < 20:
            _dbg("skip_tcp_hlen")
            return None
        payload = frame[tcp_off + tcp_hlen : ip_end]
        if not payload:
            _dbg("skip_tcp_empty")
            return None

    elif ether_type == 0x86DD:
        if flen < l2_off + 40:
            _dbg("skip_ipv6_short")
            return None
        next_hdr = frame[l2_off + 6]
        payload_len = (frame[l2_off + 4] << 8) | frame[l2_off + 5]
        offset = l2_off + 40
        EXT = (0, 43, 44, 50, 51, 60, 135)
        guard = 0
        while next_hdr in EXT and guard < 8 and offset + 8 <= flen:
            ext_next = frame[offset]
            if next_hdr == 44:
                ext_len = 8
            else:
                ext_len = (frame[offset + 1] + 1) * 8
            next_hdr = ext_next
            offset += ext_len
            guard += 1
        if next_hdr != 6:
            _dbg(f"skip_ipv6_nexthdr_{next_hdr}")
            return None
        if offset + 4 > flen:
            return None
        src_port = (frame[offset] << 8) | frame[offset + 1]
        dst_port = (frame[offset + 2] << 8) | frame[offset + 3]
        if src_port not in (445, 139) and dst_port not in (445, 139):
            _dbg("skip_not_smb_port")
            return None

        if payload_len:
            ip_end = l2_off + 40 + payload_len
            if ip_end > flen:
                ip_end = flen
        else:
            _dbg("ipv6_payload_len_zero")
            ip_end = flen
        if ip_end - offset < 20:
            _dbg("skip_tcp_too_short_v6")
            return None

        def _v6(b: bytes, start: int) -> str:
            return ":".join(
                f"{(b[start+i]<<8)|b[start+i+1]:x}" for i in range(0, 16, 2)
            )

        src_ip = _v6(frame, l2_off + 8)
        dst_ip = _v6(frame, l2_off + 24)

        seq = struct.unpack_from("!I", frame, offset + 4)[0]
        offset_flags = (frame[offset + 12] << 8) | frame[offset + 13]
        tcp_hlen = ((offset_flags >> 12) & 0xF) * 4
        if ip_end - offset < tcp_hlen or tcp_hlen < 20:
            _dbg("skip_tcp_hlen")
            return None
        payload = frame[offset + tcp_hlen : ip_end]
        if not payload:
            _dbg("skip_tcp_empty")
            return None

    else:
        _dbg(f"skip_ethertype_0x{ether_type:04x}")
        return None

    _dbg("smb_packets_kept")

    return PacketMeta(
        timestamp=ts,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        tcp_seq=seq,
        tcp_payload=payload,
    )


def _parse_classic_pcap(f, gh: bytes) -> Iterator[PacketMeta]:
    magic = gh[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
        nanos = False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
        nanos = False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
        nanos = True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"
        nanos = True
    else:
        raise RuntimeError("Unsupported capture format: expected classic PCAP")

    (_magic, _maj, _min, _tz, _sigfigs, _snaplen, network) = struct.unpack(
        endian + "IHHIIII", gh
    )
    if network != 1:
        raise RuntimeError(
            f"Unsupported link type {network}; only Ethernet is supported"
        )

    ph_fmt = endian + "IIII"
    sub_div = 1_000_000_000 if nanos else 1_000_000

    while True:
        ph = f.read(16)
        if not ph or len(ph) < 16:
            break
        ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(ph_fmt, ph)
        frame = f.read(incl_len)
        if len(frame) < incl_len:
            break
        ts = ts_sec + (ts_sub / sub_div)
        meta = _process_ethernet_frame(frame, ts)
        if meta is not None:
            yield meta


def _parse_pcapng(f, first_block: bytes) -> Iterator[PacketMeta]:
    """Parse a pcapng file. `first_block` is the first 16 bytes of the SHB
    already read from f."""

    def _detect_endian(block16: bytes) -> str:
        bom = block16[8:12]
        if bom == b"\x4d\x3c\x2b\x1a":
            return "<"
        if bom == b"\x1a\x2b\x3c\x4d":
            return ">"
        raise RuntimeError("Unsupported pcapng byte-order magic")

    endian = _detect_endian(first_block)
    block_type = struct.unpack_from(endian + "I", first_block, 0)[0]
    total_length = struct.unpack_from(endian + "I", first_block, 4)[0]
    if block_type != 0x0A0D0D0A or total_length < 16:
        raise RuntimeError("Invalid pcapng Section Header Block")

    # Skip the rest of the first SHB.
    remaining = total_length - 16
    if remaining > 0:
        f.read(remaining)

    # Per-section interface tables.
    if_tsresol: List[float] = []
    if_linktype: List[int] = []

    while True:
        hdr = f.read(8)
        if not hdr or len(hdr) < 8:
            break
        btype, blen = struct.unpack(endian + "II", hdr)

        # New Section Header Block within the file (e.g. mergecap output).
        # Re-detect endianness and reset the interface table for this section.
        if btype == 0x0A0D0D0A:
            _dbg("pcapng_shb_extra")
            # Read the rest of this SHB header (bom + major + minor = 8 bytes)
            extra = f.read(8)
            if len(extra) < 8:
                break
            new_first = hdr + extra  # 16 bytes total for endian detection
            try:
                endian = _detect_endian(new_first)
            except RuntimeError:
                break
            blen = struct.unpack_from(endian + "I", new_first, 4)[0]
            if blen < 16:
                break
            rest = blen - 16
            if rest > 0:
                f.read(rest)
            if_tsresol = []
            if_linktype = []
            continue

        if blen < 12:
            _dbg("pcapng_block_invalid_len")
            break
        body_len = blen - 12
        body = f.read(body_len)
        trailer = f.read(4)
        if len(body) < body_len or len(trailer) < 4:
            _dbg("pcapng_truncated")
            break
        _dbg(f"pcapng_block_0x{btype:08x}")

        if btype == 0x00000001:  # Interface Description Block
            if len(body) < 8:
                continue
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            resolution = 1e-6
            opt_off = 8
            while opt_off + 4 <= len(body):
                opt_code, opt_len = struct.unpack_from(
                    endian + "HH", body, opt_off
                )
                opt_off += 4
                if opt_code == 0 and opt_len == 0:
                    break
                if opt_off + opt_len > len(body):
                    break
                if opt_code == 9 and opt_len >= 1:
                    raw = body[opt_off]
                    if raw & 0x80:
                        resolution = 2.0 ** (-(raw & 0x7F))
                    else:
                        resolution = 10.0 ** (-raw)
                pad = (4 - (opt_len % 4)) % 4
                opt_off += opt_len + pad
            if_tsresol.append(resolution)
            if_linktype.append(linktype)
            _dbg(f"pcapng_idb_linktype_{linktype}")

        elif btype == 0x00000006:  # Enhanced Packet Block
            if len(body) < 20:
                continue
            iface_id = struct.unpack_from(endian + "I", body, 0)[0]
            ts_high = struct.unpack_from(endian + "I", body, 4)[0]
            ts_low = struct.unpack_from(endian + "I", body, 8)[0]
            cap_len = struct.unpack_from(endian + "I", body, 12)[0]
            ts_units = (ts_high << 32) | ts_low
            resolution = (
                if_tsresol[iface_id] if iface_id < len(if_tsresol) else 1e-6
            )
            ts = ts_units * resolution
            linktype = (
                if_linktype[iface_id] if iface_id < len(if_linktype) else 1
            )
            if linktype != 1:
                _dbg(f"pcapng_skip_linktype_{linktype}")
                continue
            if 20 + cap_len > len(body):
                _dbg("pcapng_epb_truncated")
                continue
            frame = body[20 : 20 + cap_len]
            meta = _process_ethernet_frame(frame, ts)
            if meta is not None:
                yield meta

        elif btype == 0x00000003:  # Simple Packet Block
            if len(body) < 4:
                continue
            orig_len = struct.unpack_from(endian + "I", body, 0)[0]
            cap_len = min(orig_len, len(body) - 4)
            frame = body[4 : 4 + cap_len]
            meta = _process_ethernet_frame(frame, 0.0)
            if meta is not None:
                yield meta

        elif btype == 0x00000002:  # Obsolete Packet Block
            if len(body) < 20:
                continue
            iface_id = struct.unpack_from(endian + "H", body, 0)[0]
            # drops_count(2) ts_high(4) ts_low(4) cap_len(4) orig_len(4)
            ts_high = struct.unpack_from(endian + "I", body, 4)[0]
            ts_low = struct.unpack_from(endian + "I", body, 8)[0]
            cap_len = struct.unpack_from(endian + "I", body, 12)[0]
            ts_units = (ts_high << 32) | ts_low
            resolution = (
                if_tsresol[iface_id] if iface_id < len(if_tsresol) else 1e-6
            )
            ts = ts_units * resolution
            linktype = (
                if_linktype[iface_id] if iface_id < len(if_linktype) else 1
            )
            if linktype != 1:
                continue
            if 20 + cap_len > len(body):
                continue
            frame = body[20 : 20 + cap_len]
            meta = _process_ethernet_frame(frame, ts)
            if meta is not None:
                yield meta

        # Other block types are ignored (NRB, ISB, custom, etc.).


def parse_pcap_packets(path: Path) -> Iterator[PacketMeta]:
    global DEBUG_PROGRESS_FILE, DEBUG_PROGRESS_TOTAL, DEBUG_PROGRESS_NEXT, _DEBUG_T0
    with open(path, "rb") as f:
        if DEBUG_ENABLED:
            try:
                DEBUG_PROGRESS_TOTAL = path.stat().st_size
            except Exception:
                DEBUG_PROGRESS_TOTAL = 0
            DEBUG_PROGRESS_FILE = f
            DEBUG_PROGRESS_NEXT = DEBUG_PROGRESS_STEP
            _DEBUG_T0 = _time.time()
            print(
                f"[debug] reading {path} ({DEBUG_PROGRESS_TOTAL/1024/1024:.0f} MiB)",
                file=sys.stderr,
                flush=True,
            )
        try:
            head = f.read(16)
            if len(head) < 16:
                raise RuntimeError("PCAP file is too small")
            magic4 = head[:4]
            if magic4 == b"\x0a\x0d\x0d\x0a":
                yield from _parse_pcapng(f, head)
                return
            rest = f.read(8)
            if len(rest) < 8:
                raise RuntimeError("PCAP file is too small")
            gh = head + rest
            yield from _parse_classic_pcap(f, gh)
        finally:
            DEBUG_PROGRESS_FILE = None


# SMB2 commands that operate on a FileId (offset within the request/response body)
# Body starts at offset 64 in the SMB2 message.
SMB2_FILEID_OFFSETS: Dict[Tuple[int, bool], int] = {
    # CLOSE request: StructureSize(2) Flags(2) Reserved(4) FileId(16)
    (6, False): 8,
    # FLUSH request: StructureSize(2) Reserved1(2) Reserved2(4) FileId(16)
    (7, False): 8,
    # READ request: StructureSize(2) Padding(1) Flags(1) Length(4) Offset(8) FileId(16)
    (8, False): 16,
    # WRITE request: StructureSize(2) DataOffset(2) Length(4) Offset(8) FileId(16)
    (9, False): 16,
    # LOCK request: StructureSize(2) LockCount(2) LockSequence(4) FileId(16)
    (10, False): 8,
    # IOCTL request: StructureSize(2) Reserved(2) CtlCode(4) FileId(16)
    (11, False): 8,
    # QUERY_DIRECTORY request: StructureSize(2) FileInfoClass(1) Flags(1) FileIndex(4) FileId(16)
    (14, False): 8,
    # CHANGE_NOTIFY request: StructureSize(2) Flags(2) OutputBufferLength(4) FileId(16)
    (15, False): 8,
    # QUERY_INFO request: StructureSize(2) InfoType(1) FileInfoClass(1) OutputBufferLength(4)
    #   InputBufferOffset(2) Reserved(2) InputBufferLength(4) AdditionalInformation(4)
    #   Flags(4) FileId(16)
    (16, False): 24,
    # SET_INFO request: StructureSize(2) InfoType(1) FileInfoClass(1) BufferLength(4)
    #   BufferOffset(2) Reserved(2) AdditionalInformation(4) FileId(16)
    (17, False): 16,
}


def _split_smb2_chain(smb: bytes) -> List[bytes]:
    """Split an SMB2 message into its compounded sub-messages via NextCommand."""
    out: List[bytes] = []
    offset = 0
    n = len(smb)
    while offset + 64 <= n and smb[offset : offset + 4] == b"\xfeSMB":
        next_cmd = struct.unpack_from("<I", smb, offset + 20)[0]
        if next_cmd == 0:
            out.append(smb[offset:])
            break
        end = offset + next_cmd
        if end <= offset or end > n:
            out.append(smb[offset:])
            break
        out.append(smb[offset:end])
        offset = end
    if not out:
        out.append(smb)
    return out


def _smb2_operation_detail(
    cmd_id: int, is_response: bool, smb: bytes
) -> str:
    """Return a sub-operation/file-operation string for an SMB2 message."""
    if len(smb) < 64:
        return ""
    body = smb[64:]

    # CREATE request: include disposition + access
    if cmd_id == 5 and not is_response and len(body) >= 56:
        try:
            desired_access = struct.unpack_from("<I", body, 24)[0]
            create_disp = struct.unpack_from("<I", body, 36)[0]
            create_opts = struct.unpack_from("<I", body, 40)[0]
            disp_names = {
                0: "SUPERSEDE", 1: "OPEN", 2: "CREATE",
                3: "OPEN_IF", 4: "OVERWRITE", 5: "OVERWRITE_IF",
            }
            return (
                f"disposition={disp_names.get(create_disp, hex(create_disp))} "
                f"access=0x{desired_access:08x} options=0x{create_opts:08x}"
            )
        except Exception:
            return ""

    # READ request: length + offset
    if cmd_id == 8 and not is_response and len(body) >= 16:
        length = struct.unpack_from("<I", body, 4)[0]
        offset = struct.unpack_from("<Q", body, 8)[0]
        return f"length={length} offset={offset}"

    # WRITE request: length + offset
    if cmd_id == 9 and not is_response and len(body) >= 16:
        length = struct.unpack_from("<I", body, 4)[0]
        offset = struct.unpack_from("<Q", body, 8)[0]
        return f"length={length} offset={offset}"

    # IOCTL: CtlCode
    if cmd_id == 11 and len(body) >= 8:
        ctl_code = struct.unpack_from("<I", body, 4)[0]
        name = SMB2_CTL_CODES.get(ctl_code, f"0x{ctl_code:08x}")
        return f"ctl_code={name}"

    # QUERY_DIRECTORY: file info class + search pattern
    if cmd_id == 14 and not is_response and len(body) >= 32:
        info_class = body[2]
        cls_name = SMB2_FILE_INFO_CLASS.get(info_class, f"0x{info_class:02x}")
        try:
            name_off = struct.unpack_from("<H", body, 24)[0]
            name_len = struct.unpack_from("<H", body, 26)[0]
            pattern = ""
            if name_len and name_off + name_len <= len(smb):
                pattern = smb[name_off : name_off + name_len].decode(
                    "utf-16le", errors="ignore"
                )
            if pattern:
                return f"info_class={cls_name} pattern={pattern}"
            return f"info_class={cls_name}"
        except Exception:
            return f"info_class={cls_name}"

    # QUERY_INFO / SET_INFO: info_type + file info class
    if cmd_id in (16, 17) and not is_response and len(body) >= 4:
        info_type = body[2]
        info_class = body[3]
        it = SMB2_INFO_TYPES.get(info_type, f"0x{info_type:02x}")
        ic = SMB2_FILE_INFO_CLASS.get(info_class, f"0x{info_class:02x}")
        return f"info_type={it} info_class={ic}"

    # SESSION_SETUP / TREE_CONNECT / NEGOTIATE — no extra detail needed
    return ""


def _extract_ntlmssp_user(blob: bytes) -> str:
    """Scan a buffer for an NTLMSSP AUTHENTICATE (type 3) message and return
    DOMAIN\\user if found, else an empty string."""
    sig = b"NTLMSSP\x00"
    idx = blob.find(sig)
    while idx != -1:
        if idx + 64 <= len(blob):
            msg_type = struct.unpack_from("<I", blob, idx + 8)[0]
            if msg_type == 3:
                base = idx
                try:
                    dom_len = struct.unpack_from("<H", blob, base + 28)[0]
                    dom_off = struct.unpack_from("<I", blob, base + 32)[0]
                    usr_len = struct.unpack_from("<H", blob, base + 36)[0]
                    usr_off = struct.unpack_from("<I", blob, base + 40)[0]
                    flags = struct.unpack_from("<I", blob, base + 60)[0]
                    unicode = bool(flags & 0x00000001)
                    enc = "utf-16le" if unicode else "latin-1"
                    domain = ""
                    user = ""
                    if dom_len and base + dom_off + dom_len <= len(blob):
                        domain = blob[base + dom_off : base + dom_off + dom_len].decode(
                            enc, errors="ignore"
                        )
                    if usr_len and base + usr_off + usr_len <= len(blob):
                        user = blob[base + usr_off : base + usr_off + usr_len].decode(
                            enc, errors="ignore"
                        )
                    if user and domain:
                        return f"{domain}\\{user}"
                    if user:
                        return user
                    if domain:
                        return domain
                except Exception:
                    pass
        idx = blob.find(sig, idx + 1)
    return ""


def _format_userid(user: str, session_or_uid: int, prefix: str) -> str:
    if user:
        return user
    return ""


# Many SMB workloads use share layouts like \\<server>\share\<username>\... so
# when we don't yet know the authenticated user (no NTLMSSP / Kerberos seen),
# the first path component of an SMB filename is a useful proxy for the user.
# Returns the leading segment of `filename` before the first '\' or '/'.
def _userid_from_filename(filename: str) -> str:
    if not filename:
        return ""
    name = filename.lstrip("\\/")
    for sep in ("\\", "/"):
        idx = name.find(sep)
        if idx > 0:
            return name[:idx]
    return ""


def _format_session(session_or_uid: int, prefix: str) -> str:
    if session_or_uid:
        return f"0x{session_or_uid:x}"
    return ""


def decode_smb_event(
    meta: PacketMeta,
    smb: bytes,
    create_pending: Dict[Tuple[Tuple[str, int, str, int], int], str],
    fid_to_name: Dict[bytes, str],
    session_to_user: Dict[int, str],
    uid_to_user: Dict[int, str],
) -> Optional[TimelineEvent]:
    if len(smb) < 4:
        return None

    ts_text = format_timestamp(meta.timestamp)

    if smb[:4] == b"\xfeSMB":
        if len(smb) < 64:
            return None

        cmd_id = struct.unpack_from("<H", smb, 12)[0]
        flags = struct.unpack_from("<I", smb, 16)[0]
        message_id = struct.unpack_from("<Q", smb, 24)[0]
        session_id = struct.unpack_from("<Q", smb, 40)[0]
        is_response = (flags & 0x00000001) != 0
        cmd_name = SMB2_COMMANDS.get(cmd_id, f"CMD_{cmd_id}")
        direction = "RSP" if is_response else "REQ"

        body_payload = smb[64:]
        payload_text = preview_bytes(body_payload)
        payload_raw = body_payload
        filename = ""
        operation = _smb2_operation_detail(cmd_id, is_response, smb)

        # SESSION_SETUP request: try to extract the NTLMSSP authenticated user.
        if cmd_id == 1 and not is_response and len(smb) >= 64 + 24:
            try:
                sec_off = struct.unpack_from("<H", smb, 64 + 12)[0]
                sec_len = struct.unpack_from("<H", smb, 64 + 14)[0]
                if sec_len and sec_off + sec_len <= len(smb):
                    user = _extract_ntlmssp_user(smb[sec_off : sec_off + sec_len])
                    if user and session_id:
                        session_to_user[session_id] = user
            except Exception:
                pass

        # CREATE request: parse filename and remember it for the response correlation.
        if cmd_id == 5 and not is_response and len(smb) >= 112:
            name_offset = struct.unpack_from("<H", smb, 64 + 44)[0]
            name_len = struct.unpack_from("<H", smb, 64 + 46)[0]
            if name_len and name_offset + name_len <= len(smb):
                try:
                    filename = smb[name_offset : name_offset + name_len].decode(
                        "utf-16le", errors="ignore"
                    )
                    payload_text = f"filename={filename}"
                    rsp_key = (
                        (meta.dst_ip, meta.dst_port, meta.src_ip, meta.src_port),
                        message_id,
                    )
                    create_pending[rsp_key] = filename
                except Exception:
                    pass

        # CREATE response: extract FileId and bind it to the remembered filename.
        if cmd_id == 5 and is_response and len(smb) >= 64 + 88 + 16:
            file_id = bytes(smb[64 + 64 : 64 + 64 + 16])
            req_key = (
                (meta.src_ip, meta.src_port, meta.dst_ip, meta.dst_port),
                message_id,
            )
            name = create_pending.pop(req_key, "")
            if name:
                fid_to_name[file_id] = name
                filename = name
            else:
                filename = fid_to_name.get(file_id, "")

        # Other FileId-bearing requests: look up filename.
        fid_offset = SMB2_FILEID_OFFSETS.get((cmd_id, is_response))
        if fid_offset is not None and len(smb) >= 64 + fid_offset + 16:
            file_id = bytes(smb[64 + fid_offset : 64 + fid_offset + 16])
            name = fid_to_name.get(file_id, "")
            if name:
                filename = name
            if cmd_id == 6 and not is_response and file_id in fid_to_name:
                del fid_to_name[file_id]

        if cmd_id == 8 and is_response and len(smb) >= 72:
            data_offset = smb[66]
            data_length = struct.unpack_from("<I", smb, 68)[0]
            if data_length and data_offset + data_length <= len(smb):
                data = smb[data_offset : data_offset + data_length]
                payload_text = f"read_data={preview_bytes(data)}"
                payload_raw = data

        if cmd_id == 9 and not is_response and len(smb) >= 80:
            data_offset = struct.unpack_from("<H", smb, 66)[0]
            data_length = struct.unpack_from("<I", smb, 68)[0]
            if data_length and data_offset + data_length <= len(smb):
                data = smb[data_offset : data_offset + data_length]
                payload_text = f"write_data={preview_bytes(data)}"
                payload_raw = data

        payload_kept, payload_len = retain_payload(payload_raw)
        return TimelineEvent(
            timestamp_text=ts_text,
            src_ip=meta.src_ip,
            dst_ip=meta.dst_ip,
            protocol="SMB2",
            smb_command=f"{cmd_name}_{direction}",
            operation=operation,
            session=_format_session(session_id, "session"),
            userid=_format_userid(
                session_to_user.get(session_id, ""), session_id, "session"
            ) or _userid_from_filename(filename),
            filename=filename,
            payload=payload_text,
            payload_bytes=payload_kept,
            payload_bytes_length=payload_len,
        )

    if smb[:4] == b"\xffSMB":
        if len(smb) < 33:
            return None

        cmd = smb[4]
        flags = smb[9]
        flags2 = struct.unpack_from("<H", smb, 10)[0]
        unicode = bool(flags2 & 0x8000)
        is_response = (flags & 0x80) != 0
        uid = struct.unpack_from("<H", smb, 28)[0]
        cmd_name = SMB1_COMMANDS.get(cmd, f"CMD_0x{cmd:02x}")
        direction = "RSP" if is_response else "REQ"

        word_count = smb[32]
        params_end = 33 + (word_count * 2)
        if params_end + 2 > len(smb):
            payload_raw = smb[33:]
            payload_text = preview_bytes(payload_raw)
            byte_count = 0
            data_start = params_end
            data_end = params_end
        else:
            byte_count = struct.unpack_from("<H", smb, params_end)[0]
            data_start = params_end + 2
            data_end = min(data_start + byte_count, len(smb))
            payload_raw = smb[data_start:data_end]
            payload_text = preview_bytes(payload_raw)

        operation = ""
        filename = ""

        def _read_smb1_string(buf: bytes, start: int) -> str:
            if start >= len(buf):
                return ""
            if unicode:
                # 1-byte align if needed (SMB1 unicode strings are word-aligned
                # relative to start of SMB header).
                if (start - 0) % 2 == 1 and start < len(buf):
                    start += 1
                end = start
                while end + 1 < len(buf):
                    if buf[end] == 0 and buf[end + 1] == 0:
                        break
                    end += 2
                try:
                    return buf[start:end].decode("utf-16le", errors="ignore")
                except Exception:
                    return ""
            else:
                end = buf.find(b"\x00", start)
                if end < 0:
                    end = len(buf)
                try:
                    return buf[start:end].decode("latin-1", errors="ignore")
                except Exception:
                    return ""

        # SESSION_SETUP_ANDX request: try to extract the NTLMSSP authenticated user.
        if cmd == 0x73 and not is_response and data_start < data_end:
            try:
                # SecurityBlobLength is the second WORD of the parameters for NT LM 0.12
                # extended-security setup. Be tolerant: just scan the data area.
                user = _extract_ntlmssp_user(smb[data_start:data_end])
                if user and uid:
                    uid_to_user[uid] = user
            except Exception:
                pass

        # NT_CREATE_ANDX request: filename in data area
        if cmd == 0xA2 and not is_response and word_count >= 24 and params_end <= len(smb):
            try:
                name_len = struct.unpack_from("<H", smb, 33 + 2 + 2 + 1)[0]  # NameLength
                # Actual NameLength offset: AndXCommand(1) AndXReserved(1) AndXOffset(2)
                # Reserved(1) NameLength(2) ... -> offset 33 + 5 = 38
                name_len = struct.unpack_from("<H", smb, 33 + 5)[0]
                if name_len and data_start + name_len <= len(smb):
                    filename = smb[data_start : data_start + name_len].decode(
                        "utf-16le" if unicode else "latin-1", errors="ignore"
                    ).rstrip("\x00")
            except Exception:
                pass

        # OPEN_ANDX request: filename in data area
        if cmd == 0x2D and not is_response and data_start < data_end:
            filename = _read_smb1_string(smb, data_start)

        # TRANSACTION2 request: subcommand in SetupWords
        if cmd == 0x32 and not is_response and word_count >= 14:
            try:
                setup_count = smb[33 + 26]  # SetupCount byte
                if setup_count >= 1 and word_count >= 15:
                    sub = struct.unpack_from("<H", smb, 33 + 28)[0]
                    sub_name = SMB1_TRANS2_SUBCOMMANDS.get(sub, f"0x{sub:04x}")
                    operation = f"trans2_sub={sub_name}"
            except Exception:
                pass

        # NT_TRANSACT request: Function field
        if cmd == 0xA0 and not is_response and word_count >= 19:
            try:
                function = struct.unpack_from("<H", smb, 33 + 1 + 2 + 4)[0]
                # MaxSetupCount(1) Reserved1(2) TotalParameterCount(4) TotalDataCount(4)
                # MaxParameterCount(4) MaxDataCount(4) ParameterCount(4) ParameterOffset(4)
                # DataCount(4) DataOffset(4) SetupCount(1) Function(2)
                # offset = 1 + 2 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + 4 + 1 = 36
                function = struct.unpack_from("<H", smb, 33 + 37)[0]
                fn_name = SMB1_NT_TRANS_SUBCOMMANDS.get(function, f"0x{function:04x}")
                operation = f"nt_trans_fn={fn_name}"
            except Exception:
                pass

        # DELETE / RENAME / QUERY_INFORMATION / CHECK_DIRECTORY: filename in data area
        if cmd in (0x06, 0x07, 0x08, 0x09, 0x10) and not is_response and data_start < len(smb):
            # Data area begins with BufferFormat(1) + path string.
            if data_start < len(smb) and smb[data_start] == 0x04:
                filename = _read_smb1_string(smb, data_start + 1)
            else:
                filename = _read_smb1_string(smb, data_start)

        payload_kept, payload_len = retain_payload(payload_raw)
        return TimelineEvent(
            timestamp_text=ts_text,
            src_ip=meta.src_ip,
            dst_ip=meta.dst_ip,
            protocol="SMB1",
            smb_command=f"{cmd_name}_{direction}",
            operation=operation,
            session=_format_session(uid, "uid"),
            userid=_format_userid(uid_to_user.get(uid, ""), uid, "uid")
                or _userid_from_filename(filename),
            filename=filename,
            payload=payload_text,
            payload_bytes=payload_kept,
            payload_bytes_length=payload_len,
        )

    return None


def build_timeline(pcap_path: Path) -> List[TimelineEvent]:
    events: List[TimelineEvent] = []

    reassemblers: Dict[Tuple[str, int, str, int], TCPDirectionReassembler] = {}
    nbss_parsers: Dict[Tuple[str, int, str, int], NBSSParser] = {}

    # CREATE request -> response correlation: keyed by (response-direction flow, message_id).
    create_pending: Dict[Tuple[Tuple[str, int, str, int], int], str] = {}
    # SMB2 FileId -> filename mapping (cleared on CLOSE).
    fid_to_name: Dict[bytes, str] = {}
    # SMB2 SessionId -> authenticated user (DOMAIN\\user).
    session_to_user: Dict[int, str] = {}
    # SMB1 UID -> authenticated user (DOMAIN\\user).
    uid_to_user: Dict[int, str] = {}

    for pkt in parse_pcap_packets(pcap_path):
        dir_key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)

        reassembler = reassemblers.get(dir_key)
        if reassembler is None:
            reassembler = TCPDirectionReassembler()
            reassemblers[dir_key] = reassembler

        nbss = nbss_parsers.get(dir_key)
        if nbss is None:
            nbss = NBSSParser()
            nbss_parsers[dir_key] = nbss

        new_data = reassembler.add(pkt.tcp_seq, pkt.tcp_payload)
        if not new_data:
            continue

        for smb in nbss.feed(new_data):
            _dbg("nbss_messages")
            if smb[:4] == b"\xfeSMB":
                _dbg("smb2_messages")
                pieces = _split_smb2_chain(smb)
                if len(pieces) > 1:
                    _dbg("smb2_compound_chains")
            elif smb[:4] == b"\xffSMB":
                _dbg("smb1_messages")
                pieces = [smb]
            elif smb[:4] == b"\xfdSMB":
                _dbg("smb3_encrypted_skipped")
                continue
            else:
                _dbg("nbss_unknown_payload")
                pieces = [smb]
            for piece in pieces:
                event = decode_smb_event(
                    pkt,
                    piece,
                    create_pending,
                    fid_to_name,
                    session_to_user,
                    uid_to_user,
                )
                if event is not None:
                    events.append(event)
                else:
                    _dbg("decode_returned_none")

    events.sort(key=lambda e: e.timestamp_text)
    return events


# Direction suffixes appended to every command name in TimelineEvent.smb_command.
COMMAND_DIRECTIONS = ("_REQ", "_RSP")


def _strip_direction(name: str) -> str:
    """Return a command name without its _REQ / _RSP direction suffix."""
    for suffix in COMMAND_DIRECTIONS:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def parse_command_selectors(values: Optional[List[str]]) -> Optional[List[str]]:
    """Turn --smbcommand values into a normalized selector list.

    Accepts comma separated names, repeated options, and any mix of case.
    Returns None when the option was not used, or an empty list when it was
    used but held no usable name (the caller reports that as an error).
    """
    if not values:
        return None

    selectors: List[str] = []
    for raw in values:
        for part in raw.split(","):
            name = part.strip().upper()
            if name and name not in selectors:
                selectors.append(name)
    return selectors


def warn_unknown_selectors(selectors: List[str]) -> None:
    """Warn about selectors that match no command in the SMB command tables."""
    known = {name.upper() for name in SMB1_COMMANDS.values()}
    known |= {name.upper() for name in SMB2_COMMANDS.values()}

    unknown = [
        selector
        for selector in selectors
        # Names like CMD_0X2E are what the decoder emits for commands that are
        # absent from the tables, so accept them as deliberate selectors.
        if _strip_direction(selector) not in known
        and not _strip_direction(selector).startswith("CMD_0X")
    ]
    if unknown:
        print(
            "[!] --smbcommand: unknown SMB command name(s): "
            f"{', '.join(unknown)} (these match nothing)",
            file=sys.stderr,
        )


def filter_events(
    events: List[TimelineEvent], selectors: Optional[List[str]]
) -> List[TimelineEvent]:
    """Keep only the events whose SMB command was selected.

    A selector without a direction suffix (CREATE) keeps both the request and
    the response; one with a suffix (CREATE_RSP) keeps that direction only.
    """
    if not selectors:
        return events

    wanted = set(selectors)
    return [
        event
        for event in events
        if event.smb_command.upper() in wanted
        or _strip_direction(event.smb_command.upper()) in wanted
    ]


def write_csv(events: List[TimelineEvent], output_path: Optional[Path]) -> None:
    header = [
        "human readable timestamp",
        "src ip",
        "dst ip",
        "protocol",
        "smb command",
        "operation",
        "session",
        "userid",
        "filename",
        "payload",
    ]

    def row(e: TimelineEvent) -> List[str]:
        return [
            e.timestamp_text,
            e.src_ip,
            e.dst_ip,
            e.protocol,
            e.smb_command,
            e.operation,
            e.session,
            e.userid,
            e.filename,
            e.payload,
        ]

    if output_path is None:
        writer = csv.writer(sys.stdout)
        writer.writerow(header)
        for e in events:
            writer.writerow(row(e))
        return

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        for e in events:
            writer.writerow(row(e))


def write_json(
    events: List[TimelineEvent],
    output_path: Optional[Path],
    decode_payload: bool = False,
) -> None:
    def to_record(e: TimelineEvent) -> dict:
        record = {
            "timestamp": e.timestamp_text,
            "src_ip": e.src_ip,
            "dst_ip": e.dst_ip,
            "protocol": e.protocol,
            "smb_command": e.smb_command,
            "operation": e.operation,
            "session": e.session,
            "userid": e.userid,
            "filename": e.filename,
            "payload": e.payload,
        }

        if decode_payload:
            encoding, text = decode_payload_bytes(e.payload_bytes)
            record["payload_length"] = e.payload_bytes_length
            record["payload_encoded"] = e.payload_bytes.hex()
            record["payload_decoded"] = text
            record["payload_encoding"] = encoding
            record["payload_truncated"] = (
                e.payload_bytes_length > len(e.payload_bytes)
            )

        return record

    if output_path is None:
        for e in events:
            sys.stdout.write(json.dumps(to_record(e), ensure_ascii=False))
            sys.stdout.write("\n")
        return

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8", newline="\n") as f:
        for e in events:
            f.write(json.dumps(to_record(e), ensure_ascii=False))
            f.write("\n")


def write_text(events: List[TimelineEvent], output_path: Optional[Path]) -> None:
    lines: List[str] = []
    for e in events:
        lines.append(
            f"{e.timestamp_text} || {e.src_ip} || {e.dst_ip} || {e.protocol} || {e.smb_command} || {e.operation} || {e.session} || {e.userid} || {e.filename} || {e.payload}"
        )

    if output_path is None:
        for line in lines:
            print(line)
        return

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8", newline="\n") as f:
        for line in lines:
            f.write(line)
            f.write("\n")


def main() -> int:
    args = parse_args()

    global DEBUG_ENABLED
    DEBUG_ENABLED = bool(args.debug)

    pcap_path = Path(args.pcap)
    if not pcap_path.exists() or not pcap_path.is_file():
        print(f"[-] PCAP not found: {pcap_path}", file=sys.stderr)
        return 2

    if args.payloaddecode and args.format != "json":
        print(
            "[-] --payloaddecode is only available with --format json "
            f"(current format: {args.format})",
            file=sys.stderr,
        )
        return 2

    global PAYLOAD_DECODE_ENABLED
    PAYLOAD_DECODE_ENABLED = bool(args.payloaddecode)

    selectors = parse_command_selectors(args.smbcommand)
    if selectors is not None:
        if not selectors:
            print(
                "[-] --smbcommand was given without any command name",
                file=sys.stderr,
            )
            return 2
        warn_unknown_selectors(selectors)

    if args.ports_only:
        if selectors is not None:
            print(
                "[!] --smbcommand is ignored with --ports-only "
                "(that pass does not decode SMB commands)",
                file=sys.stderr,
            )
        flows: Dict[Tuple[str, int, str, int], int] = {}
        bytes_total = 0
        try:
            for pkt in parse_pcap_packets(pcap_path):
                key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
                flows[key] = flows.get(key, 0) + 1
                bytes_total += len(pkt.tcp_payload)
        except RuntimeError as exc:
            print(f"[-] {exc}", file=sys.stderr)
            return 3
        print(
            f"[+] ports-only: {sum(flows.values())} SMB TCP packets across "
            f"{len(flows)} flows, {bytes_total/1024/1024:.1f} MiB SMB payload",
            file=sys.stderr,
        )
        for (sip, sp, dip, dp), n in sorted(
            flows.items(), key=lambda kv: -kv[1]
        )[:50]:
            print(f"  {sip}:{sp} -> {dip}:{dp}  packets={n}", file=sys.stderr)
        if DEBUG_ENABLED:
            print("[debug] counters:", file=sys.stderr)
            for k in sorted(DEBUG_STATS):
                print(f"  {k}: {DEBUG_STATS[k]}", file=sys.stderr)
        return 0

    try:
        events = build_timeline(pcap_path)
    except RuntimeError as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"[-] Unhandled error: {exc}", file=sys.stderr)
        return 4

    if selectors:
        decoded = len(events)
        events = filter_events(events, selectors)
        print(
            f"[+] --smbcommand {','.join(selectors)}: kept {len(events)} of "
            f"{decoded} decoded events",
            file=sys.stderr,
        )

    output_path = Path(args.output) if args.output else None
    if args.format == "csv":
        write_csv(events, output_path)
    elif args.format == "json":
        write_json(events, output_path, decode_payload=bool(args.payloaddecode))
    else:
        write_text(events, output_path)

    if output_path is not None:
        print(
            f"[+] Wrote {len(events)} SMB timeline events to {output_path} ({args.format})",
            file=sys.stderr,
        )

    if DEBUG_ENABLED:
        print("[debug] counters:", file=sys.stderr)
        for k in sorted(DEBUG_STATS):
            print(f"  {k}: {DEBUG_STATS[k]}", file=sys.stderr)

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


def run() -> int:
    """Run main() and survive a reader that closes the pipe early.

    Piping into `more`, `less` or `head` and quitting closes our stdout, so
    the next write fails. Exit quietly instead of dumping a traceback. Any
    other OSError (a full disk while writing --output, say) is left to
    propagate, because that is a real failure worth showing.
    """
    try:
        rc = main()
        sys.stdout.flush()
        return rc
    except OSError as exc:
        if exc.errno not in CLOSED_PIPE_ERRNOS:
            raise
        _silence_stdout()
        return 141  # shell convention for a process ended by SIGPIPE
    except KeyboardInterrupt:
        print("[-] Interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(run())
