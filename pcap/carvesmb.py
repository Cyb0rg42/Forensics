#!/usr/bin/env python3
"""
Script:   carvesmb.py

Abstract:
    Carve SMB payload files from a PCAP using pure Python parsing.
    Reconstructs files transferred over SMB1/SMB2 directly from a PCAP
    capture by parsing TCP, NetBIOS Session Service, and SMB CREATE/READ/WRITE
    operations end-to-end. Produces a directory tree of carved file payloads,
    with optional Zeek smb_files.log cross-checking for coverage analysis.

Features:
    - No tshark or external CLI tools.
    - Parses classic PCAP (libpcap) with Ethernet/IPv4/TCP.
    - Reassembles TCP streams and NetBIOS Session Service messages.
    - Supports SMB2 CREATE/READ/WRITE correlation.
    - Supports SMB1 FILE OPEN / NT CREATE and READ/WRITE AndX best-effort
      carving.

Usage:
    python carvesmb.py --pcap capture.pcap --outputdir carved

History:
    1.0.0  karl@lovink.net  Initial version
    1.0.1  karl@lovink.net  Fix __future__ import order; carve standard-size
                            SMB2 reads (113-byte request guard); read SMB2
                            CreateOptions at the correct offset (no more
                            capture-aborting crash on empty-name CREATE); fix
                            SMB1 READ_ANDX response DataLength/DataOffset;
                            isolate malformed PDUs so one cannot abort the run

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

__version__ = "1.0.1"
__author__  = "Karl Lovink"
__email__   = "karl@lovink.net"
__license__ = "GPL-3.0-or-later"

import argparse
import datetime as dt
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
import shutil
from typing import Dict, Iterator, List, Optional, Set, Tuple


SMB2_CMD_CREATE = 5
SMB2_CMD_READ = 8
SMB2_CMD_WRITE = 9

SMB1_COM_OPEN_ANDX = 0x2D
SMB1_COM_READ_ANDX = 0x2E
SMB1_COM_WRITE_ANDX = 0x2F
SMB1_COM_NT_CREATE_ANDX = 0xA2


@dataclass
class PacketMeta:
    frame_no: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    tcp_seq: int
    tcp_payload: bytes


class TCPDirectionReassembler:
    """Reassembles a single TCP direction by sequence number.

    Sequence numbers are 32-bit and wrap around. All comparisons use signed
    modulo-32 arithmetic so a direction can carry > 4 GiB of payload without
    stalling, which would otherwise cause every subsequent segment to be
    silently dropped.
    """

    SEQ_MOD = 1 << 32
    SEQ_HALF = 1 << 31
    PENDING_BYTES_CAP = 8 * 1024 * 1024  # bound out-of-order memory per direction
    PENDING_SEGS_CAP = 4096

    def __init__(self) -> None:
        self.next_seq: Optional[int] = None  # 32-bit (modulo)
        self.pending: List[Tuple[int, bytes]] = []
        self.pending_bytes = 0
        self.output = bytearray()
        self.gaps_resynced = 0

    @classmethod
    def _seq_lt(cls, a: int, b: int) -> bool:
        """True if a < b in modulo-32 sequence-number arithmetic."""
        return ((a - b) & (cls.SEQ_MOD - 1)) >= cls.SEQ_HALF

    @classmethod
    def _seq_le(cls, a: int, b: int) -> bool:
        return a == b or cls._seq_lt(a, b)

    @classmethod
    def _seq_diff(cls, a: int, b: int) -> int:
        """Signed distance a - b in modulo-32 arithmetic (range [-2^31, 2^31))."""
        d = (a - b) & (cls.SEQ_MOD - 1)
        if d >= cls.SEQ_HALF:
            d -= cls.SEQ_MOD
        return d

    def _insert_segment(self, seq: int, payload: bytes) -> None:
        if not payload:
            return
        self.pending.append((seq, payload))
        self.pending_bytes += len(payload)
        # Bound memory: if pending grows too large, assume an upstream gap will
        # never be filled. Drop the oldest segments and resync next_seq to the
        # earliest remaining segment so forward progress can continue.
        if (
            self.pending_bytes > self.PENDING_BYTES_CAP
            or len(self.pending) > self.PENDING_SEGS_CAP
        ):
            # Find the segment whose start is closest after current next_seq.
            self.pending.sort(key=lambda x: self._seq_diff(x[0], self.next_seq or 0))
            # Drop until under cap.
            while (
                self.pending
                and (
                    self.pending_bytes > self.PENDING_BYTES_CAP // 2
                    or len(self.pending) > self.PENDING_SEGS_CAP // 2
                )
            ):
                _, dropped = self.pending.pop(0)
                self.pending_bytes -= len(dropped)
            if self.pending:
                # Resync to the new oldest segment start.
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
                # next_seq is in [seq, seq+len) in modulo space?
                if self._seq_le(seq, self.next_seq) and self._seq_lt(self.next_seq, end):
                    start = self._seq_diff(self.next_seq, seq)
                    if start < 0:
                        # Should not happen given the check above.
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

        # Already fully seen?
        if self._seq_le(seg_end, self.next_seq):
            return b""

        # Partial overlap on the left: trim already-seen bytes.
        if self._seq_lt(seq, self.next_seq):
            trim = self._seq_diff(self.next_seq, seq)
            if trim > 0 and trim < len(payload):
                payload = payload[trim:]
                seq = self.next_seq

        self._insert_segment(seq, payload)

        new_data = self._consume_contiguous()
        if new_data:
            self.output.extend(new_data)
        return new_data


class NBSSParser:
    """Parses NetBIOS Session Service records from a TCP byte stream."""

    def __init__(self) -> None:
        self.buffer = bytearray()

    def feed(self, data: bytes) -> List[bytes]:
        self.buffer.extend(data)
        frames: List[bytes] = []

        while True:
            if len(self.buffer) < 4:
                break

            # NBSS header: type(1), length(3 big-endian)
            msg_type = self.buffer[0]
            length = (self.buffer[1] << 16) | (self.buffer[2] << 8) | self.buffer[3]
            total = 4 + length
            if len(self.buffer) < total:
                break

            payload = bytes(self.buffer[4:total])
            del self.buffer[:total]

            # Session Message (0x00) usually carries SMB, but keep others harmlessly.
            if msg_type == 0x00 and payload:
                frames.append(payload)

        return frames


class SMBCarver:
    def __init__(
        self,
        out_root: Path,
        debug: bool = False,
        collapse_paths: bool = False,
        emit_create_markers: bool = False,
        touch_empty_files: bool = False,
        omit_names: Optional[Set[str]] = None,
    ) -> None:
        self.out_root = out_root
        self.debug = debug
        self.collapse_paths = collapse_paths
        self.emit_create_markers = emit_create_markers
        self.touch_empty_files = touch_empty_files
        self.omit_names: Set[str] = {n.lower() for n in (omit_names or set())}

        self.frames_seen = 0
        self.malformed_messages = 0
        self.bytes_written = 0
        self.writes = 0
        self.smb2_create_req = 0
        self.smb2_create_rsp = 0
        self.smb2_read_req = 0
        self.smb2_read_rsp = 0
        self.smb2_write_req = 0
        self.smb2_write_rsp = 0
        self.smb2_handles_mapped = 0
        self.smb2_unmapped_reads = 0
        self.smb2_unmapped_writes = 0
        # CREATE-path diagnostics.
        self.smb2_create_pending_set = 0
        self.smb2_create_no_name = 0
        self.smb2_create_omitted = 0
        self.smb2_create_rsp_status_err = 0
        self.smb2_create_rsp_unmatched = 0
        self.smb2_create_rsp_short = 0
        self.smb2_create_req_short = 0
        self.open_events = 0
        self._events_fh = None  # type: ignore[assignment]

        # SMB2 state
        self.pending_smb2_create: Dict[Tuple[Tuple, int, int, int], Tuple[Path, bool]] = {}
        self.smb2_handle_to_path: Dict[Tuple[Tuple, int, int, bytes], Path] = {}
        self.pending_smb2_read: Dict[Tuple[Tuple, int, int, int], Tuple[bytes, int]] = {}
        self.synthetic_smb2_handle_to_path: Dict[Tuple[Tuple, int, int, bytes], Path] = {}
        self.debug_announced_paths: set[Path] = set()
        self.path_open_counts: Dict[Path, int] = {}
        self.generated_name_counts: Dict[Path, int] = {}
        self.observed_named_paths: Set[Path] = set()
        self.mapped_path_to_named_path: Dict[Path, Path] = {}
        self.payload_named_paths: Set[Path] = set()
        self.empty_touched_base_paths: Set[Path] = set()
        self.mapped_path_modified_time: Dict[Path, int] = {}

        # SMB1 state
        self.pending_smb1_open: Dict[Tuple[Tuple, int], Path] = {}
        self.smb1_fid_to_path: Dict[Tuple[Tuple, int, int, int], Path] = {}
        self.pending_smb1_read: Dict[Tuple[Tuple, int, int, int], Tuple[int, int]] = {}
        self.synthetic_smb1_fid_to_path: Dict[Tuple[Tuple, int, int, int], Path] = {}

    @staticmethod
    def flow_id(src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> Tuple:
        a = (src_ip, src_port)
        b = (dst_ip, dst_port)
        return (a, b) if a <= b else (b, a)

    def _is_omitted_path(self, rel: Optional[Path]) -> bool:
        if not self.omit_names or rel is None:
            return False
        # Match against any path component (handles `\samr`, `IPC$\lsarpc`, etc.).
        for part in rel.parts:
            base = part.split(".", 1)[0].lower()
            if base in self.omit_names:
                return True
        return False

    @staticmethod
    def safe_relative_path(raw: str) -> Optional[Path]:
        if not raw:
            return None

        normalized = raw.replace("/", "\\").strip("\\\x00 \t\r\n")
        if not normalized:
            return None

        parts = [p for p in normalized.split("\\") if p not in ("", ".", "..")]
        if not parts:
            return None

        safe_parts: List[str] = []
        for part in parts:
            clean = re.sub(r"[<>:\"|?*\x00-\x1F]", "_", part).strip()
            if clean:
                safe_parts.append(clean)

        if not safe_parts:
            return None

        return Path(*safe_parts)

    def write_payload(self, rel_path: Path, offset: int, data: bytes) -> None:
        if not data:
            return
        named_rel_check = self.mapped_path_to_named_path.get(rel_path, rel_path)
        if self._is_omitted_path(named_rel_check) or self._is_omitted_path(rel_path):
            return

        out_path = self.out_root / rel_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        mode = "r+b" if out_path.exists() else "wb+"
        with open(out_path, mode) as fh:
            fh.seek(offset)
            fh.write(data)

        self.bytes_written += len(data)
        self.writes += 1

        named_rel = self.mapped_path_to_named_path.get(rel_path)
        if named_rel is not None:
            self.payload_named_paths.add(named_rel)

    def touch_file(self, rel_path: Path) -> None:
        out_path = self.out_root / rel_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if not out_path.exists():
            out_path.touch()

    @staticmethod
    def _zeek_time_to_iso(value: str) -> str:
        if not value or value in ("-", "0", "0.0"):
            return "-"
        try:
            secs = float(value)
        except ValueError:
            return value
        if secs <= 0:
            return "-"
        try:
            return dt.datetime.fromtimestamp(secs, tz=dt.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except (OverflowError, OSError, ValueError):
            return value

    def emit_zeek_metadata_files(
        self,
        records: Dict[Path, Dict[str, str]],
        meta_root: Optional[Path] = None,
    ) -> Tuple[int, int]:
        """Write a non-empty .zeek-meta.json for each Zeek path lacking carved payload.

        If `meta_root` is provided, files are written under that directory tree
        (a "shadow" directory structure mirroring the carved layout). Otherwise
        they are written next to the carved files under `self.out_root`.

        Returns (written, skipped_with_payload).
        """
        written = 0
        skipped = 0
        target_root = meta_root if meta_root is not None else self.out_root

        for rel, row in records.items():
            if self._is_omitted_path(rel):
                continue
            if rel in self.payload_named_paths:
                skipped += 1
                continue

            modified = row.get("times.modified", "-")
            ts_suffix = "unknown"
            try:
                secs = float(modified) if modified not in ("-", "", "0", "0.0") else 0.0
                if secs > 0:
                    ts_suffix = dt.datetime.fromtimestamp(
                        secs, tz=dt.timezone.utc
                    ).strftime("%Y%m%dT%H%M%SZ")
            except (ValueError, OverflowError, OSError):
                ts_suffix = "unknown"

            stem = rel.stem
            suffix = rel.suffix
            if suffix:
                base = f"{stem}{suffix}.{ts_suffix}.zeek-meta.json"
            else:
                base = f"{rel.name}.{ts_suffix}.zeek-meta.json"

            out_rel = rel.with_name(base)
            out_path = target_root / out_rel
            out_path.parent.mkdir(parents=True, exist_ok=True)

            record = {
                "_comment": (
                    "Zeek smb_files.log metadata note: SMB file observed in the "
                    "capture but no READ/WRITE payload bytes were present in the "
                    "PCAP, so no content could be reconstructed by carvesmb."
                ),
                "relative_path": rel.as_posix().replace("/", chr(92)),
                "share": row.get("path", "-"),
                "name": row.get("name", "-"),
                "action": row.get("action", "-"),
                "size_bytes": row.get("size", "-"),
                "fuid": row.get("fuid", "-"),
                "uid": row.get("uid", "-"),
                "orig_h": row.get("id.orig_h", "-"),
                "orig_p": row.get("id.orig_p", "-"),
                "resp_h": row.get("id.resp_h", "-"),
                "resp_p": row.get("id.resp_p", "-"),
                "observed_ts": self._zeek_time_to_iso(row.get("ts", "-")),
                "times_modified": self._zeek_time_to_iso(row.get("times.modified", "-")),
                "times_accessed": self._zeek_time_to_iso(row.get("times.accessed", "-")),
                "times_created": self._zeek_time_to_iso(row.get("times.created", "-")),
                "times_changed": self._zeek_time_to_iso(row.get("times.changed", "-")),
                "prev_name": row.get("prev_name", "-"),
            }

            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")

            # Stamp the on-disk file with the SMB last-modified timestamp when known.
            try:
                secs = float(modified) if modified not in ("-", "", "0", "0.0") else 0.0
                if secs > 0:
                    import os as _os

                    _os.utime(out_path, (secs, secs))
            except (ValueError, OverflowError, OSError):
                pass

            written += 1

        return written, skipped

    @staticmethod
    def _filetime_name_suffix(filetime: Optional[int]) -> str:
        if not filetime or filetime <= 0:
            return "unknown"

        try:
            unix_seconds = (filetime - 116444736000000000) / 10000000
            ts = dt.datetime.fromtimestamp(unix_seconds, tz=dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return "unknown"

        return ts.strftime("%Y%m%dT%H%M%SZ")

    @staticmethod
    def _filetime_to_unix(filetime: Optional[int]) -> Optional[float]:
        if not filetime or filetime <= 0:
            return None
        try:
            return (filetime - 116444736000000000) / 10000000
        except (OverflowError, ValueError):
            return None

    def apply_modified_times(self) -> int:
        """Set mtime/atime on carved files to the SMB last-modified timestamp."""
        import os

        applied = 0
        for mapped_rel, filetime in self.mapped_path_modified_time.items():
            unix_ts = self._filetime_to_unix(filetime)
            if unix_ts is None:
                continue
            out_path = self.out_root / mapped_rel
            if not out_path.exists():
                continue
            try:
                os.utime(out_path, (unix_ts, unix_ts))
                applied += 1
            except OSError:
                pass
        return applied

    def allocate_open_path(self, rel_path: Path, modified_time: Optional[int] = None) -> Path:
        if self.collapse_paths:
            return rel_path

        count = self.path_open_counts.get(rel_path, 0)
        self.path_open_counts[rel_path] = count + 1

        ts_suffix = self._filetime_name_suffix(modified_time)
        stem = rel_path.stem
        suffix = rel_path.suffix
        if suffix:
            base_name = f"{stem}{suffix}.{ts_suffix}"
        else:
            base_name = f"{rel_path.name}.{ts_suffix}"

        candidate = rel_path.with_name(base_name)
        seen = self.generated_name_counts.get(candidate, 0)
        self.generated_name_counts[candidate] = seen + 1
        if seen == 0:
            return candidate

        return rel_path.with_name(f"{base_name}.{seen:04d}")

    def emit_open_marker(
        self,
        protocol: str,
        frame_no: int,
        rel_path: Path,
        flow: Tuple,
        session_id: int = 0,
        tree_id: int = 0,
        message_id: int = 0,
        uid: int = 0,
        tid: int = 0,
        mid: int = 0,
    ) -> None:
        if not self.emit_create_markers:
            return

        self.open_events += 1

        if self._events_fh is None:
            events_path = self.out_root / "_events" / "events.json"
            events_path.parent.mkdir(parents=True, exist_ok=True)
            self._events_fh = open(events_path, "w", encoding="utf-8")

        record = {
            "event": self.open_events,
            "protocol": protocol,
            "frame": frame_no,
            "path": str(rel_path),
            "flow": [list(flow[0]), list(flow[1])],
            "session_id": session_id,
            "tree_id": tree_id,
            "message_id": message_id,
            "uid": uid,
            "tid": tid,
            "mid": mid,
        }
        self._events_fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def close_events(self) -> None:
        if self._events_fh is not None:
            try:
                self._events_fh.close()
            finally:
                self._events_fh = None

    @staticmethod
    def _filetime_to_text(filetime: int) -> str:
        if filetime <= 0:
            return "unknown"

        try:
            unix_seconds = (filetime - 116444736000000000) / 10000000
            timestamp = dt.datetime.fromtimestamp(unix_seconds, tz=dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return "unknown"

        return timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")

    def _emit_debug_file(self, rel_path: Path, create_time: int, file_size: int) -> None:
        if not self.debug or rel_path in self.debug_announced_paths:
            return

        self.debug_announced_paths.add(rel_path)
        directory = str(rel_path.parent) if rel_path.parent != Path(".") else "."
        filename = rel_path.name
        create_text = self._filetime_to_text(create_time)
        print(json.dumps(
            {
                "timestamp": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "event": "File Discovered",
                "severity": "debug",
                "create_time": create_text,
                "directory": directory,
                "filename": filename,
                "file_size": file_size,
            },
            ensure_ascii=False,
        ))

    @staticmethod
    def _extract_probable_path(data_bytes: bytes) -> Optional[str]:
        if not data_bytes:
            return None

        candidates: List[str] = []

        try:
            txt = data_bytes.decode("utf-16le", errors="ignore")
            candidates.extend(re.findall(r"[\\A-Za-z0-9._$ -]{3,}", txt))
        except Exception:
            pass

        try:
            txt = data_bytes.decode("latin-1", errors="ignore")
            candidates.extend(re.findall(r"[\\A-Za-z0-9._$ -]{3,}", txt))
        except Exception:
            pass

        scored: List[Tuple[int, str]] = []
        for c in candidates:
            s = c.strip("\x00 \t\r\n")
            if not s:
                continue
            score = 0
            if "\\" in s:
                score += 3
            if "." in s:
                score += 2
            if len(s) > 10:
                score += 1
            scored.append((score, s))

        if not scored:
            return None

        scored.sort(reverse=True)
        return scored[0][1]

    def handle_smb_message(self, meta: PacketMeta, smb: bytes) -> None:
        self.frames_seen += 1
        if len(smb) < 4:
            return

        proto = smb[:4]
        if proto == b"\xfeSMB":
            self._handle_smb2_compounded(meta, smb)
        elif proto == b"\xffSMB":
            self._handle_smb1(meta, smb)

    def _handle_smb2_compounded(self, meta: PacketMeta, smb: bytes) -> None:
        offset = 0
        total = len(smb)

        while offset + 64 <= total and smb[offset : offset + 4] == b"\xfeSMB":
            next_command = struct.unpack_from("<I", smb, offset + 20)[0]
            if next_command == 0:
                part_end = total
            else:
                # The next command offset is relative to this command start.
                part_end = offset + next_command
                if part_end > total:
                    break

            self._handle_smb2(meta, smb[offset:part_end])

            if next_command == 0:
                break
            if next_command % 8 != 0:
                # SMB2 compound alignment should be 8-byte aligned.
                break
            offset = part_end

    def _synthetic_smb2_path(
        self,
        flow: Tuple,
        session_id: int,
        tree_id: int,
        file_id: bytes,
    ) -> Path:
        key = (flow, session_id, tree_id, file_id)
        rel = self.synthetic_smb2_handle_to_path.get(key)
        if rel is not None:
            return rel

        digest_src = (
            f"{flow}|{session_id}|{tree_id}|{file_id.hex()}".encode("ascii", errors="ignore")
        )
        digest = hashlib.sha1(digest_src).hexdigest()[:16]
        rel = Path("_unknown_smb2") / f"s{session_id}_t{tree_id}_{digest}.bin"
        self.synthetic_smb2_handle_to_path[key] = rel
        return rel

    def _synthetic_smb1_path(self, flow: Tuple, uid: int, tid: int, fid: int) -> Path:
        key = (flow, uid, tid, fid)
        rel = self.synthetic_smb1_fid_to_path.get(key)
        if rel is not None:
            return rel

        digest_src = f"{flow}|{uid}|{tid}|{fid}".encode("ascii", errors="ignore")
        digest = hashlib.sha1(digest_src).hexdigest()[:16]
        rel = Path("_unknown_smb1") / f"u{uid}_t{tid}_f{fid}_{digest}.bin"
        self.synthetic_smb1_fid_to_path[key] = rel
        return rel

    def _handle_smb2(self, meta: PacketMeta, smb: bytes) -> None:
        if len(smb) < 64:
            return

        flow = self.flow_id(meta.src_ip, meta.src_port, meta.dst_ip, meta.dst_port)

        command = struct.unpack_from("<H", smb, 12)[0]
        status = struct.unpack_from("<I", smb, 8)[0]
        flags = struct.unpack_from("<I", smb, 16)[0]
        message_id = struct.unpack_from("<Q", smb, 24)[0]
        tree_id = struct.unpack_from("<I", smb, 36)[0]
        session_id = struct.unpack_from("<Q", smb, 40)[0]
        is_response = (flags & 0x00000001) != 0

        key_common = (flow, session_id, tree_id, message_id)

        if command == SMB2_CMD_CREATE:
            if not is_response:
                self.smb2_create_req += 1
                if len(smb) < 120:
                    self.smb2_create_req_short += 1
                    return
                # CreateOptions is at body offset 40 -> message offset 104
                # (header is 64 bytes). Offset 120 is the filename buffer, so
                # the old value both mis-read is_dir and, for a 120-byte
                # empty-name CREATE, indexed past the buffer and raised -- which
                # aborted the whole capture.
                create_options = struct.unpack_from("<I", smb, 104)[0]
                is_dir = (create_options & 0x00000001) != 0
                name_offset = struct.unpack_from("<H", smb, 108)[0]
                name_length = struct.unpack_from("<H", smb, 110)[0]
                if name_offset + name_length > len(smb):
                    self.smb2_create_req_short += 1
                    return
                raw_name = smb[name_offset : name_offset + name_length]
                try:
                    name = raw_name.decode("utf-16le", errors="ignore")
                except Exception:
                    self.smb2_create_no_name += 1
                    return
                rel = self.safe_relative_path(name)
                if rel is None:
                    self.smb2_create_no_name += 1
                    return
                if self._is_omitted_path(rel):
                    self.smb2_create_omitted += 1
                    return
                self.pending_smb2_create[key_common] = (rel, is_dir)
                self.smb2_create_pending_set += 1
            else:
                # Interim async responses (STATUS_PENDING, 0x00000103) MUST NOT
                # discard the pending entry; the real final response carries the
                # same message_id and arrives later. Treat any "still pending"
                # interim as a no-op.
                STATUS_PENDING = 0x00000103
                is_async = (flags & 0x00000002) != 0
                if status == STATUS_PENDING:
                    return
                self.smb2_create_rsp += 1
                if len(smb) < 144:
                    self.smb2_create_rsp_short += 1
                    return
                if status != 0:
                    self.smb2_create_rsp_status_err += 1
                    self.pending_smb2_create.pop(key_common, None)
                    return
                _ = is_async  # kept for future use; the final async reply is handled below
                create_time = struct.unpack_from("<Q", smb, 72)[0]
                last_write_time = struct.unpack_from("<Q", smb, 88)[0]
                end_of_file = struct.unpack_from("<Q", smb, 112)[0]
                file_attributes = struct.unpack_from("<I", smb, 120)[0]
                is_dir_rsp = (file_attributes & 0x00000010) != 0
                file_id = smb[128:144]
                pending = self.pending_smb2_create.pop(key_common, None)
                if pending is not None:
                    rel, is_dir_req = pending
                    self.observed_named_paths.add(rel)
                    mapped_rel = self.allocate_open_path(rel, modified_time=last_write_time)
                    self.smb2_handle_to_path[(flow, session_id, tree_id, file_id)] = mapped_rel
                    self.mapped_path_to_named_path[mapped_rel] = rel
                    if last_write_time and last_write_time > 0:
                        self.mapped_path_modified_time[mapped_rel] = last_write_time
                    self.smb2_handles_mapped += 1
                    if self.touch_empty_files and not is_dir_req and not is_dir_rsp:
                        if rel not in self.empty_touched_base_paths:
                            self.touch_file(mapped_rel)
                            self.empty_touched_base_paths.add(rel)
                    self._emit_debug_file(mapped_rel, create_time, end_of_file)
                    self.emit_open_marker(
                        "SMB2_CREATE",
                        meta.frame_no,
                        mapped_rel,
                        flow,
                        session_id=session_id,
                        tree_id=tree_id,
                        message_id=message_id,
                    )
                else:
                    self.smb2_create_rsp_unmatched += 1
                    unresolved_rel = Path("_unresolved") / (
                        f"smb2_s{session_id}_t{tree_id}_m{message_id}.bin"
                    )
                    self.emit_open_marker(
                        "SMB2_CREATE",
                        meta.frame_no,
                        unresolved_rel,
                        flow,
                        session_id=session_id,
                        tree_id=tree_id,
                        message_id=message_id,
                    )
            return

        if command == SMB2_CMD_READ:
            if not is_response:
                self.smb2_read_req += 1
                # An SMB2 READ Request is 64 (header) + 48 (fixed body) + 1
                # (mandatory buffer byte) = 113 bytes on the wire. We only read
                # Offset (at 72) and FileId (at 80:96), so require 96 bytes, not
                # 120 -- the old guard dropped every standard-size read request,
                # leaving its response uncorrelated and the payload uncarved.
                if len(smb) < 96:
                    return
                offset = struct.unpack_from("<Q", smb, 72)[0]
                file_id = smb[80:96]
                self.pending_smb2_read[key_common] = (file_id, offset)
            else:
                # Skip interim STATUS_PENDING; the real reply carries the same
                # message_id later.
                if status == 0x00000103:
                    return
                self.smb2_read_rsp += 1
                req = self.pending_smb2_read.pop(key_common, None)
                if req is None or len(smb) < 80:
                    return
                file_id, offset = req
                data_offset = smb[66]
                data_length = struct.unpack_from("<I", smb, 68)[0]
                if data_length == 0:
                    return
                if data_offset + data_length > len(smb):
                    return
                rel = self.smb2_handle_to_path.get((flow, session_id, tree_id, file_id))
                if rel is None:
                    self.smb2_unmapped_reads += 1
                    rel = self._synthetic_smb2_path(flow, session_id, tree_id, file_id)
                payload = smb[data_offset : data_offset + data_length]
                self.write_payload(rel, offset, payload)
            return

        if command == SMB2_CMD_WRITE:
            if is_response:
                self.smb2_write_rsp += 1
                return

            self.smb2_write_req += 1
            if len(smb) < 112:
                return
            data_offset = struct.unpack_from("<H", smb, 66)[0]
            data_length = struct.unpack_from("<I", smb, 68)[0]
            offset = struct.unpack_from("<Q", smb, 72)[0]
            file_id = smb[80:96]

            if data_length == 0 or data_offset + data_length > len(smb):
                return

            rel = self.smb2_handle_to_path.get((flow, session_id, tree_id, file_id))
            if rel is None:
                self.smb2_unmapped_writes += 1
                rel = self._synthetic_smb2_path(flow, session_id, tree_id, file_id)

            payload = smb[data_offset : data_offset + data_length]
            self.write_payload(rel, offset, payload)

    def _handle_smb1(self, meta: PacketMeta, smb: bytes) -> None:
        if len(smb) < 35:
            return

        flow = self.flow_id(meta.src_ip, meta.src_port, meta.dst_ip, meta.dst_port)

        command = smb[4]
        flags = smb[9]
        status = struct.unpack_from("<I", smb, 5)[0]
        flags2 = struct.unpack_from("<H", smb, 10)[0]
        tid = struct.unpack_from("<H", smb, 24)[0]
        uid = struct.unpack_from("<H", smb, 28)[0]
        mid = struct.unpack_from("<H", smb, 30)[0]
        is_response = (flags & 0x80) != 0

        word_count = smb[32]
        params_start = 33
        params_len = word_count * 2
        params_end = params_start + params_len
        if params_end + 2 > len(smb):
            return

        params = smb[params_start:params_end]
        byte_count = struct.unpack_from("<H", smb, params_end)[0]
        data_start = params_end + 2
        data_end = min(data_start + byte_count, len(smb))
        data_blob = smb[data_start:data_end]

        if command in (SMB1_COM_OPEN_ANDX, SMB1_COM_NT_CREATE_ANDX):
            if not is_response:
                raw_path = self._extract_probable_path(data_blob)
                rel = self.safe_relative_path(raw_path or "")
                if rel is not None and self._is_omitted_path(rel):
                    return
                if rel is not None:
                    self.pending_smb1_open[(flow, mid)] = rel
            else:
                if status != 0:
                    self.pending_smb1_open.pop((flow, mid), None)
                    return
                rel = self.pending_smb1_open.pop((flow, mid), None)

                fid: Optional[int] = None
                if command == SMB1_COM_OPEN_ANDX and len(params) >= 4:
                    # Open AndX response: FID begins at byte 2 in parameter block.
                    fid = struct.unpack_from("<H", params, 2)[0]
                elif command == SMB1_COM_NT_CREATE_ANDX and len(params) >= 7:
                    # NT Create AndX response: FID at byte 5 in parameter block.
                    fid = struct.unpack_from("<H", params, 5)[0]

                if rel is None:
                    rel = Path("_unresolved") / f"smb1_u{uid}_t{tid}_m{mid}.bin"

                if fid is not None and rel.parts[0] != "_unresolved":
                    self.observed_named_paths.add(rel)
                    mapped_rel = self.allocate_open_path(rel, modified_time=None)
                    self.smb1_fid_to_path[(flow, uid, tid, fid)] = mapped_rel
                    self.mapped_path_to_named_path[mapped_rel] = rel
                    if self.touch_empty_files:
                        if rel not in self.empty_touched_base_paths:
                            self.touch_file(mapped_rel)
                            self.empty_touched_base_paths.add(rel)
                    self.emit_open_marker(
                        "SMB1_OPEN",
                        meta.frame_no,
                        mapped_rel,
                        flow,
                        uid=uid,
                        tid=tid,
                        mid=mid,
                    )
                else:
                    self.emit_open_marker(
                        "SMB1_OPEN",
                        meta.frame_no,
                        rel,
                        flow,
                        uid=uid,
                        tid=tid,
                        mid=mid,
                    )
            return

        if command == SMB1_COM_READ_ANDX:
            if not is_response:
                # Request: FID at parameter bytes [4:6], Offset at [6:10].
                if len(params) < 10:
                    return
                fid = struct.unpack_from("<H", params, 4)[0]
                offset = struct.unpack_from("<I", params, 6)[0]
                # Handle large offsets when present.
                if len(params) >= 28:
                    off_hi = struct.unpack_from("<I", params, 24)[0]
                    offset |= off_hi << 32
                self.pending_smb1_read[(flow, uid, tid, mid)] = (fid, offset)
            else:
                req = self.pending_smb1_read.pop((flow, uid, tid, mid), None)
                if req is None or len(params) < 14:
                    return
                fid, offset = req

                # READ_ANDX response parameter layout (bytes into the parameter
                # block, WordCount 12): DataLength at 10, DataOffset at 12,
                # DataLengthHigh at 14. The old code read 6/8/10 (Reserved and
                # DataCompactionMode), so DataLength was almost always 0 and
                # every SMB1 read was silently dropped.
                data_len = struct.unpack_from("<H", params, 10)[0]
                data_off = struct.unpack_from("<H", params, 12)[0]
                if len(params) >= 16:
                    data_len_hi = struct.unpack_from("<H", params, 14)[0]
                    data_len |= data_len_hi << 16

                if data_len == 0:
                    return
                if data_off + data_len > len(smb):
                    return

                rel = self.smb1_fid_to_path.get((flow, uid, tid, fid))
                if rel is None:
                    rel = self._synthetic_smb1_path(flow, uid, tid, fid)

                payload = smb[data_off : data_off + data_len]
                self.write_payload(rel, offset, payload)
            return

        if command == SMB1_COM_WRITE_ANDX and not is_response:
            if len(params) < 24:
                return

            fid = struct.unpack_from("<H", params, 4)[0]
            offset = struct.unpack_from("<I", params, 6)[0]
            data_len_lo = struct.unpack_from("<H", params, 20)[0]
            data_off = struct.unpack_from("<H", params, 22)[0]
            data_len_hi = struct.unpack_from("<H", params, 18)[0] if len(params) >= 22 else 0
            data_len = data_len_lo | (data_len_hi << 16)
            if len(params) >= 28:
                off_hi = struct.unpack_from("<I", params, 24)[0]
                offset |= off_hi << 32

            if data_len == 0 or data_off + data_len > len(smb):
                return

            rel = self.smb1_fid_to_path.get((flow, uid, tid, fid))
            if rel is None:
                rel = self._synthetic_smb1_path(flow, uid, tid, fid)

            payload = smb[data_off : data_off + data_len]
            self.write_payload(rel, offset, payload)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Reconstruct SMB file payloads from a PCAP with pure Python parsing."
    )
    parser.add_argument(
        "--pcap",
        required=True,
        nargs="+",
        help="One or more source PCAP files. All are merged into the same output tree.",
    )
    parser.add_argument("--outputdir", required=True, help="Directory root for carved output")
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print each discovered file as: <filecreate date> || <directory> || <file> || <filesize>",
    )
    parser.add_argument(
        "--collapse-paths",
        action="store_true",
        help="Collapse repeated opens of the same path into a single output file (legacy behavior).",
    )
    parser.add_argument(
        "--emit-create-markers",
        action="store_true",
        help="Write one marker file under _events for each successful SMB CREATE/OPEN response.",
    )
    parser.add_argument(
        "--touch-empty-files",
        action="store_true",
        help="Create empty files on OPEN/CREATE even when no payload is written.",
    )
    parser.add_argument(
        "--smb-log",
        nargs="+",
        help="Optional Zeek smb_files.log path(s). Multiple logs are merged for coverage comparison.",
    )
    parser.add_argument(
        "--no-zeek-meta",
        action="store_true",
        help="When --smb-log is given, do NOT write .zeek-meta.json note files for metadata-only paths.",
    )
    parser.add_argument(
        "--omit-lsarpc",
        action="store_true",
        help="Do not write any files whose SMB path component matches the lsarpc named pipe.",
    )
    parser.add_argument(
        "--omit-samr",
        action="store_true",
        help="Do not write any files whose SMB path component matches the samr named pipe.",
    )
    parser.add_argument(
        "--no-organize-versions",
        action="store_true",
        help="Skip the post-pass that groups duplicate filenames into <name>.versions/ folders.",
    )
    parser.add_argument(
        "--auto-smb-log",
        action="store_true",
        help=(
            "For each --pcap, look for smb_files.log alongside it. If missing, run "
            "`/opt/zeek/bin/zeek -C -r <pcap> frameworks/files/extract-all-files` "
            "inside the pcap's directory to generate it, then include the log in "
            "the Zeek coverage comparison."
        ),
    )
    parser.add_argument(
        "--zeek-bin",
        default="/opt/zeek/bin/zeek",
        help="Path to the zeek binary used by --auto-smb-log (default: /opt/zeek/bin/zeek).",
    )
    return parser.parse_args()


def parse_zeek_smb_log_records(path: Path) -> Dict[Path, Dict[str, str]]:
    """Return the latest Zeek SMB::FILE_OPEN/RENAME record per normalized relative path."""
    records: Dict[Path, Dict[str, str]] = {}
    field_names: Optional[List[str]] = None

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line:
                continue

            if line.startswith("#fields\t"):
                field_names = line.split("\t")[1:]
                continue

            if line.startswith("#"):
                continue

            if not field_names:
                continue

            parts = line.split("\t")
            if len(parts) < len(field_names):
                continue

            row = dict(zip(field_names, parts))
            action = row.get("action", "")
            if action not in ("SMB::FILE_OPEN", "SMB::FILE_RENAME"):
                continue

            raw_name = row.get("name", "")
            if raw_name in ("-", "", "<share_root>"):
                continue

            normalized = raw_name.replace("\\\\", "\\")
            rel = SMBCarver.safe_relative_path(normalized)
            if rel is None:
                continue

            try:
                ts = float(row.get("ts", "0") or 0)
            except ValueError:
                ts = 0.0

            existing = records.get(rel)
            if existing is None:
                records[rel] = row
            else:
                try:
                    prev_ts = float(existing.get("ts", "0") or 0)
                except ValueError:
                    prev_ts = 0.0
                if ts >= prev_ts:
                    records[rel] = row

    return records


def parse_zeek_smb_log_paths(path: Path) -> Set[Path]:
    """Extract normalized SMB file names from Zeek smb_files.log."""
    results: Set[Path] = set()
    name_idx: Optional[int] = None
    action_idx: Optional[int] = None

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line:
                continue

            if line.startswith("#fields\t"):
                fields = line.split("\t")
                try:
                    name_idx = fields.index("name") - 1
                    action_idx = fields.index("action") - 1
                except ValueError:
                    name_idx = None
                    action_idx = None
                continue

            if line.startswith("#"):
                continue

            if name_idx is None:
                continue

            parts = line.split("\t")
            if name_idx < 0 or name_idx >= len(parts):
                continue

            if action_idx is not None and 0 <= action_idx < len(parts):
                action = parts[action_idx]
                if action not in ("SMB::FILE_OPEN", "SMB::FILE_RENAME"):
                    continue

            raw_name = parts[name_idx]
            if raw_name in ("-", "", "<share_root>"):
                continue

            # Zeek log escapes path separators as double backslashes.
            normalized = raw_name.replace("\\\\", "\\")
            rel = SMBCarver.safe_relative_path(normalized)
            if rel is not None:
                results.add(rel)

    return results


def parse_pcap_packets(path: Path) -> Iterator[PacketMeta]:
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            raise RuntimeError("PCAP file is too small")

        magic = gh[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"  # little-endian, usec
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"  # big-endian, usec
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian = "<"  # little-endian, nsec
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian = ">"  # big-endian, nsec
        else:
            raise RuntimeError("Unsupported capture format: expected classic PCAP")

        (_magic, _maj, _min, _tz, _sigfigs, _snaplen, network) = struct.unpack(
            endian + "IHHIIII", gh
        )
        if network != 1:
            raise RuntimeError(f"Unsupported link type {network}; only Ethernet is supported")

        frame_no = 0
        ph_fmt = endian + "IIII"

        while True:
            ph = f.read(16)
            if not ph:
                break
            if len(ph) < 16:
                break

            _ts_sec, _ts_sub, incl_len, _orig_len = struct.unpack(ph_fmt, ph)
            frame = f.read(incl_len)
            if len(frame) < incl_len:
                break

            frame_no += 1

            # Ethernet
            if len(frame) < 14:
                continue
            ether_type = struct.unpack_from("!H", frame, 12)[0]
            l2_off = 14

            # VLAN tag support
            if ether_type == 0x8100 and len(frame) >= 18:
                ether_type = struct.unpack_from("!H", frame, 16)[0]
                l2_off = 18

            # IPv4 only
            if ether_type != 0x0800 or len(frame) < l2_off + 20:
                continue

            ip = frame[l2_off:]
            ver_ihl = ip[0]
            version = ver_ihl >> 4
            ihl = (ver_ihl & 0x0F) * 4
            if version != 4 or len(ip) < ihl + 20:
                continue
            protocol = ip[9]
            if protocol != 6:
                continue

            total_length = struct.unpack_from("!H", ip, 2)[0]
            if total_length < ihl:
                continue
            ip_payload = ip[ihl:total_length]
            if len(ip_payload) < 20:
                continue

            src_ip = ".".join(str(b) for b in ip[12:16])
            dst_ip = ".".join(str(b) for b in ip[16:20])

            src_port, dst_port, seq, _ack, offset_flags = struct.unpack_from("!HHIIH", ip_payload, 0)
            tcp_hlen = ((offset_flags >> 12) & 0xF) * 4
            if len(ip_payload) < tcp_hlen:
                continue

            payload = ip_payload[tcp_hlen:]
            if not payload:
                continue

            # SMB commonly uses 445 (direct-hosted) and 139 (NetBIOS session service).
            if src_port not in (139, 445) and dst_port not in (139, 445):
                continue

            yield PacketMeta(
                frame_no=frame_no,
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                tcp_seq=seq,
                tcp_payload=payload,
            )


def run_carve(
    pcap_path: Path,
    outputdir: Path,
    debug: bool = False,
    collapse_paths: bool = False,
    emit_create_markers: bool = False,
    touch_empty_files: bool = False,
    omit_names: Optional[Set[str]] = None,
) -> SMBCarver:
    carver = SMBCarver(
        outputdir,
        debug=debug,
        collapse_paths=collapse_paths,
        emit_create_markers=emit_create_markers,
        touch_empty_files=touch_empty_files,
        omit_names=omit_names,
    )
    carve_pcap_into(carver, pcap_path)
    return carver


def carve_pcap_into(carver: SMBCarver, pcap_path: Path) -> None:
    """Feed a single pcap's SMB traffic into an existing carver.

    Reassembly and NBSS framing state is local to each pcap (TCP flows do not
    span captures), but the carver's handle map, mtime tracking, observed
    paths, and counters persist across calls so multiple pcaps can be merged
    into one Home / Home.details tree.
    """
    # Per-direction reassembly state for this pcap only.
    reassemblers: Dict[Tuple[str, int, str, int], TCPDirectionReassembler] = {}
    nbss_parsers: Dict[Tuple[str, int, str, int], NBSSParser] = {}

    import time as _time

    last_beat = _time.monotonic()
    bytes_read = 0
    packets_seen = 0
    pcap_label = pcap_path.name

    for pkt in parse_pcap_packets(pcap_path):
        packets_seen += 1
        bytes_read += len(pkt.tcp_payload) + 54  # rough; progress only

        dir_key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)

        r = reassemblers.get(dir_key)
        if r is None:
            r = TCPDirectionReassembler()
            reassemblers[dir_key] = r

        p = nbss_parsers.get(dir_key)
        if p is None:
            p = NBSSParser()
            nbss_parsers[dir_key] = p

        new_data = r.add(pkt.tcp_seq, pkt.tcp_payload)
        if new_data:
            for smb_payload in p.feed(new_data):
                # One malformed or truncated PDU must never abort the whole
                # capture; skip it and keep carving the rest.
                try:
                    carver.handle_smb_message(pkt, smb_payload)
                except (struct.error, IndexError, ValueError) as exc:
                    carver.malformed_messages += 1
                    if carver.debug:
                        print(json.dumps({
                            "timestamp": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "event": "smb_message_skipped",
                            "severity": "warning",
                            "frame": pkt.frame_no,
                            "error": str(exc),
                        }, ensure_ascii=False), flush=True)

        # Heartbeat every ~5s so large captures show progress.
        now = _time.monotonic()
        if now - last_beat >= 5.0:
            pending_total = sum(rs.pending_bytes for rs in reassemblers.values())
            print(json.dumps({
                "timestamp": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "event": "carve_progress",
                "level": "info",
                "pcap": pcap_label,
                "frame": pkt.frame_no,
                "smb_packets_seen": packets_seen,
                "smb_frames_parsed": carver.frames_seen,
                "flows": len(reassemblers),
                "pending_bytes": pending_total,
                "writes": carver.writes,
                "bytes_written": carver.bytes_written,
                "create_req": carver.smb2_create_req,
                "create_rsp": carver.smb2_create_rsp,
                "read_rsp": carver.smb2_read_rsp,
                "write_req": carver.smb2_write_req,
                "handles_mapped": carver.smb2_handles_mapped,
                "unmapped_reads": carver.smb2_unmapped_reads,
                "unmapped_writes": carver.smb2_unmapped_writes,
                "pending_create": len(carver.pending_smb2_create),
                "create_pending_set": carver.smb2_create_pending_set,
                "create_no_name": carver.smb2_create_no_name,
                "create_omitted": carver.smb2_create_omitted,
                "create_rsp_status_err": carver.smb2_create_rsp_status_err,
                "create_rsp_unmatched": carver.smb2_create_rsp_unmatched,
                "create_rsp_short": carver.smb2_create_rsp_short,
                "create_req_short": carver.smb2_create_req_short,
            }, ensure_ascii=False), flush=True)
            last_beat = now


# Pattern for filenames produced by allocate_open_path / emit_zeek_metadata_files:
#   <base>.<YYYYMMDDTHHMMSSZ|unknown>[.<NNNN>][.zeek-meta.(json|txt)]
_VERSION_SUFFIX_RE = re.compile(
    r"^(?P<base>.+?)"
    r"\.(?P<ts>\d{8}T\d{6}Z|unknown)"
    r"(?:\.(?P<seq>\d{4}))?"
    r"(?P<meta>\.zeek-meta\.(?:txt|json))?$"
)


def _version_sort_key(name: str) -> Tuple[int, str, int, int]:
    """Sort key so the latest, non-meta, real-timestamp version sorts last."""
    m = _VERSION_SUFFIX_RE.match(name)
    if not m:
        return (0, "", 0, 0)
    ts = m.group("ts")
    seq = int(m.group("seq") or 0)
    is_meta = 1 if m.group("meta") else 0
    # Non-meta first when picking "latest" (we want newest payload, not its meta).
    # Real timestamps rank above 'unknown'.
    ts_rank = 1 if ts != "unknown" else 0
    # Tuple ordering: (non-meta-preferred, ts_rank, ts string, seq)
    return (1 - is_meta, ts_rank, 0 if ts == "unknown" else int(ts.replace("T", "").rstrip("Z")), seq)


def organize_versions(out_root: Path) -> Tuple[int, int]:
    """Group carved files that share a base name with a version suffix.

    For every group with 2+ files in the same directory, create a
    `<base>.versions/` directory, move all matching files into it, and
    copy the latest non-meta version out of that directory as `<base>`.

    Returns (groups_processed, files_moved).
    """
    groups_processed = 0
    files_moved = 0

    # Walk bottom-up so we don't recurse into directories we just created.
    for current_dir, dirnames, filenames in __import__("os").walk(out_root, topdown=False):
        # Skip already-organized .versions directories themselves.
        if current_dir.endswith(".versions") or ".versions" + __import__("os").sep in (
            current_dir + __import__("os").sep
        ):
            continue

        groups: Dict[str, List[str]] = {}
        for fname in filenames:
            m = _VERSION_SUFFIX_RE.match(fname)
            if not m:
                continue
            base = m.group("base")
            groups.setdefault(base, []).append(fname)

        cur_path = Path(current_dir)
        for base, members in groups.items():
            if len(members) < 2:
                continue

            versions_dir = cur_path / f"{base}.versions"
            try:
                versions_dir.mkdir(exist_ok=True)
            except OSError:
                continue

            for fname in members:
                src = cur_path / fname
                dst = versions_dir / fname
                if dst.exists():
                    # Preserve uniqueness if collision somehow occurs.
                    stem, dot, ext = fname.partition(".")
                    counter = 1
                    while dst.exists():
                        dst = versions_dir / f"{stem}.dup{counter:03d}{dot}{ext}"
                        counter += 1
                try:
                    shutil.move(str(src), str(dst))
                    files_moved += 1
                except OSError:
                    pass

            # Pick latest version and copy it out as <base> (no version suffix).
            present = sorted(
                (p.name for p in versions_dir.iterdir() if p.is_file()),
                key=_version_sort_key,
            )
            # Prefer the last entry that is non-meta; fall back to last entry.
            latest_name: Optional[str] = None
            for cand in reversed(present):
                m = _VERSION_SUFFIX_RE.match(cand)
                if m and not m.group("meta"):
                    latest_name = cand
                    break
            if latest_name is None and present:
                latest_name = present[-1]

            if latest_name is not None:
                src = versions_dir / latest_name
                dst = cur_path / base
                try:
                    if dst.exists():
                        dst.unlink()
                    shutil.copy2(str(src), str(dst))
                except OSError:
                    pass

            groups_processed += 1

    return groups_processed, files_moved


def build_clean_tree(details_root: Path, clean_root: Path) -> int:
    """Build a clean output tree containing only the latest carved version of each
    file, named without timestamp suffixes, with no zeek-meta files, no events,
    and no <name>.versions/ subdirectories.

    For SMB paths that were observed but had no payload (Zeek-metadata-only),
    create an empty placeholder so the full directory and filename layout is
    visible. Placeholder mtime is taken from the corresponding .zeek-meta.json.

    Returns the number of files copied/created.
    """
    import os as _os

    # group key: (rel_logical_dir, base_name) -> list of (src_path, sort_key)
    groups: Dict[Tuple[Path, str], List[Tuple[Path, Tuple[int, int, int, int]]]] = {}
    plain_files: List[Tuple[Path, Path]] = []  # (rel_logical_path, src_path)

    # For metadata-only paths: rel_logical_path -> (zeek_meta_src, mtime_ns or None).
    meta_only: Dict[Tuple[Path, str], Path] = {}
    payload_keys: Set[Tuple[Path, str]] = set()

    for dirpath_str, dirnames, filenames in _os.walk(details_root):
        dirpath = Path(dirpath_str)
        rel = dirpath.relative_to(details_root)
        parts = rel.parts

        # Skip the events directory tree entirely.
        if parts and parts[0] == "_events":
            dirnames[:] = []
            continue

        # If we are inside a <base>.versions directory, the logical parent is one level up.
        if parts and parts[-1].endswith(".versions"):
            logical_rel = Path(*parts[:-1]) if len(parts) > 1 else Path()
        else:
            logical_rel = rel

        for fname in filenames:
            src = dirpath / fname

            if fname.endswith(".zeek-meta.json") or fname.endswith(".zeek-meta.txt"):
                # Strip the meta suffix then strip the version suffix to recover base.
                if fname.endswith(".zeek-meta.json"):
                    stripped = fname[: -len(".zeek-meta.json")]
                else:
                    stripped = fname[: -len(".zeek-meta.txt")]
                m = _VERSION_SUFFIX_RE.match(stripped)
                if m:
                    base = m.group("base")
                else:
                    base = stripped
                meta_only[(logical_rel, base)] = src
                continue

            m = _VERSION_SUFFIX_RE.match(fname)
            if m and not m.group("meta"):
                base = m.group("base")
                key = (logical_rel, base)
                groups.setdefault(key, []).append((src, _version_sort_key(fname)))
                payload_keys.add(key)
            elif not m:
                plain_files.append((logical_rel / fname, src))
                payload_keys.add((logical_rel, fname))

    copied = 0

    # Copy plain (non-versioned) files first.
    for rel_path, src in plain_files:
        dst = clean_root / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(str(src), str(dst))
            copied += 1
        except OSError:
            pass

    # For each versioned group, copy the newest non-meta version as <base>.
    for (logical_rel, base), members in groups.items():
        members.sort(key=lambda x: x[1])
        latest_src = members[-1][0]
        dst = clean_root / logical_rel / base
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copy2(str(latest_src), str(dst))
            copied += 1
        except OSError:
            pass

    # Create empty placeholders for metadata-only paths so the full tree is visible.
    # Process deepest paths first so leaf files are created before sibling directory
    # placeholders that share their parent name (some SMB FILE_OPEN events target
    # directories themselves).
    sorted_meta = sorted(
        meta_only.items(),
        key=lambda kv: (-(len(kv[0][0].parts)), str(kv[0][0])),
    )
    for (logical_rel, base), meta_src in sorted_meta:
        if (logical_rel, base) in payload_keys:
            continue
        dst = clean_root / logical_rel / base
        if dst.exists():
            continue
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
        except (OSError, FileExistsError):
            # Parent path already exists as a non-directory (a placeholder we
            # created earlier for a directory-style FILE_OPEN). Skip; the
            # zeek-meta record under Home.details still describes it.
            continue
        try:
            dst.touch()
            try:
                st = meta_src.stat()
                _os.utime(dst, (st.st_atime, st.st_mtime))
            except OSError:
                pass
            copied += 1
        except (OSError, FileExistsError):
            pass

    return copied


def _emit(event: str, severity: str = "info", **fields) -> None:
    """Print a single-line flat JSON event to stdout (or stderr for errors)."""
    rec = {
        "timestamp": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "event": event,
        "severity": severity,
    }
    rec.update(fields)
    line = json.dumps(rec, ensure_ascii=False, default=str)
    if severity == "error":
        print(line, file=sys.stderr)
    else:
        print(line)


def ensure_zeek_smb_log(pcap_path: Path, zeek_bin: str) -> Optional[Path]:
    """Return the smb_files.log next to *pcap_path*, running Zeek if missing.

    Behavior matches:
        cd <pcap_dir>; <zeek_bin> -C -r <pcap_name> frameworks/files/extract-all-files

    Returns the resolved log path on success, or None on failure.
    """
    pcap_dir = pcap_path.parent
    log_path = pcap_dir / "smb_files.log"
    if log_path.exists() and log_path.is_file():
        return log_path

    if not Path(zeek_bin).exists():
        _emit("zeek_bin_not_found", severity="error", zeek_bin=zeek_bin)
        return None

    cmd = [
        zeek_bin,
        "-C",
        "-r",
        pcap_path.name,
        "frameworks/files/extract-all-files",
    ]
    _emit(
        "zeek_run_started",
        cwd=str(pcap_dir),
        cmd=" ".join(cmd),
        pcap=str(pcap_path),
    )
    try:
        import subprocess

        proc = subprocess.run(
            cmd,
            cwd=str(pcap_dir),
            capture_output=True,
            text=True,
        )
    except Exception as exc:
        _emit("zeek_run_error", severity="error", pcap=str(pcap_path), message=str(exc))
        return None

    _emit(
        "zeek_run_finished",
        pcap=str(pcap_path),
        returncode=proc.returncode,
        stderr_tail=(proc.stderr or "").strip().splitlines()[-3:],
    )

    if not log_path.exists():
        _emit(
            "zeek_smb_files_log_missing",
            severity="error",
            pcap=str(pcap_path),
            expected=str(log_path),
        )
        return None
    return log_path


def main() -> int:
    args = parse_args()

    # Expand glob patterns in --pcap so users on Windows / PowerShell / cmd
    # (which do not auto-expand globs) can use patterns like "2026*/*.pcap".
    # Bash/zsh pre-expand the glob and pass concrete paths, in which case
    # Path.exists() is true and the entry is kept as-is.
    import glob as _glob
    pcap_paths: List[Path] = []
    seen_pcaps: Set[Path] = set()
    for raw in args.pcap:
        candidates: List[str]
        if any(ch in raw for ch in "*?[") and not Path(raw).exists():
            matches = sorted(_glob.glob(raw, recursive=True))
            if not matches:
                _emit("pcap_glob_no_match", severity="error", pattern=raw)
                continue
            candidates = matches
        else:
            candidates = [raw]
        for c in candidates:
            p = Path(c)
            resolved = p.resolve()
            if resolved in seen_pcaps:
                continue
            seen_pcaps.add(resolved)
            pcap_paths.append(p)

    if not pcap_paths:
        _emit("no_pcaps", severity="error")
        return 2

    # Process pcaps oldest-first based on date encoded in the filename
    # (e.g. 2026-01-07.pcap, 2026-02-27-2.pcap). Without this ordering, an
    # older capture processed last would overwrite newer files in Home/ via
    # the version-pick step. Files without a recognizable date are sorted
    # last by filename.
    _DATE_RE = re.compile(r"(?P<date>\d{4}-\d{2}-\d{2})(?:-(?P<seq>\d+))?")

    def _pcap_sort_key(p: Path) -> Tuple[int, str, int, str]:
        m = _DATE_RE.search(p.name)
        if m:
            seq = int(m.group("seq")) if m.group("seq") else 0
            return (0, m.group("date"), seq, p.name)
        return (1, "", 0, p.name)

    pcap_paths.sort(key=_pcap_sort_key)
    _emit(
        "pcap_order",
        count=len(pcap_paths),
        order=[p.name for p in pcap_paths],
    )

    clean_root = Path(args.outputdir)
    details_root = clean_root.parent / f"{clean_root.name}.details"

    missing = [p for p in pcap_paths if not (p.exists() and p.is_file())]
    if missing:
        for p in missing:
            _emit("pcap_not_found", severity="error", pcap=str(p))
        return 2

    details_root.mkdir(parents=True, exist_ok=True)
    clean_root.mkdir(parents=True, exist_ok=True)

    # Auto-discover (and if needed, generate) Zeek smb_files.log per pcap.
    smb_log_paths: List[Path] = [Path(p) for p in (args.smb_log or [])]
    if args.auto_smb_log:
        seen_logs: Set[Path] = {p.resolve() for p in smb_log_paths if p.exists()}
        for pcap_path in pcap_paths:
            log_path = ensure_zeek_smb_log(pcap_path, args.zeek_bin)
            if log_path is None:
                continue
            resolved = log_path.resolve()
            if resolved in seen_logs:
                continue
            seen_logs.add(resolved)
            smb_log_paths.append(log_path)

    try:
        omit_names: Set[str] = set()
        if args.omit_lsarpc:
            omit_names.add("lsarpc")
        if args.omit_samr:
            omit_names.add("samr")

        carver = SMBCarver(
            details_root,
            debug=args.debug,
            collapse_paths=args.collapse_paths,
            emit_create_markers=args.emit_create_markers,
            touch_empty_files=args.touch_empty_files,
            omit_names=omit_names,
        )
        for idx, pcap_path in enumerate(pcap_paths, start=1):
            _emit(
                "pcap_started",
                index=idx,
                total=len(pcap_paths),
                pcap=str(pcap_path),
                size=pcap_path.stat().st_size,
            )
            carve_pcap_into(carver, pcap_path)
            _emit(
                "pcap_finished",
                index=idx,
                total=len(pcap_paths),
                pcap=str(pcap_path),
                frames_so_far=carver.frames_seen,
                writes_so_far=carver.writes,
                bytes_written_so_far=carver.bytes_written,
                handles_mapped_so_far=carver.smb2_handles_mapped,
            )
    except RuntimeError as exc:
        _emit("runtime_error", severity="error", message=str(exc))
        return 3
    except Exception as exc:
        _emit("unhandled_error", severity="error", message=str(exc))
        return 4

    if smb_log_paths:
        zeek_records: Dict[Path, Dict[str, str]] = {}
        for smb_log_path in smb_log_paths:
            if not (smb_log_path.exists() and smb_log_path.is_file()):
                _emit("smb_log_not_found", severity="error", path=str(smb_log_path))
                continue
            try:
                part = parse_zeek_smb_log_records(smb_log_path)
            except Exception as exc:
                _emit("smb_log_parse_error", severity="error", path=str(smb_log_path), message=str(exc))
                continue
            # Merge: keep the latest record per path across all logs.
            for rel, row in part.items():
                existing = zeek_records.get(rel)
                if existing is None:
                    zeek_records[rel] = row
                    continue
                try:
                    new_ts = float(row.get("ts", "0") or 0)
                    old_ts = float(existing.get("ts", "0") or 0)
                except ValueError:
                    new_ts, old_ts = 0.0, 0.0
                if new_ts >= old_ts:
                    zeek_records[rel] = row

        if zeek_records:
            try:
                zeek_paths = set(zeek_records.keys())
                missing_paths = sorted(zeek_paths - carver.observed_named_paths)
                payload_missing = sorted(zeek_paths - carver.payload_named_paths)
                _emit(
                    "zeek_smb_files_coverage",
                    paths_in_log=len(zeek_paths),
                    paths_observed=len(carver.observed_named_paths),
                    paths_missing=len(missing_paths),
                )
                _emit(
                    "zeek_payload_coverage",
                    paths_with_payload=len(carver.payload_named_paths & zeek_paths),
                    metadata_only=len(payload_missing),
                )
                if missing_paths:
                    _emit(
                        "zeek_missing_paths_sample",
                        count=len(missing_paths),
                        sample=[str(p) for p in missing_paths[:15]],
                    )
                if payload_missing:
                    _emit(
                        "zeek_metadata_only_sample",
                        count=len(payload_missing),
                        sample=[str(p) for p in payload_missing[:15]],
                    )

                if not args.no_zeek_meta:
                    written, skipped = carver.emit_zeek_metadata_files(zeek_records)
                    _emit(
                        "zeek_metadata_files_written",
                        written=written,
                        skipped_due_to_payload=skipped,
                        details_root=str(details_root),
                    )
            except Exception as exc:
                _emit("smb_log_processing_error", severity="error", message=str(exc))

    _emit("smb_frames_parsed", count=carver.frames_seen)
    _emit("carve_writes", count=carver.writes, bytes_written=carver.bytes_written)
    _emit(
        "smb2_counters",
        create_req=carver.smb2_create_req,
        create_rsp=carver.smb2_create_rsp,
        read_req=carver.smb2_read_req,
        read_rsp=carver.smb2_read_rsp,
        write_req=carver.smb2_write_req,
        write_rsp=carver.smb2_write_rsp,
    )
    _emit(
        "smb2_mapping",
        handles_mapped=carver.smb2_handles_mapped,
        unmapped_reads=carver.smb2_unmapped_reads,
        unmapped_writes=carver.smb2_unmapped_writes,
    )
    _emit("create_open_events_emitted", count=carver.open_events)

    carver.close_events()

    stamped = carver.apply_modified_times()
    if stamped:
        _emit("modified_time_stamps_applied", count=stamped)

    if not args.no_organize_versions:
        groups, moved = organize_versions(details_root)
        if groups:
            _emit("versions_organized", base_names=groups, files_moved=moved)

    clean_count = build_clean_tree(details_root, clean_root)
    _emit(
        "clean_tree_populated",
        files=clean_count,
        clean_root=str(clean_root),
        details_root=str(details_root),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
