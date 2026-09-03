#!/usr/bin/env python3
"""
Script:   extract2dir.py

Abstract:
    Rebuild the original SMB (and optionally HTTP/SSL) directory layout from
    a Zeek extraction. Files extracted by Zeek's file framework are flat and
    use opaque fuid names; this tool consults files.log / smb_files.log /
    conn.log to recover each file's original path and timestamp, then
    re-creates the tree under --completedir with each copy renamed to
    ``<original-name>.<YYYYMMDDHHMMSS>``.

    * Read a Zeek ``files.log`` (TSV) to discover, for every extracted file,
      the original SMB path/filename it was carved from.
    * Re-create that directory tree under ``--completedir``.
    * Copy each file from ``--extracted`` into its matching directory and
      rename it to ``<original-name>.<YYYYMMDDHHMMSS>``.
    * The timestamp comes from ``smb_files.log`` (modified time) when an entry
      for the file's fuid is available; otherwise the current local date/time
      is used.
    * The mtime/atime of each copied file is set to that same timestamp via
      ``os.utime`` (equivalent to ``touch -d`` on Linux/WSL).

    Progress is emitted as JSON lines when ``--debug`` is given. The first
    field of every record is ``timestamp`` (current wall-clock time) followed
    by a ``type`` discriminator describing the event.

Usage:
    python extract2dir.py --extracted <dir> --completedir <dir>
                          [--files-log files.log] [--smb-files-log smb_files.log]
                          [--conn-log conn.log] [--protocol SMB|HTTP|SSL|ALL]
                          [--debug]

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

__version__ = "1.0.0"
__author__  = "Karl Lovink"
__email__   = "karl@lovink.net"
__license__ = "GPL-3.0-or-later"

import argparse
import datetime
import gzip
import io
import json
import os
import shutil
import sys
from pathlib import Path


# ---------------------------------------------------------------------------
# Zeek TSV parsing
# ---------------------------------------------------------------------------

def open_text(path: Path):
    """Open a Zeek log as text, transparently handling .gz."""
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def resolve_log(path: Path) -> Path:
    """Return ``path`` or its ``.gz`` sibling if only the gz exists."""
    if path.is_file():
        return path
    gz = path.with_suffix(path.suffix + ".gz")
    if gz.is_file():
        return gz
    raise FileNotFoundError(f"Log not found: {path}")


def parse_zeek_tsv(path: Path):
    """Yield dict rows from a Zeek TSV log, honoring #fields and #separator."""
    real = resolve_log(path)
    sep = "\t"
    set_sep = ","
    empty = "(empty)"
    unset = "-"
    fields = None
    with open_text(real) as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line:
                continue
            if line.startswith("#"):
                if line.startswith("#separator"):
                    # value is given as e.g. \x09
                    val = line.split(" ", 1)[1].strip()
                    if val.startswith("\\x"):
                        try:
                            sep = bytes.fromhex(val[2:]).decode("latin-1")
                        except ValueError:
                            pass
                elif line.startswith("#set_separator"):
                    set_sep = line.split(sep, 1)[1] if sep in line else ","
                elif line.startswith("#empty_field"):
                    empty = line.split(sep, 1)[1] if sep in line else "(empty)"
                elif line.startswith("#unset_field"):
                    unset = line.split(sep, 1)[1] if sep in line else "-"
                elif line.startswith("#fields"):
                    parts = line.split(sep)
                    fields = parts[1:]
                continue
            if fields is None:
                continue
            values = line.split(sep)
            row = {}
            for i, name in enumerate(fields):
                v = values[i] if i < len(values) else unset
                if v == unset:
                    row[name] = None
                elif v == empty:
                    row[name] = ""
                else:
                    row[name] = v
            row["__set_sep__"] = set_sep
            yield row


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def normalize_smb_path(raw: str) -> str:
    """Convert SMB-style backslash path to forward slashes, collapse doubles."""
    if not raw:
        return ""
    p = raw.replace("\\", "/")
    while "//" in p:
        p = p.replace("//", "/")
    return p.lstrip("/")


def fmt_stamp(ts: float) -> str:
    """Format epoch seconds as YYYYMMDDHHMMSS in local time."""
    return datetime.datetime.fromtimestamp(ts).strftime("%Y%m%d%H%M%S")


def fmt_stamp_ms(ts: float) -> str:
    """Format epoch seconds as YYYYMMDDHHMMSSmmm (millisecond precision)."""
    dt = datetime.datetime.fromtimestamp(ts)
    return dt.strftime("%Y%m%d%H%M%S") + f"{dt.microsecond // 1000:03d}"


def _first_of_set(value: str, set_sep: str) -> str:
    """Return the first element of a Zeek set field (or empty)."""
    if not value:
        return ""
    return value.split(set_sep, 1)[0]


def now_iso() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def emit(debug: bool, kind: str, **kwargs) -> None:
    if not debug:
        return
    rec = {"timestamp": now_iso(), "type": kind}
    rec.update(kwargs)
    print(json.dumps(rec, ensure_ascii=False), flush=True)


# ---------------------------------------------------------------------------
# Core
# ---------------------------------------------------------------------------

def build_conn_map(conn_log: Path, debug: bool):
    """Map conn.log uid -> (id.orig_h, id.resp_h)."""
    mapping = {}
    if not conn_log:
        return mapping
    try:
        rows = parse_zeek_tsv(conn_log)
    except FileNotFoundError:
        emit(debug, "warn", message=f"conn.log not found: {conn_log}")
        return mapping
    rows_total = 0
    fields_seen = None
    for row in rows:
        rows_total += 1
        if fields_seen is None:
            fields_seen = [k for k in row.keys() if k != "__set_sep__"]
        uid = row.get("uid")
        if not uid:
            continue
        orig_h = row.get("id.orig_h") or row.get("id_orig_h") or ""
        resp_h = row.get("id.resp_h") or row.get("id_resp_h") or ""
        if orig_h or resp_h:
            mapping[uid] = (orig_h, resp_h)
    emit(debug, "conn_index", entries=len(mapping), rows=rows_total, fields=fields_seen)
    return mapping


def build_smb_mtime_map(smb_files_log: Path, debug: bool):
    """Index smb_files.log entries by connection ``uid``.

    Returns ``{uid: [(basename_lower, ts_modified, ts_source), ...]}``
    where the timestamp prefers ``times.modified`` and falls back through
    ``times.changed`` / ``times.created`` / ``times.accessed`` / ``ts``.
    """
    mapping = {}
    if not smb_files_log:
        return mapping
    try:
        rows = parse_zeek_tsv(smb_files_log)
    except FileNotFoundError:
        emit(debug, "warn", message=f"smb_files.log not found: {smb_files_log}")
        return mapping

    candidate_groups = (
        ("times.modified", "times_modified", "modified"),
        ("times.changed", "times_changed", "changed"),
        ("times.created", "times_created", "created"),
        ("times.accessed", "times_accessed", "accessed"),
        ("ts",),
    )

    rows_total = 0
    rows_with_uid = 0
    fields_seen = None
    sources = {}
    for row in rows:
        rows_total += 1
        if fields_seen is None:
            fields_seen = [k for k in row.keys() if k != "__set_sep__"]
        uid = row.get("uid")
        if not uid:
            continue
        rows_with_uid += 1
        ts_val = None
        ts_src = None
        for group in candidate_groups:
            for k in group:
                v = row.get(k)
                if v:
                    try:
                        ts_val = float(v)
                        ts_src = k
                    except ValueError:
                        ts_val = None
                    break
            if ts_val is not None:
                break
        if ts_val is None:
            continue
        path = row.get("path") or ""
        base = os.path.basename(normalize_smb_path(path)).lower()
        mapping.setdefault(uid, []).append((base, ts_val, ts_src))
        sources[ts_src] = sources.get(ts_src, 0) + 1

    emit(
        debug,
        "smb_index",
        uids=len(mapping),
        rows=rows_total,
        rows_with_uid=rows_with_uid,
        ts_sources=sources,
        fields=fields_seen,
    )
    return mapping


def build_files_index(files_log: Path, debug: bool):
    """Map extracted-filename -> (fuid, uid, original_path, source) from files.log.

    Indexed by basename of the ``extracted`` field and by bare ``fuid``.
    The connection ``uid`` (also written as ``conn_uids`` in some Zeek
    versions) is used later to correlate against smb_files.log. ``source``
    is the Zeek protocol analyzer name (e.g. ``SMB``, ``HTTP``, ``SSL``).
    """
    idx = {}
    rows = parse_zeek_tsv(files_log)
    rows_total = 0
    rows_with_extracted = 0
    fields_seen = None
    for row in rows:
        rows_total += 1
        if fields_seen is None:
            fields_seen = [k for k in row.keys() if k != "__set_sep__"]
        extracted = row.get("extracted")
        fuid = row.get("fuid") or ""
        original = row.get("filename") or ""
        source = (row.get("source") or "").upper()
        mime_type = row.get("mime_type") or ""
        ts_str = row.get("ts") or ""
        try:
            ts_val = float(ts_str) if ts_str else None
        except ValueError:
            ts_val = None
        set_sep = row.get("__set_sep__") or ","
        # rx_hosts = receiver (client / orig), tx_hosts = sender (server / resp)
        orig_h = _first_of_set(row.get("rx_hosts") or "", set_sep)
        resp_h = _first_of_set(row.get("tx_hosts") or "", set_sep)
        # Connection uid: prefer 'uid', fall back to 'conn_uids' (set).
        uid_raw = row.get("uid") or row.get("conn_uids") or ""
        uid = _first_of_set(uid_raw, set_sep) if uid_raw else ""
        if not extracted:
            continue
        rows_with_extracted += 1
        meta = {
            "fuid": fuid,
            "uid": uid,
            "original": original,
            "source": source,
            "mime_type": mime_type,
            "ts": ts_val,
            "orig_h": orig_h,
            "resp_h": resp_h,
        }
        idx[os.path.basename(extracted)] = meta
        if fuid:
            idx.setdefault(fuid, meta)
    emit(
        debug,
        "files_index",
        entries=len(idx),
        rows=rows_total,
        rows_with_extracted=rows_with_extracted,
        fields=fields_seen,
    )
    return idx


def process(args) -> int:
    extracted_dir = Path(args.extracted).resolve()
    out_dir = Path(args.completedir).resolve()
    files_log = Path(args.files_log).resolve()
    smb_log = Path(args.smb_files_log).resolve() if args.smb_files_log else None

    if not extracted_dir.is_dir():
        emit(True, "error", message=f"--extracted not a directory: {extracted_dir}")
        return 2
    if not files_log.exists() and not files_log.with_suffix(files_log.suffix + ".gz").exists():
        emit(True, "error", message=f"files.log not found: {files_log}")
        return 2

    out_dir.mkdir(parents=True, exist_ok=True)

    files_idx = build_files_index(files_log, args.debug)
    smb_idx = build_smb_mtime_map(smb_log, args.debug) if smb_log else {}
    conn_log = Path(args.conn_log).resolve() if args.conn_log else None
    conn_idx = build_conn_map(conn_log, args.debug) if conn_log else {}

    copied = 0
    skipped = 0
    scanned = 0
    candidates = []
    for dirpath, _dirs, files in os.walk(extracted_dir):
        for name in files:
            candidates.append(Path(dirpath) / name)
    candidates.sort()
    emit(args.debug, "scan", root=str(extracted_dir), files=len(candidates))

    for entry in candidates:
        if not entry.is_file():
            continue
        scanned += 1
        meta = files_idx.get(entry.name)
        if meta is None:
            # Try matching by fuid embedded in Zeek-style "extract-<ts>-<proto>-<fuid>".
            stem = entry.name
            if stem.startswith("extract-"):
                parts = stem.split("-", 3)
                if len(parts) >= 4:
                    fuid_guess = parts[3].split(".", 1)[0]
                    meta = files_idx.get(fuid_guess)
        if meta is None:
            emit(args.debug, "skip", reason="no files.log entry", file=entry.name)
            skipped += 1
            continue
        fuid = meta["fuid"]
        uid = meta["uid"]
        original = meta["original"]
        source = meta["source"]

        # Protocol filter.
        wanted_protocols = args._protocols
        if wanted_protocols is not None and source not in wanted_protocols:
            emit(
                args.debug,
                "skip",
                reason="protocol filtered",
                file=entry.name,
                source=source,
            )
            skipped += 1
            continue

        bucket = source if source else "UNKNOWN"

        if source == "HTTP":
            # Filename: <orig_h>_<resp_h>.<mime>.<YYYYMMDDHHMMSSmmm>
            mime = (meta["mime_type"] or "unknown").replace("/", "-")
            orig_h = meta["orig_h"]
            resp_h = meta["resp_h"]
            if (not orig_h or not resp_h) and uid and uid in conn_idx:
                c_orig, c_resp = conn_idx[uid]
                orig_h = orig_h or c_orig
                resp_h = resp_h or c_resp
            orig_h = orig_h or "unknown"
            resp_h = resp_h or "unknown"
            ts_val = meta["ts"]
            if ts_val is None:
                ts_val = datetime.datetime.now().timestamp()
                ts_source = "now"
            else:
                ts_source = "files.log:ts"
            ts = ts_val
            stamp = fmt_stamp_ms(ts)
            date_sub = datetime.datetime.fromtimestamp(ts).strftime("%Y%m%d")
            base = f"{orig_h}_{resp_h}.{mime}.{stamp}"
            target_dir = out_dir / bucket / date_sub
            target_dir.mkdir(parents=True, exist_ok=True)
            target = target_dir / base
        else:
            if not original:
                base = entry.name
                rel_dir = ""
            else:
                rel = normalize_smb_path(original)
                rel_dir, base = os.path.split(rel)
                if not base:
                    base = entry.name

            # For non-SMB sources we do not preserve any internal directory
            # tree from the filename — store flat under <completedir>/<source>/.
            if source != "SMB":
                rel_dir = ""

            ts = None
            ts_source = None
            if uid and uid in smb_idx:
                wanted = base.lower()
                best = None  # (score, ts) — prefer basename match, then latest ts
                for sb_base, sb_ts, sb_src in smb_idx[uid]:
                    score = 1 if sb_base == wanted else 0
                    cand = (score, sb_ts, sb_src)
                    if best is None or cand > best:
                        best = cand
                if best is not None:
                    _, ts, ts_source_field = best
                    ts_source = f"smb_files.log:{ts_source_field}"
            if ts is None:
                ts = datetime.datetime.now().timestamp()
                ts_source = "now"

            stamp = fmt_stamp(ts)
            target_dir = out_dir / bucket
            if rel_dir:
                target_dir = target_dir / rel_dir
            target_dir.mkdir(parents=True, exist_ok=True)
            target = target_dir / f"{base}.{stamp}"

        shutil.copy2(entry, target)
        try:
            os.utime(target, (ts, ts))
        except OSError as exc:
            emit(args.debug, "warn", message=f"utime failed: {exc}", file=str(target))

        copied += 1
        emit(
            args.debug,
            "copy",
            src=str(entry),
            dst=str(target),
            fuid=fuid,
            uid=uid,
            source=source,
            ts=stamp,
            ts_source=ts_source,
        )

    emit(
        args.debug,
        "done",
        scanned=scanned,
        copied=copied,
        skipped=skipped,
        output=str(out_dir),
    )
    return 0


def parse_args(argv):
    p = argparse.ArgumentParser(
        description="Rebuild SMB directory tree from Zeek extracted files.",
    )
    p.add_argument("--extracted", required=True,
                   help="Directory containing Zeek extracted files.")
    p.add_argument("--completedir", required=True,
                   help="Output root where the SMB directory tree is rebuilt.")
    p.add_argument("--files-log", default="files.log",
                   help="Path to Zeek files.log (TSV, .gz allowed). Default: files.log")
    p.add_argument("--smb-files-log", default="smb_files.log",
                   help="Path to Zeek smb_files.log (TSV, .gz allowed). "
                        "Default: smb_files.log; if absent, current time is used.")
    p.add_argument("--conn-log", default="conn.log",
                   help="Path to Zeek conn.log (TSV, .gz allowed); used to "
                        "resolve id.orig_h/id.resp_h for HTTP files when "
                        "files.log rx_hosts/tx_hosts are empty.")
    p.add_argument("--protocol", choices=["SMB", "HTTP", "SSL", "ALL"],
                   default="ALL",
                   help="Restrict processing to one Zeek source. "
                        "ALL keeps SMB, HTTP and SSL (default).")
    p.add_argument("--debug", action="store_true",
                   help="Emit progress as JSON lines (timestamp, type, ...).")
    args = p.parse_args(argv)
    if args.protocol == "ALL":
        args._protocols = {"SMB", "HTTP", "SSL"}
    else:
        args._protocols = {args.protocol}
    return args


def main(argv):
    args = parse_args(argv)
    return process(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
