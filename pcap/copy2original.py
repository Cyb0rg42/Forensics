#!/usr/bin/env python3
"""
Script:   copy2original.py

Abstract:
    Copy Zeek/SMB-extracted files back to their original filenames.
    After SMB carving / Zeek extraction every file lands on disk with a
    timestamp suffix (``<original>.<YYYYMMDDHHMMSS>``). This tool walks the
    extraction tree and, per (directory, original-name) group, copies the
    most recent non-empty version to the matching path under ``--output``
    using the original filename, so the result is a clean reconstructed
    directory tree ready for analysis.

Input layout:
    <input>/.../<original>.<YYYYMMDDHHMMSS>

    For every (directory, original-name) group:
      * Skip files of size 0.
      * If exactly one non-empty version exists, copy it.
      * If several exist, pick the one with the latest YYYYMMDDHHMMSS
        timestamp embedded in the filename extension.

    The chosen file is copied to the matching path under --output, using the
    original filename and preserving the relative directory structure.

Usage:
    python copy2original.py --input <indir> --output <outdir>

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

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple


SUFFIX_RE = re.compile(
    r"^(?P<original>.+)\.(?P<stamp>\d{14})$"
)


def _emit(event: str, level: str = "info", **fields) -> None:
    rec = {
        "timestamp": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "event": event,
        "level": level,
    }
    rec.update(fields)
    line = json.dumps(rec, ensure_ascii=False, default=str)
    if level == "error":
        print(line, file=sys.stderr, flush=True)
    else:
        print(line, flush=True)


def parse_extracted_name(name: str) -> Optional[Tuple[str, dt.datetime]]:
    """Return (original_filename, timestamp) for a recognized name, else None."""
    m = SUFFIX_RE.match(name)
    if not m:
        return None
    try:
        ts = dt.datetime.strptime(m.group("stamp"), "%Y%m%d%H%M%S")
    except ValueError:
        return None
    return m.group("original"), ts


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Copy non-empty .<YYYYMMDDHHMMSS>-suffixed files back to their original "
            "filenames under --output, mirroring the directory structure rooted at "
            "--input. When several versions of the same original filename exist in "
            "a directory, the one with the latest embedded timestamp is chosen."
        )
    )
    p.add_argument("--input", required=True, help="Root directory to scan recursively.")
    p.add_argument("--output", required=True, help="Destination root directory.")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would be copied without writing anything.",
    )
    p.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite an existing destination file (default: skip).",
    )
    p.add_argument(
        "--debug",
        action="store_true",
        help="Emit a JSON `scanning` event for each file as it is examined.",
    )
    return p.parse_args()


def main() -> int:
    args = parse_args()
    in_root = Path(args.input).resolve()
    out_root = Path(args.output).resolve()

    if not in_root.exists() or not in_root.is_dir():
        _emit("input_not_found", level="error", input=str(in_root))
        return 2

    if in_root == out_root:
        _emit("output_must_differ_from_input", level="error", path=str(in_root))
        return 2

    if not args.dry_run:
        out_root.mkdir(parents=True, exist_ok=True)

    # Group recognized files by (relative_dir, original_name).
    groups: Dict[Tuple[Path, str], List[Tuple[dt.datetime, Path, int]]] = {}
    scanned = 0
    unrecognized = 0
    empty = 0

    for path in in_root.rglob("*"):
        if not path.is_file():
            continue
        scanned += 1

        parsed = parse_extracted_name(path.name)
        if args.debug:
            try:
                dbg_size = path.stat().st_size
            except OSError:
                dbg_size = -1
            _emit(
                "scanning",
                path=str(path),
                size=dbg_size,
                recognized=parsed is not None,
                original=(parsed[0] if parsed is not None else None),
                file_timestamp=(
                    parsed[1].strftime("%Y-%m-%d %H:%M:%S.%f")
                    if parsed is not None
                    else None
                ),
            )
        if parsed is None:
            unrecognized += 1
            continue
        original, ts = parsed

        try:
            size = path.stat().st_size
        except OSError as exc:
            _emit("stat_error", level="error", path=str(path), message=str(exc))
            continue
        if size <= 0:
            empty += 1

        rel_dir = path.parent.relative_to(in_root)
        groups.setdefault((rel_dir, original), []).append((ts, path, size))

    copied = 0
    skipped_existing = 0
    multi_version_groups = 0

    for (rel_dir, original), versions in sorted(groups.items()):
        versions.sort(key=lambda v: v[0])
        non_empty = [v for v in versions if v[2] > 0]
        if non_empty:
            chosen_ts, chosen_path, chosen_size = non_empty[-1]
        else:
            chosen_ts, chosen_path, chosen_size = versions[-1]

        if len(versions) > 1:
            multi_version_groups += 1
            _emit(
                "multi_version_group",
                directory=str(rel_dir),
                original=original,
                versions=len(versions),
                chosen=chosen_path.name,
                chosen_timestamp=chosen_ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
                chosen_size=chosen_size,
            )

        dest_dir = out_root / rel_dir
        dest_path = dest_dir / original

        if dest_path.exists() and not args.overwrite:
            skipped_existing += 1
            _emit(
                "skip_existing",
                source=str(chosen_path),
                destination=str(dest_path),
            )
            continue

        if args.dry_run:
            _emit(
                "would_copy",
                source=str(chosen_path),
                destination=str(dest_path),
                size=chosen_size,
                timestamp=chosen_ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
            )
            copied += 1
            continue

        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(chosen_path, dest_path)
        except OSError as exc:
            _emit(
                "copy_error",
                level="error",
                source=str(chosen_path),
                destination=str(dest_path),
                message=str(exc),
            )
            continue

        copied += 1
        _emit(
            "copied",
            source=str(chosen_path),
            destination=str(dest_path),
            size=chosen_size,
            timestamp=chosen_ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
        )

    _emit(
        "summary",
        scanned=scanned,
        unrecognized=unrecognized,
        empty_skipped=empty,
        groups=len(groups),
        multi_version_groups=multi_version_groups,
        copied=copied,
        skipped_existing=skipped_existing,
        dry_run=bool(args.dry_run),
        input=str(in_root),
        output=str(out_root),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
