# Forensics Toolkit

A small collection of network-forensics tools for working with packet captures,
with a focus on **reconstructing files transferred over SMB**.

The toolkit covers two complementary approaches:

1. **Zeek-based extraction** — let Zeek carve files out of a capture, then use
   `extract2dir.py` and `copy2original.py` to rebuild the original directory
   tree and filenames from Zeek's flat, opaque output.
2. **Direct PCAP carving** — `carvesmb.py` parses TCP, NetBIOS Session Service
   and SMB1/SMB2 itself and carves payloads straight from the capture, with no
   Zeek or tshark involved.

Alongside these are triage and analysis helpers (`pcapdetails.py`,
`smbcommands.py`, `smbtimeline.py`) and a menu-driven launcher (`examine.sh`)
that runs most of the tools without having to remember flags.

All Python tools use **only the standard library** — no third-party packages
are required.

## Requirements

| Component | Needed for |
| --- | --- |
| Python 3 | All `.py` tools |
| Bash | `examine.sh` |
| `dialog` | `examine.sh` menus (`apt install dialog`) |
| Zeek | The Zeek-based path; `examine.sh` expects `/opt/zeek/bin/zeek` |

The Python tools are platform-independent; `examine.sh` and the Zeek workflow
target Linux/WSL.

## Repository layout

```
.
├── COPYING          GNU General Public License v3.0 (full text)
├── README.md        This file
└── pcap/
    ├── examine.sh          Menu-driven launcher for everything below
    ├── carvesmb.py         Carve SMB files directly from a PCAP
    ├── extract2dir.py      Rebuild directory tree from a Zeek extraction
    ├── copy2original.py    Reduce timestamped versions to original filenames
    ├── smbtimeline.py      Per-packet SMB1/SMB2 activity timeline
    ├── smbcommands.py      Which SMB commands occur, how often, first/last seen
    └── pcapdetails.py      Quick capture summary / triage
```

## Typical workflow

The Zeek-based pipeline runs in three stages:

```
capture.pcap
    │
    ├─(1)─►  zeek -C -r capture.pcap frameworks/files/extract-all-files
    │            └─► flat files named by opaque fuid, plus files.log /
    │                smb_files.log / conn.log
    │
    ├─(2)─►  extract2dir.py --extracted <dir> --completedir <dir>
    │            └─► original directory tree, each file renamed to
    │                <original-name>.<YYYYMMDDHHMMSS>
    │
    └─(3)─►  copy2original.py --input <dir> --output <dir>
                 └─► one file per original name (newest non-empty version),
                     timestamp suffix removed
```

Stage 2 recovers *where* each file belonged and *when* it was written; stage 3
collapses the resulting multiple timestamped versions down to a single clean
copy per file.

`carvesmb.py` is an alternative to the whole pipeline: it goes from capture to
carved directory tree in one step, and can optionally cross-check its results
against a Zeek `smb_files.log` to report coverage gaps.

For triage before any of this, `pcapdetails.py` answers *is there anything in
this capture*, and `smbcommands.py` answers *what kind of SMB activity is in
it* — which commands appear, how often, and over what time span — so you know
whether a carving run or a full timeline is worth the wait.

## Tools

### `examine.sh`

Dialog-driven launcher for the entire toolbox. Every tool argument is gathered
through a native `dialog` widget — file and directory browsers for paths,
listboxes for fixed value sets, checklists for boolean flags, input boxes for
free text — so no command-line flags need to be remembered. A `--debug` toggle
is offered for every tool that supports one.

Long-running commands stream their output live into a progress box and are
tee'd into per-run log files under `<repo>/logs/`, named
`<tool>.<YYYYMMDDHHMMSS>.stdout` / `.stderr`.

```bash
./examine.sh
```

Menu entries: Zeek, `extract2dir`, `copy2original`, `smbtimeline`, `carvesmb`,
`pcapdetails`.

Not yet exposed by the launcher: `smbcommands.py`, and `smbtimeline.py`'s
`--smbcommand` and `--payloaddecode` options. Run those directly for now.

### `carvesmb.py`

Reconstructs files transferred over SMB1/SMB2 directly from a PCAP, in pure
Python. Parses Ethernet/IPv4/TCP, reassembles TCP streams and NetBIOS Session
Service messages, then correlates SMB2 `CREATE`/`READ`/`WRITE` (and SMB1
`OPEN`/`NT CREATE` + `READ`/`WRITE AndX`, best-effort) to produce a directory
tree of carved payloads. No tshark or external CLI tools.

```bash
python carvesmb.py --pcap capture.pcap --outputdir carved
```

Key options:

| Option | Effect |
| --- | --- |
| `--pcap` *(required)* | One or more PCAPs; all merged into the same output tree |
| `--outputdir` *(required)* | Root directory for carved output |
| `--smb-log` | Zeek `smb_files.log` path(s) to cross-check coverage against |
| `--auto-smb-log` | Generate a missing `smb_files.log` by running Zeek per capture |
| `--zeek-bin` | Zeek binary for `--auto-smb-log` (default `/opt/zeek/bin/zeek`) |
| `--collapse-paths` | Collapse repeated opens of one path into a single file |
| `--no-organize-versions` | Skip grouping duplicate names into `<name>.versions/` |
| `--emit-create-markers` | Write a marker under `_events` per successful CREATE/OPEN |
| `--touch-empty-files` | Create empty files on OPEN/CREATE even with no payload |
| `--omit-lsarpc`, `--omit-samr` | Skip the named pipes of that name |
| `--no-zeek-meta` | Suppress `.zeek-meta.json` notes for metadata-only paths |
| `--debug` | Print each discovered file with date, directory, name and size |

### `extract2dir.py`

Rebuilds the original SMB (and optionally HTTP/SSL) directory layout from a
Zeek extraction. Files carved by Zeek's file framework are flat and named by
opaque fuid; this tool consults `files.log`, `smb_files.log` and `conn.log` to
recover each file's original path and timestamp, re-creates the tree under
`--completedir`, and renames each copy to `<original-name>.<YYYYMMDDHHMMSS>`.
Each file's mtime/atime is set to that same timestamp via `os.utime`.

```bash
python extract2dir.py --extracted zeek_out/ --completedir rebuilt/
```

Key options:

| Option | Effect |
| --- | --- |
| `--extracted` *(required)* | Directory of Zeek-extracted files |
| `--completedir` *(required)* | Destination root for the rebuilt tree |
| `--files-log` | Zeek `files.log` (default `files.log`) |
| `--smb-files-log` | Zeek `smb_files.log` (default `smb_files.log`) |
| `--conn-log` | Zeek `conn.log` (default `conn.log`) |
| `--protocol` | `SMB`, `HTTP`, `SSL` or `ALL` |
| `--debug` | Emit progress as JSON lines |

Timestamps come from `smb_files.log` (modified time) when an entry for the
file's fuid exists; otherwise the current local date/time is used. Gzipped
logs (`.gz`) are read transparently.

### `copy2original.py`

Final stage of the pipeline. After extraction, every file carries a timestamp
suffix (`<original>.<YYYYMMDDHHMMSS>`). This tool walks the tree and, for each
(directory, original-name) group, copies the most recent non-empty version to
the matching path under `--output` using the original filename — producing a
clean reconstructed tree ready for analysis.

Zero-byte files are skipped; when several versions exist, the one with the
latest embedded timestamp wins.

```bash
python copy2original.py --input rebuilt/ --output final/
```

Key options:

| Option | Effect |
| --- | --- |
| `--input` *(required)* | Root directory to scan recursively |
| `--output` *(required)* | Destination root (must differ from `--input`) |
| `--dry-run` | Report what would be copied without writing |
| `--overwrite` | Overwrite existing destination files (default: skip) |
| `--debug` | Emit a JSON `scanning` event per file examined |

Progress and results are emitted as JSON lines.

### `smbtimeline.py`

Builds a chronological, per-packet timeline of SMB1 and SMB2 activity parsed
directly from a PCAP. Tracks sessions, FileIds and the authenticated user (via
NTLMSSP), so each row reports timestamp, source/destination IP, SMB command,
operation detail, session, user ID, filename and a payload preview.

```bash
python smbtimeline.py --pcap capture.pcap
python smbtimeline.py --pcap capture.pcap --output timeline.csv
python smbtimeline.py --pcap capture.pcap --smbcommand CREATE,READ,WRITE
python smbtimeline.py --pcap capture.pcap --format json --payloaddecode
```

Key options:

| Option | Effect |
| --- | --- |
| `--pcap` *(required)* | Source PCAP |
| `--output` | Output path; omitted means print to stdout |
| `--format` | `csv` (default), `text` or `json` |
| `--smbcommand` | Keep only these SMB commands (comma separated) |
| `--payloaddecode` | Add the encoded and decoded payload to each JSON record |
| `--ports-only` | Fast pass: count SMB packets and flows, skip full decoding |
| `--debug` | Diagnostic counters and skip reasons to stderr |

**Selecting commands.** `--smbcommand` takes a comma-separated, case-insensitive
list and may be repeated. A bare name keeps both directions
(`CREATE` → `CREATE_REQ` and `CREATE_RSP`); append `_REQ` or `_RSP` for one
direction only (`--smbcommand READ_RSP`). Names match across dialects, so
`NEGOTIATE` keeps the SMB1 and the SMB2 negotiate events. A name that matches
no known SMB command is reported on stderr rather than silently producing a
short timeline. Without the option every command is written.

**Decoding payloads.** `--payloaddecode` requires `--format json` and adds five
fields to every record:

| Field | Contents |
| --- | --- |
| `payload_length` | True payload size in bytes, before any cap |
| `payload_encoded` | The payload as hex |
| `payload_decoded` | Best-effort text rendering |
| `payload_encoding` | `utf-16le`, `utf-8`, `binary` or `empty` |
| `payload_truncated` | Whether more bytes existed than were kept |

UTF-16LE is tried first, since SMB carries filenames and strings that way, then
UTF-8; each is accepted only if the result is mostly printable. Anything else
falls back to the printable-ASCII rendering of a hex dump's right-hand column.
The bytes come from the command's own data — READ response data, WRITE request
data, the SMB2 body otherwise, and the SMB1 data block.

At most 512 bytes per event are kept (`PAYLOAD_DECODE_MAX_BYTES`), because SMB
reads and writes run to 64 KiB each; `payload_length` still reports the true
size and `payload_truncated` flags what was cut. Payload bytes are retained
only when the option is given, so an ordinary run keeps its original memory
profile on large captures.

### `smbcommands.py`

Answers "what SMB is actually in this capture". For every distinct SMB1, SMB2
and SMB3 command it reports the number of occurrences — split into requests and
responses — plus the timestamp of the first and the last time that command was
seen. Pure standard library: classic libpcap and pcapng are read directly, TCP
is reassembled per direction, NetBIOS Session Service framing is decoded, and
SMB2 compound chains are unrolled so every chained command is counted
individually. SMB3 encrypted (`0xFDSMB`) and compressed (`0xFCSMB`) messages are
reported as `ENCRYPTED_MESSAGE` / `COMPRESSED_MESSAGE`, since their inner
commands are not readable.

```bash
python smbcommands.py --input capture.pcap
python smbcommands.py --input capture.pcap --table
python smbcommands.py --input capture.pcap --csv --output smbcommands.csv
```

Key options:

| Option | Effect |
| --- | --- |
| `--input` *(required)* | Source capture (classic pcap or pcapng) |
| `--output` | Write the report to a file instead of stdout |
| `--json` | JSON document (default) |
| `--table` | Column-aligned text table with a capture summary |
| `--csv` | Header row plus one row per command |
| `--compact` | With `--json`, emit one line instead of indented |
| `--debug` | JSON progress records on stderr while reading |

`--json`, `--table` and `--csv` are mutually exclusive and share one column
set: protocol, command, ID, count, requests, responses, first seen, last seen,
duration, and first/last frame. Timestamps are ISO-8601 UTC with microsecond
precision; the JSON also carries the raw epoch values. Command IDs follow each
dialect's convention, as Wireshark shows them — SMB1 in hex (`0x72`), SMB2 in
decimal (`8`) — and the JSON keeps a numeric `command_id` alongside a
`command_id_hex` for machine use.

`--debug` writes its progress records to stderr, so stdout stays a single
parseable document and `--input x --debug > report.json` works as expected.

`--table` output, abridged here — the real table also carries duration and the
first/last frame number, and is preceded by the capture summary:

```
Protocol | Command   |   ID | Count | Requests | Responses | First Seen                  | Last Seen
---------+-----------+------+-------+----------+-----------+-----------------------------+----------------------------
SMB2     | READ      |    8 |     6 |        3 |         3 | 2025-09-03T11:46:40.009999Z | 2025-09-03T11:48:40.014999Z
SMB2     | CREATE    |    5 |     4 |        2 |         2 | 2025-09-03T11:46:40.007999Z | 2025-09-03T11:48:40.016999Z
SMB1     | NEGOTIATE | 0x72 |     2 |        1 |         1 | 2025-09-03T11:46:40.000000Z | 2025-09-03T11:46:40.001000Z
```

### `pcapdetails.py`

First-stop triage. Prints a short summary per capture — filename, first and
last packet timestamps, total packet count, and the Layer-4 protocols observed
— using only the standard library, with no tshark or Wireshark dependency.
Handles both classic libpcap and pcapng, and accepts files or directories.

```bash
pcapdetails.py capture.pcap
pcapdetails.py captures/ other.pcapng
```

Useful before running the heavier carvers to confirm a capture actually
contains what you expect.

## Source file conventions

Every source file carries a standard header block: script name, version,
author, contact, copyright and license, followed by an abstract, usage
example and a version history. Python files repeat the machine-readable
metadata as `__version__` / `__author__` / `__email__` / `__license__`
module attributes.

## License

Copyright (C) 2026 Karl Lovink

This program is free software: you may redistribute it and/or modify it under
the terms of the GNU General Public License, as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.

The full license text is in [COPYING](COPYING); see also
<https://www.gnu.org/licenses/gpl-3.0.html>.
