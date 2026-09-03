#!/usr/bin/env python3
"""
Script:   pcapdetails.py

Abstract:
    Quick summarizer for pcap / pcapng captures. Reads each file with the
    standard library only (no tshark / Wireshark dependency) and prints a
    one-line overview per capture: first/last packet timestamps, packet
    count, and Layer-4 protocols observed. Useful as a first triage step
    before running heavier carvers or timeline tools.

    Prints a short summary of a pcap (classic libpcap or pcapng) file:

    * file name
    * timestamp of the first packet
    * timestamp of the last packet
    * total number of packets
    * Layer-4 protocols observed (TCP, UDP, ICMP, ...)

    Pure standard library; works on Linux.

Usage:
    pcapdetails.py <file.pcap> [<file2.pcap> ...]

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
import os
import struct
import sys


# ---------------------------------------------------------------------------
# Layer-4 protocol numbers we care to label. Anything else is shown by number.
# ---------------------------------------------------------------------------
L4_NAMES = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    103: "PIM",
    132: "SCTP",
}


# ---------------------------------------------------------------------------
# Link-type -> offset to the IP header
# Values from https://www.tcpdump.org/linktypes.html
# ---------------------------------------------------------------------------
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101            # raw IP
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276
LINKTYPE_LOOP = 108           # OpenBSD loopback (4-byte header)
LINKTYPE_NULL = 0             # BSD loopback (4-byte header)


def parse_l4(data: bytes, linktype: int, found: set) -> None:
    """Inspect one captured packet and record its L4 protocol."""
    off = 0
    eth_type = None

    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return
        eth_type = int.from_bytes(data[12:14], "big")
        off = 14
        # 802.1Q VLAN tag(s)
        while eth_type == 0x8100 or eth_type == 0x88A8:
            if len(data) < off + 4:
                return
            eth_type = int.from_bytes(data[off + 2 : off + 4], "big")
            off += 4
    elif linktype == LINKTYPE_RAW:
        if not data:
            return
        version = data[0] >> 4
        eth_type = 0x0800 if version == 4 else 0x86DD if version == 6 else None
    elif linktype in (LINKTYPE_NULL, LINKTYPE_LOOP):
        if len(data) < 4:
            return
        # Family is host-order on NULL, network-order on LOOP, but we accept both.
        fam = struct.unpack("<I", data[:4])[0]
        if fam not in (2, 24, 28, 30):
            fam = struct.unpack(">I", data[:4])[0]
        eth_type = 0x0800 if fam == 2 else 0x86DD if fam in (24, 28, 30) else None
        off = 4
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return
        eth_type = int.from_bytes(data[14:16], "big")
        off = 16
    elif linktype == LINKTYPE_LINUX_SLL2:
        if len(data) < 20:
            return
        eth_type = int.from_bytes(data[0:2], "big")
        off = 20
    else:
        # Unknown linktype: try to autodetect IPv4/IPv6 by version nibble.
        if not data:
            return
        version = data[0] >> 4
        eth_type = 0x0800 if version == 4 else 0x86DD if version == 6 else None

    if eth_type == 0x0800:  # IPv4
        if len(data) < off + 20:
            return
        proto = data[off + 9]
        found.add(proto)
    elif eth_type == 0x86DD:  # IPv6 (skip extension headers minimally)
        if len(data) < off + 40:
            return
        nxt = data[off + 6]
        # Walk a few extension headers.
        ext = {0, 43, 44, 50, 51, 60, 135}
        cur = off + 40
        for _ in range(8):
            if nxt not in ext or len(data) < cur + 8:
                break
            new_nxt = data[cur]
            hdr_len = (data[cur + 1] + 1) * 8
            cur += hdr_len
            nxt = new_nxt
        found.add(nxt)
    elif eth_type == 0x0806:
        found.add("ARP")
    # Other ethertypes are ignored; the user asked specifically about L4.


# ---------------------------------------------------------------------------
# Classic libpcap reader
# ---------------------------------------------------------------------------

PCAP_MAGICS = {
    0xA1B2C3D4: ("<", 1_000_000),       # little-endian, microseconds
    0xD4C3B2A1: (">", 1_000_000),       # big-endian, microseconds
    0xA1B23C4D: ("<", 1_000_000_000),   # little-endian, nanoseconds
    0x4D3CB2A1: (">", 1_000_000_000),   # big-endian, nanoseconds
}


def read_pcap(fh) -> dict:
    header = fh.read(24)
    if len(header) < 24:
        raise ValueError("truncated pcap header")
    magic = struct.unpack("<I", header[:4])[0]
    if magic not in PCAP_MAGICS:
        magic_be = struct.unpack(">I", header[:4])[0]
        if magic_be in PCAP_MAGICS:
            magic = magic_be
        else:
            raise ValueError(f"not a libpcap file (magic=0x{magic:08x})")
    endian, ticks_per_sec = PCAP_MAGICS[magic]
    fields = struct.unpack(endian + "IHHIIII", header)
    linktype = fields[6]

    first_ts = None
    last_ts = None
    count = 0
    found = set()
    rec_hdr_fmt = endian + "IIII"
    rec_hdr_size = struct.calcsize(rec_hdr_fmt)

    while True:
        rh = fh.read(rec_hdr_size)
        if not rh:
            break
        if len(rh) < rec_hdr_size:
            break
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(rec_hdr_fmt, rh)
        data = fh.read(incl_len)
        if len(data) < incl_len:
            break
        ts = ts_sec + ts_frac / ticks_per_sec
        if first_ts is None or ts < first_ts:
            first_ts = ts
        if last_ts is None or ts > last_ts:
            last_ts = ts
        count += 1
        parse_l4(data, linktype, found)

    return {
        "first": first_ts,
        "last": last_ts,
        "count": count,
        "protocols": found,
    }


# ---------------------------------------------------------------------------
# pcapng reader (subset: SHB, IDB, EPB, SPB, ISB blocks)
# ---------------------------------------------------------------------------

BT_SHB = 0x0A0D0D0A
BT_IDB = 0x00000001
BT_EPB = 0x00000006
BT_SPB = 0x00000003


def read_pcapng(fh) -> dict:
    fh.seek(0)
    first_block = fh.read(12)
    if len(first_block) < 12:
        raise ValueError("truncated pcapng header")
    bt, blen, magic = struct.unpack("<III", first_block)
    if bt != BT_SHB:
        raise ValueError("not a pcapng file")
    endian = "<" if magic == 0x1A2B3C4D else ">"
    if endian == ">":
        bt, blen, magic = struct.unpack(">III", first_block)
    # Seek past the rest of the SHB.
    fh.seek(blen, 0)

    interfaces = []  # list of (linktype, ts_resol_ticks_per_sec)

    first_ts = None
    last_ts = None
    count = 0
    found = set()

    while True:
        hdr = fh.read(8)
        if not hdr:
            break
        if len(hdr) < 8:
            break
        bt, blen = struct.unpack(endian + "II", hdr)
        if blen < 12:
            break
        body = fh.read(blen - 12)
        trailer = fh.read(4)
        if len(trailer) < 4:
            break

        if bt == BT_IDB:
            if len(body) < 8:
                continue
            linktype, _reserved, _snap = struct.unpack(endian + "HHI", body[:8])
            ticks_per_sec = 1_000_000  # default microseconds
            # Walk options for if_tsresol
            opt_off = 8
            while opt_off + 4 <= len(body):
                code, length = struct.unpack(endian + "HH", body[opt_off : opt_off + 4])
                opt_off += 4
                if code == 0:
                    break
                val = body[opt_off : opt_off + length]
                if code == 9 and length >= 1:
                    r = val[0]
                    if r & 0x80:
                        ticks_per_sec = 1 << (r & 0x7F)
                    else:
                        ticks_per_sec = 10 ** r
                opt_off += length
                opt_off = (opt_off + 3) & ~3  # pad to 32-bit
            interfaces.append((linktype, ticks_per_sec))
        elif bt == BT_EPB:
            if len(body) < 20:
                continue
            iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(
                endian + "IIIII", body[:20]
            )
            data = body[20 : 20 + cap_len]
            if iface_id < len(interfaces):
                linktype, ticks_per_sec = interfaces[iface_id]
            else:
                linktype, ticks_per_sec = (LINKTYPE_ETHERNET, 1_000_000)
            ts_full = (ts_high << 32) | ts_low
            ts = ts_full / ticks_per_sec
            if first_ts is None or ts < first_ts:
                first_ts = ts
            if last_ts is None or ts > last_ts:
                last_ts = ts
            count += 1
            parse_l4(data, linktype, found)
        elif bt == BT_SPB:
            if len(body) < 4:
                continue
            (orig_len,) = struct.unpack(endian + "I", body[:4])
            data = body[4 : 4 + orig_len]
            linktype = interfaces[0][0] if interfaces else LINKTYPE_ETHERNET
            count += 1
            parse_l4(data, linktype, found)
        # Other block types are ignored for this summary.

    return {
        "first": first_ts,
        "last": last_ts,
        "count": count,
        "protocols": found,
    }


# ---------------------------------------------------------------------------
# Format helpers
# ---------------------------------------------------------------------------

def fmt_ts(ts):
    if ts is None:
        return "n/a"
    dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).astimezone()
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def fmt_protocols(found):
    if not found:
        return "(none)"
    names = []
    for p in sorted(found, key=lambda x: (isinstance(x, str), x)):
        if isinstance(p, str):
            names.append(p)
        else:
            names.append(L4_NAMES.get(p, f"proto-{p}"))
    # de-dup while preserving order
    seen = set()
    uniq = []
    for n in names:
        if n not in seen:
            seen.add(n)
            uniq.append(n)
    return ", ".join(uniq)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def analyze(path: str):
    """Return a row dict for the file, or None on error."""
    if not os.path.isfile(path):
        print(f"{path}: not a file", file=sys.stderr)
        return None
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
            fh.seek(0)
            if not head:
                raise ValueError("empty file")
            if head == b"\x0a\x0d\x0d\x0a":
                info = read_pcapng(fh)
                fmt = "pcapng"
            else:
                info = read_pcap(fh)
                fmt = "pcap"
    except Exception as exc:
        print(f"{path}: error: {exc}", file=sys.stderr)
        return None

    return {
        "file": os.path.basename(path),
        "format": fmt,
        "first": fmt_ts(info["first"]),
        "last": fmt_ts(info["last"]),
        "count": info["count"],
        "protocols": fmt_protocols(info["protocols"]),
    }


PCAP_EXTS = {".pcap", ".pcapng", ".cap"}


def gather_pcaps(paths):
    """Yield pcap files, recursing into directories."""
    for entry in paths:
        if os.path.isdir(entry):
            for root, _dirs, files in os.walk(entry):
                for name in sorted(files):
                    ext = os.path.splitext(name)[1].lower()
                    if ext in PCAP_EXTS or ext.startswith(".pcap"):
                        yield os.path.join(root, name)
        elif os.path.isfile(entry):
            yield entry
        else:
            print(f"{entry}: not found", file=sys.stderr)


def print_table(rows):
    headers = ("PCAP File", "Format", "First Packet", "Last Packet",
               "Aantal Packets", "L4 Protocols")
    keys = ("file", "format", "first", "last", "count", "protocols")
    if not rows:
        return
    str_rows = [tuple(str(r[k]) for k in keys) for r in rows]
    widths = [len(h) for h in headers]
    for row in str_rows:
        for i, cell in enumerate(row):
            if len(cell) > widths[i]:
                widths[i] = len(cell)

    def fmt_row(cells):
        return " | ".join(c.ljust(widths[i]) for i, c in enumerate(cells))

    sep = "-+-".join("-" * w for w in widths)
    print(fmt_row(headers))
    print(sep)
    for row in str_rows:
        print(fmt_row(row))


def main(argv):
    p = argparse.ArgumentParser(
        description="Summarize pcap/pcapng files. Directories are scanned recursively.",
    )
    p.add_argument("files", nargs="+", help="pcap/pcapng files or directories")
    args = p.parse_args(argv)
    rows = []
    rc = 0
    for path in gather_pcaps(args.files):
        row = analyze(path)
        if row is None:
            rc = 1
            continue
        rows.append(row)
    print_table(rows)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
