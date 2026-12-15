#!/usr/bin/env python3
"""Regenerate crates/core/src/devices/oui.bin from the IEEE MA-L registry.

Usage: scripts/gen-oui.py [oui.csv]
Source: https://standards-oui.ieee.org/oui/oui.csv (fetched 2026-12-15).
Format: "OUI1", u32le count, count * u32le offsets, then records of
3-byte OUI + u8 length + UTF-8 organization name, sorted by OUI.
"""
import csv
import struct
import sys

SRC = sys.argv[1] if len(sys.argv) > 1 else "oui.csv"
OUT = "crates/core/src/devices/oui.bin"


def main() -> None:
    uniq: dict[str, str] = {}
    with open(SRC, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            oui = row.get("Assignment", "").strip().upper()
            name = row.get("Organization Name", "").strip().replace("\n", " ").replace("\r", " ")
            if len(oui) != 6 or any(c not in "0123456789ABCDEF" for c in oui) or not name:
                continue
            uniq.setdefault(oui, name)
    items = sorted(uniq.items())
    count = len(items)
    offsets, data = [], bytearray()
    for oui, name in items:
        encoded = name.encode("utf-8")
        if len(encoded) > 255:
            raise SystemExit(f"name too long for {oui}")
        offsets.append(8 + count * 4 + len(data))
        data += bytes.fromhex(oui) + bytes([len(encoded)]) + encoded
    blob = b"OUI1" + struct.pack("<I", count)
    blob += b"".join(struct.pack("<I", offset) for offset in offsets)
    blob += bytes(data)
    with open(OUT, "wb") as handle:
        handle.write(blob)
    print(f"wrote {OUT}: {count} entries, {len(blob)} bytes")


if __name__ == "__main__":
    main()
