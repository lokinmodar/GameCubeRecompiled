"""Inspect already-located PSO offline and stage catalogue metadata in a DOL."""

import argparse
import json
import struct
from pathlib import Path

from compare_dols import Dol


OFFLINE_ENTRY = struct.Struct(">iiii hh II")
STAGE_ENTRY = struct.Struct(">iiiI")


def bytes_at(dol, address, size):
    sections = [section for section in dol.sections.values()
                if section.name.startswith("data") and section.address <= address
                and address + size <= section.address + section.size]
    if len(sections) != 1:
        raise ValueError(f"{dol.path}: {address:#x}+{size:#x} needs one data section")
    section = sections[0]
    offset = section.offset + address - section.address
    return dol.data[offset:offset + size]


def filename_at(dol, address):
    if not address:
        return None
    for length in range(32):
        byte = bytes_at(dol, address + length, 1)
        if byte == b"\0":
            return bytes_at(dol, address, length).decode("ascii") if length else ""
    raise ValueError(f"{dol.path}: unterminated catalogue filename at {address:#x}")


def offline_catalogue(dol, address):
    rows = []
    for index in range(128):
        entry = OFFLINE_ENTRY.unpack(bytes_at(dol, address + index * OFFLINE_ENTRY.size, OFFLINE_ENTRY.size))
        number, title, _, _, _, _, flags, filename = entry
        if title == -1:
            return {"address": hex(address), "kind": "offline", "rows": rows}
        rows.append({"number": number, "title_text": title, "download": bool(flags & 1),
                     "filename": filename_at(dol, filename)})
    raise ValueError(f"{dol.path}: no offline catalogue terminator within 128 entries at {address:#x}")


def stage_selector(value):
    try:
        address, count = (int(part, 0) for part in value.split(":"))
        if address < 0 or not 1 <= count <= 64:
            raise ValueError()
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected ADDRESS:COUNT with count between 1 and 64") from error
    return address, count


def stage_catalogue(dol, address, count):
    block = bytes_at(dol, address, count * STAGE_ENTRY.size)
    rows = [{"title_text": title, "filename": filename_at(dol, filename)}
            for title, _, _, filename in STAGE_ENTRY.iter_unpack(block)]
    return {"address": hex(address), "kind": "stages", "rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dol", type=Path)
    parser.add_argument("--offline", action="append", type=lambda value: int(value, 0), default=[],
                        metavar="ADDRESS")
    parser.add_argument("--stages", action="append", type=stage_selector, default=[],
                        metavar="ADDRESS:COUNT")
    args = parser.parse_args()
    if not args.offline and not args.stages:
        parser.error("select at least one catalogue with --offline or --stages")
    try:
        dol = Dol(args.dol)
        tables = [offline_catalogue(dol, address) for address in args.offline]
        tables.extend(stage_catalogue(dol, address, count) for address, count in args.stages)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(json.dumps({"dol": dol.summary(), "tables": tables}, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
