"""Report DOL section metadata and compare explicit PowerPC text ranges."""

import argparse
import hashlib
import json
import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Section:
    name: str
    offset: int
    address: int
    size: int


class Dol:
    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        if len(self.data) < 0x100:
            raise ValueError(f"{path}: incomplete DOL header")
        words = struct.unpack_from(">57I", self.data)
        self.entry = words[56]
        self.bss = {"address": hex(words[54]), "size": words[55]}
        self.sections = {}
        for index, (offset, address, size) in enumerate(zip(words[:18], words[18:36], words[36:54])):
            if not size:
                continue
            name = f"text[{index}]" if index < 7 else f"data[{index - 7}]"
            if offset < 0x100 or offset + size > len(self.data) or address + size > 2**32:
                raise ValueError(f"{path}: invalid bounds for {name}")
            self.sections[name] = Section(name, offset, address, size)
        if not any(section.name.startswith("text") and
                   section.address <= self.entry < section.address + section.size
                   for section in self.sections.values()):
            raise ValueError(f"{path}: entry point outside executable sections")

    def summary(self):
        return {"path": str(self.path), "sha256": hashlib.sha256(self.data).hexdigest(),
                "size": len(self.data), "entry": hex(self.entry), "bss": self.bss}

    def section_summary(self, name):
        section = self.sections.get(name)
        if section is None:
            return None
        block = self.data[section.offset:section.offset + section.size]
        return {"address": hex(section.address), "offset": hex(section.offset),
                "size": section.size, "sha256": hashlib.sha256(block).hexdigest()}

    def text_words(self, address, length):
        if address < 0 or address % 4 or length <= 0 or length % 4:
            raise ValueError("PowerPC text addresses and positive lengths must be 4-byte aligned")
        regions = [section for section in self.sections.values()
                   if section.name.startswith("text") and section.address <= address
                   and address + length <= section.address + section.size]
        if len(regions) != 1:
            raise ValueError(f"{self.path}: range {address:#x}+{length:#x} needs one text section")
        section = regions[0]
        offset = section.offset + address - section.address
        return struct.unpack_from(f">{length // 4}I", self.data, offset)


def parse_range(value):
    try:
        left, right, length = (int(field, 0) for field in value.split(":"))
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected LEFT:RIGHT:LENGTH in decimal or 0x hex") from error
    return left, right, length


def compare_range(left, right, left_address, right_address, length):
    counts = {"identical": 0, "relative_branch_displacement": 0, "other": 0}
    for before, after in zip(left.text_words(left_address, length),
                             right.text_words(right_address, length)):
        if before == after:
            counts["identical"] += 1
        # Opcode 18 with AA=0. Ignore only LI; the opcode, AA and LK remain significant.
        elif before & 0xFC000002 == 0x48000000 and (before ^ after) & 0xFC000003 == 0:
            counts["relative_branch_displacement"] += 1
        else:
            counts["other"] += 1
    return {"left_address": hex(left_address), "right_address": hex(right_address),
            "length": length, "word_counts": counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    parser.add_argument("--range", dest="ranges", type=parse_range, action="append", default=[],
                        metavar="LEFT:RIGHT:LENGTH")
    args = parser.parse_args()
    try:
        left, right = Dol(args.left), Dol(args.right)
        sections = []
        for name in dict.fromkeys([*left.sections, *right.sections]):
            first, second = left.section_summary(name), right.section_summary(name)
            equal = first["sha256"] == second["sha256"] if first is not None and second is not None else None
            sections.append({"slot": name, "left": first, "right": second, "same_bytes": equal})
        ranges = [compare_range(left, right, *entry) for entry in args.ranges]
        result = {"left": left.summary(), "right": right.summary(),
                  "sections": sections, "compared_ranges": ranges}
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(json.dumps(result, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
