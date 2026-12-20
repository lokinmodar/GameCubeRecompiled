"""Compare two native inventories to the same Ghidra and DTK references."""

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

SYMBOL = re.compile(r"^\s*(.+?)\s*=\s*[^:\s]+:(0x[0-9a-f]+);\s*//\s*(.*)$", re.I)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_tsv(path):
    result = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        for row in reader:
            address = int(row["entry"], 16)
            spans = row.get("body_ranges")
            if spans:
                ranges = tuple(tuple(int(n, 16) for n in r.split("-")) for r in spans.split(";"))
            else:
                ranges = ((address, address + int(row.get("span_bytes") or row["body_bytes"])),)
            if address in result or any(a >= b for a, b in ranges):
                raise ValueError(f"{path}: duplicate entry or invalid range at {address:#x}")
            if (tuple(sorted(ranges)) != ranges or
                    any(b > c for (_, b), (c, _) in zip(ranges, ranges[1:])) or
                    not any(a <= address < b for a, b in ranges)):
                raise ValueError(f"{path}: inconsistent body at {address:#x}")
            if row.get("body_bytes") and sum(b - a for a, b in ranges) != int(row["body_bytes"]):
                raise ValueError(f"{path}: size disagrees with body ranges at {address:#x}")
            result[address] = ranges
    return result


def read_symbols(path):
    result, names = {}, {}
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            if not re.search(r"\btype:function\b", line):
                continue
            match = SYMBOL.match(line)
            if not match:
                raise ValueError(f"{path}: invalid function symbol: {line.rstrip()}")
            name, address_text, attrs = match.groups()
            address = int(address_text, 16)
            size_match = re.search(r"\bsize:(0x[0-9a-f]+)\b", attrs, re.I)
            if not size_match or not int(size_match[1], 16) or address in result:
                raise ValueError(f"{path}: missing size or duplicate function at {address:#x}")
            result[address] = ((address, address + int(size_match[1], 16)),)
            names[address] = name
    return result, names


def fmt_ranges(ranges):
    return ";".join(f"0x{start:08X}-0x{end:08X}" for start, end in ranges)


def fmt_address(address):
    return f"0x{address:08X}"


def write_rows(path, header, rows):
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)


def compare(args):
    if digest(args.dol) != args.sha256.lower():
        raise ValueError("DOL SHA-256 does not match the requested build")
    before, after, ghidra = map(read_tsv, (args.before, args.after, args.ghidra))
    pso, names = read_symbols(args.symbols)
    if not all((before, after, ghidra, pso)):
        raise ValueError("all four inventories must contain at least one function")
    agreed = ghidra.keys() & pso.keys()
    exact = {address for address in agreed if ghidra[address] == pso[address]}
    lost = (before.keys() & agreed) - after.keys()
    recovered = (after.keys() & agreed) - before.keys()
    regressed = {a for a in exact if before.get(a) == pso[a] and after.get(a) != pso[a]}
    fixed = {a for a in exact if before.get(a) != pso[a] and after.get(a) == pso[a]}

    def stats(native):
        patterns = Counter(
            "".join("1" if a in source else "0" for source in (native, ghidra, pso))
            for a in native.keys() | ghidra.keys() | pso.keys()
        )
        return {
            "native_entries": len(native), "presence_native_ghidra_symbols": dict(sorted(patterns.items())),
            "exact_consensus_bodies": sum(native.get(a) == pso[a] for a in exact),
            "consensus_bodies_different": sum(a in native and native[a] != pso[a] for a in exact),
            "consensus_bodies_missing": len(exact - native.keys()),
        }

    def export_row(a):
        return (fmt_address(a), names.get(a, ""),
                *(fmt_ranges(source.get(a, ())) for source in (before, after, ghidra, pso)))

    header = ("address", "symbol_name", "native_before", "native_after", "ghidra", "symbols")
    addresses = before.keys() | after.keys() | ghidra.keys() | pso.keys()
    checks = {}
    for item in args.expect:
        label, size_text = item.split(":")
        address, size = int(label, 0), int(size_text, 0)
        checks[label] = after.get(address) == ((address, address + size),)
    for label in args.absent:
        checks[label] = int(label, 0) not in after
    report = {
        "sha256": {name: digest(getattr(args, name)) for name in ("dol", "before", "after", "ghidra", "symbols")},
        "ghidra_entries": len(ghidra), "symbol_entries": len(pso),
        "references_agree_on_entry": len(agreed), "references_agree_on_body": len(exact),
        "before": stats(before), "after": stats(after),
        "lost_shared_entries": len(lost),
        "new_shared_entries": [fmt_address(a) for a in sorted(recovered)],
        "regressed_consensus_bodies": [fmt_address(a) for a in sorted(regressed)],
        "fixed_consensus_bodies": [fmt_address(a) for a in sorted(fixed)],
        "expected_cases": checks,
    }
    args.out.mkdir(exist_ok=True)
    if any(args.out.iterdir()):
        raise ValueError(f"output directory must be empty: {args.out}")
    write_rows(args.out / "functions.csv", header, map(export_row, sorted(addresses)))
    write_rows(args.out / "lost-shared.csv", header, map(export_row, sorted(lost)))
    (args.out / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if all(checks.values()) and not (args.preserve and (lost or regressed)) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("dol", "before", "after", "ghidra", "symbols", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--expect", action="append", default=[], metavar="ADDRESS:BYTES")
    parser.add_argument("--absent", action="append", default=[], metavar="ADDRESS")
    parser.add_argument("--preserve", action="store_true",
                        help="fail on a lost shared entry or regressed consensus body")
    args = parser.parse_args()
    try:
        return compare(args)
    except (ValueError, OSError, KeyError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
