"""Classify internal native body gaps using a Ghidra flow export."""

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


def ranges(value):
    return [tuple(int(n, 16) for n in part.split("-"))
            for part in value.split(";") if part]


def contains(spans, address):
    return any(start <= address < end for start, end in spans)


def address(value):
    return f"0x{value:08X}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("comparison", type=Path, help="functions.csv from compare.py")
    parser.add_argument("--flows", type=Path, help="TSV from ExportGapEvidence.java")
    parser.add_argument("--out", type=Path, required=True, help="new entries.txt or gaps.csv")
    args = parser.parse_args()

    bodies = {}
    with args.comparison.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            native = ranges(row["native_after"])
            reference = ranges(row["ghidra"])
            if (len(native) > 1 and len(reference) == 1 and
                    reference == ranges(row["symbols"]) and
                    (native[0][0], native[-1][1]) == reference[0]):
                bodies[int(row["address"], 16)] = (native, row["symbol_name"])

    if args.flows is None:
        with args.out.open("x", encoding="utf-8") as out:
            for entry in sorted(bodies):
                out.write(f"{entry:08x}\n")
        return

    instructions = defaultdict(set)
    refs = defaultdict(set)
    with args.flows.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            entry = int(row["entry"], 16)
            if row["kind"] != "insn" or entry not in bodies:
                continue
            origin = int(row["address"], 16)
            instructions[entry].add(origin)
            if row["ref_kind"].endswith("_JUMP"):
                refs[entry].add((origin, int(row["target"], 16), row["ref_kind"]))
            if row["falls_through"]:
                refs[entry].add((origin, int(row["falls_through"], 16), "FALL_THROUGH"))

    counts = Counter(functions=len(bodies))
    with args.out.open("x", encoding="utf-8", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["entry", "symbol", "start", "end", "words", "listed_instructions",
                         "statically_reached_words", "computed_from_native", "other_external_flows"])
        for entry, (native, name) in bodies.items():
            successors = defaultdict(set)
            for origin, target, _ in refs[entry]:
                if target in instructions[entry]:
                    successors[origin].add(target)
            reached = {pc for pc in instructions[entry] if contains(native, pc)}
            pending = list(reached)
            while pending:
                for target in successors[pending.pop()] - reached:
                    reached.add(target)
                    pending.append(target)
            for (_, start), (end, _) in zip(native, native[1:]):
                listed = sum(pc in instructions[entry] for pc in range(start, end, 4))
                static = sum(pc in reached for pc in range(start, end, 4))
                words = (end - start) // 4
                computed, other = [], []
                for origin, target, kind in sorted(refs[entry]):
                    if start <= target < end and not start <= origin < end:
                        edge = f"{address(origin)}->{address(target)}[{kind}]"
                        if kind == "COMPUTED_JUMP" and contains(native, origin):
                            computed.append(edge)
                        else:
                            other.append(edge)
                counts.update(gaps=1, words=words, listed_instructions=listed,
                              statically_reached_words=static,
                              statically_reached_gaps=bool(static),
                              gaps_with_computed_from_native=bool(computed),
                              gaps_with_other_external_flows=bool(other),
                              gaps_without_incoming_flow=not (computed or other))
                writer.writerow([address(entry), name, address(start), address(end), words, listed,
                                 static, ";".join(computed), ";".join(other)])
    print(json.dumps(dict(counts), indent=2))


if __name__ == "__main__":
    main()
