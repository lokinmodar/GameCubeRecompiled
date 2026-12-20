"""Summarize computed branch references within each exported Ghidra function."""

import argparse
import csv
from collections import defaultdict
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flows", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    counts = defaultdict(lambda: defaultdict(set))
    with args.flows.open(encoding="utf-8-sig", newline="") as source:
        for row in csv.DictReader(source, delimiter="\t"):
            dispatches = counts[int(row["entry"], 16)]
            if row["ref_kind"] == "COMPUTED_JUMP":
                dispatches[int(row["address"], 16)].add(int(row["target"], 16))

    with args.out.open("x", encoding="utf-8", newline="") as destination:
        output = csv.writer(destination)
        output.writerow(["function", "dispatch", "unique_targets"])
        for function, dispatches in sorted(counts.items()):
            if not dispatches:
                output.writerow([f"0x{function:08X}", "", 0])
            for dispatch, targets in sorted(dispatches.items()):
                output.writerow([f"0x{function:08X}", f"0x{dispatch:08X}", len(targets)])


if __name__ == "__main__":
    main()
