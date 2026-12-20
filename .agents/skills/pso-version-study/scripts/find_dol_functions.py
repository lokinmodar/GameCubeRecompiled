"""Rank same-size contiguous GameCube DOL functions from a Ghidra TSV export."""

import argparse
import csv
import json
from pathlib import Path

from compare_dols import Dol, compare_range


def parse_anchor(value):
    try:
        address, size = (int(part, 0) for part in value.split(":"))
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected ADDRESS:SIZE in decimal or 0x hex") from error
    return address, size


def load_functions(path, candidate):
    text_sections = [section for section in candidate.sections.values() if section.name.startswith("text")]
    with path.open(encoding="utf-8-sig", newline="") as file:
        rows = csv.DictReader(file, delimiter="\t")
        required = {"entry", "body_bytes", "body_ranges"}
        if not required.issubset(rows.fieldnames or ()):
            raise ValueError(f"{path}: expected entry, body_bytes, and body_ranges columns")
        for row in rows:
            entry = int(row["entry"], 16)
            size = int(row["body_bytes"])
            # The export uses half-open ranges. Only compare complete contiguous bodies.
            ranges = row["body_ranges"].split("-")
            if len(ranges) != 2 or (int(ranges[0], 16), int(ranges[1], 16)) != (entry, entry + size):
                continue
            if any(section.address <= entry and entry + size <= section.address + section.size
                   for section in text_sections):
                yield entry, size


def rank_candidates(reference, candidate, functions, address, size):
    reference.text_words(address, size)
    matches = [
        compare_range(candidate, reference, entry, address, size)
        for entry, body_size in functions
        if body_size == size
    ]
    matches.sort(key=lambda match: match["word_counts"]["other"])
    return matches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("functions_tsv", type=Path, help="Ghidra export of candidate functions")
    parser.add_argument("--anchor", type=parse_anchor, action="append", required=True, metavar="ADDRESS:SIZE")
    parser.add_argument("--limit", type=int, default=5, help="number of results before including ties")
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("--limit must be positive")
    try:
        reference, candidate = Dol(args.reference), Dol(args.candidate)
        functions = sorted(set(load_functions(args.functions_tsv, candidate)))
        results = []
        for address, size in args.anchor:
            matches = rank_candidates(reference, candidate, functions, address, size)
            if len(matches) > args.limit:
                cutoff = matches[args.limit - 1]["word_counts"]["other"]
                matches = [match for match in matches if match["word_counts"]["other"] <= cutoff]
            results.append({"reference_address": hex(address), "size": size, "candidates": matches})
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
