from pathlib import Path
import argparse
import csv
import json
from collections import Counter

parser = argparse.ArgumentParser()
parser.add_argument("comparison", type=Path)
parser.add_argument("boundaries", nargs="?", type=Path)
parser.add_argument("--out", required=True, type=Path)
args = parser.parse_args()
def read(path, delimiter=","):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream, delimiter=delimiter))
def words(ranges):
    return {address for part in ranges.split(";") if part
            for lo,hi in [map(lambda n:int(n,16), part.split("-"))]
            for address in range(lo,hi,4)}
def fmt(points):
    return ";".join(f"0x{point:08X}" for point in sorted(points))

all_rows = read(args.comparison)
cohort = [row for row in all_rows if row["ghidra"] and row["symbols"] and row["ghidra"] != row["symbols"]]
if args.boundaries is None:
    addresses = set().union(*(words(row["ghidra"]) ^ words(row["symbols"]) for row in cohort))
    with args.out.open("x", encoding="utf-8") as stream:
        for address in sorted(addresses):
            stream.write(f"{address:08x}\n")
    raise SystemExit(0)
known_starts = {int(row["address"],16): row for row in all_rows}
owners = {int(row["address"],16): row for row in read(args.boundaries,"\t")}
counts, agreement = Counter(), Counter()
with args.out.open("x",encoding="utf-8",newline="") as stream:
    writer=csv.writer(stream)
    writer.writerow(["function","native_agrees_with","category","ghidra_only_words",
                     "symbol_only_words","extra_owner","inbound_from_ghidra_body","other_inbound"])
    for row in cohort:
        pc=int(row["address"],16)
        n, g, s = (words(row[key]) for key in ["native_after","ghidra","symbols"])
        fringes=g^s
        known_owners={int(owners[a]["containing_function"],16) for a in fringes if owners[a]["containing_function"]}
        from_g, external=set(),set()
        for address in fringes:
            for ref in owners[address]["inbound_flow_references"].split(";"):
                if not ref: continue
                source,kind=ref.split(":")
                origin=int(source,16)
                if origin in g-s or origin in fringes: continue
                if origin in g: from_g.add(origin)
                else: external.add(origin)
        if n == s and len(g) == 1 and g < s and from_g and known_owners:
            category="entry_branch_into_other_ghidra_function"
        elif g > s and min(g-s) < pc:
            category="backward_shared_block"
        elif g > s and min(g-s) > max(s) and min(g-s) in known_starts and known_starts[min(g-s)]["symbols"]:
            category="forward_into_other_map_symbol"
        elif g < s and min(s-g)>max(g) and not from_g and not external:
            category="unreferenced_symbol_suffix"
        elif g < s and not from_g and not external:
            category="unreferenced_symbol_internal_words"
        else:
            category="review"
        counts[category]+=1
        agrees = "ghidra" if n==g else "symbols" if n==s else "neither"
        agreement[agrees] += 1
        writer.writerow([row["address"], agrees,
                         category, len(g-s), len(s-g), fmt(known_owners),
                         fmt(from_g), fmt(external)])
print(json.dumps({"functions": sum(counts.values()), "native_agreement": agreement, "categories": counts}, indent=2))
