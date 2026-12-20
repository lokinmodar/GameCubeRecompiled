import argparse
import hashlib
import struct
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("iso", type=Path)
parser.add_argument("dol", type=Path)
args = parser.parse_args()
with args.iso.open("rb") as disc:
    header = disc.read(0x440)
    disc_id, revision = header[:6].decode("ascii"), header[7]
    fst_off, fst_size = struct.unpack_from(">II", header, 0x424)
    disc.seek(fst_off)
    fst = disc.read(fst_size)
    count = struct.unpack_from(">I", fst, 8)[0]
    matches = []
    for i in range(1, count):
        name_word, off, size = struct.unpack_from(">III", fst, i * 12)
        if name_word >> 24:
            continue
        name_pos = count * 12 + (name_word & 0xffffff)
        name = fst[name_pos:fst.index(b"\0", name_pos)].decode("ascii", "replace")
        if name.casefold() == "psov3.dol":
            disc.seek(off)
            matches.append((size, hashlib.sha256(disc.read(size)).hexdigest()))
    expected = hashlib.sha256(args.dol.read_bytes()).hexdigest()
print(f"{disc_id} revision {revision}, FST {count} entries, PsoV3.dol matches: {matches}")
assert any(sha == expected for _, sha in matches), expected
