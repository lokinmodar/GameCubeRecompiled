"""Compare pinned file sizes and hashes against a revision in a local disc inventory."""

import argparse
from collections import Counter
import hashlib
import json
import struct
from pathlib import Path


def read_inventory(stream, header, iso_length):
    fst_offset, fst_size = struct.unpack_from(">2I", header, 0x424)
    if not 12 <= fst_size <= 32 * 1024 * 1024 or fst_offset + fst_size > iso_length:
        raise ValueError("Invalid or unsupported GameCube file system table size")
    stream.seek(fst_offset)
    table = stream.read(fst_size)
    if len(table) != fst_size:
        raise ValueError("Truncated GameCube file system table")
    root, parent, count = struct.unpack_from(">3I", table)
    name_table = count * 12
    if root != 0x01000000 or parent != 0 or not 12 <= name_table <= fst_size:
        raise ValueError("Invalid GameCube file system table root")

    folders = [(0, count, "files")]
    entries = {}
    for index in range(1, count):
        while index == folders[-1][1]:
            folders.pop()
        parent, subtree_end, folder = folders[-1]
        flags, offset, size = struct.unpack_from(">3I", table, index * 12)
        kind = flags >> 24
        name_start = name_table + (flags & 0xFFFFFF)
        name_end = table.find(b"\0", name_start)
        if name_end <= name_start:
            raise ValueError(f"Invalid filename in file system table entry {index}")
        name = table[name_start:name_end].decode("shift_jis", errors="backslashreplace")
        if "/" in name or name in (".", ".."):
            raise ValueError(f"Invalid path component in file system table entry {index}")
        path = f"{folder}/{name}"
        if kind == 1 and offset == parent and index < size <= subtree_end:
            folders.append((index, size, path))
        elif kind == 0 and offset + size <= iso_length and path not in entries:
            entries[path] = (offset, size)
        else:
            raise ValueError(f"Invalid or repeated file system table entry {path}")
    return entries


def range_sha1(stream, offset, size, iso_length):
    if offset < 0 or size < 0 or offset + size > iso_length:
        raise ValueError(f"Invalid ISO byte range {offset:#x}+{size:#x}")
    stream.seek(offset)
    digest = hashlib.sha1()
    for length in range(0, size, 1024 * 1024):
        amount = min(size - length, 1024 * 1024)
        block = stream.read(amount)
        if len(block) != amount:
            raise ValueError(f"Unexpected end of ISO at {offset + length:#x}")
        digest.update(block)
    return digest.hexdigest()


def compare(manifest, iso_path, expected_id, expected_revision):
    initial = iso_path.stat()
    iso_length = initial.st_size
    totals = Counter()
    formats = {}
    differences = []
    seen = set()
    with iso_path.open("rb") as stream:
        header = stream.read(0x440)
        if (len(header) != 0x440 or header[:6] != expected_id.encode("ascii")
                or header[7] != expected_revision or header[28:32] != bytes.fromhex("c2339f3d")):
            raise ValueError(f"{iso_path}: header does not identify {expected_id} revision {expected_revision}")
        inventory = read_inventory(stream, header, iso_length)
        iso_sha1 = range_sha1(stream, 0, iso_length, iso_length)
        for item in manifest["files"]:
            path = item["path"]
            if path in seen:
                raise ValueError(f"Pinned manifest repeats {path}")
            seen.add(path)
            file_size, sha1 = None, None
            status = "missing"
            if path in inventory:
                offset, file_size = inventory[path]
                sha1 = range_sha1(stream, offset, file_size, iso_length)
                status = "identical" if file_size == item["size"] and sha1 == item["sha1"] else "different"
            totals[status] += 1
            formats.setdefault(item["format"], Counter())[status] += 1
            if status != "identical":
                differences.append({"path": path, "format": item["format"], "status": status,
                                    "baseline_size": item["size"], "candidate_size": file_size,
                                    "baseline_sha1": item["sha1"], "candidate_sha1": sha1})
    final = iso_path.stat()
    if (final.st_size, final.st_mtime_ns, final.st_ino) != (iso_length, initial.st_mtime_ns, initial.st_ino):
        raise ValueError(f"{iso_path}: ISO changed during the read")
    if iso_sha1 == manifest["disc_sha1"] and differences:
        raise ValueError("The baseline ISO hash matches but the inventory disagrees with the manifest")
    return {"disc_id": expected_id, "revision": expected_revision, "iso_sha1": iso_sha1,
            "baseline_iso_sha1": manifest["disc_sha1"], "counts": totals,
            "by_format": formats, "differences": differences}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("iso", type=Path)
    parser.add_argument("--id", dest="disc_id", required=True)
    parser.add_argument("--revision", type=int, required=True)
    args = parser.parse_args()
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        report = compare(manifest, args.iso, args.disc_id, args.revision)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(json.dumps(report, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
