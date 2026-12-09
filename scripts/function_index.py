"""Build progress/functions.gz, the list of function starts in the game executable.

Run once per game build:  python scripts/function_index.py path/to/game_scarlett_master.exe

The executable itself is never committed. The index holds only function start RVAs, so the
progress map can be rebuilt from names.tsv alone (locally or by CI).

Function starts come from two sources:
- the exception directory (.pdata): every non-leaf function, chained unwind entries skipped;
- gaps between .pdata ranges: leaf functions (no unwind info) begin after int3/nop padding
  on a 16-byte boundary. This misses leaf functions that follow each other without padding;
  progress.py counts such functions once they are named.
"""

import gzip
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "progress" / "functions.gz"
PADDING = (0xCC, 0x90)


def main(exe_path):
    data = Path(exe_path).read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise SystemExit(f"{exe_path}: not a PE file")
    timestamp = struct.unpack_from("<I", data, pe + 8)[0]
    section_count = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    if struct.unpack_from("<H", data, optional)[0] != 0x20B:
        raise SystemExit("expected a PE32+ executable")

    sections = []
    for i in range(section_count):
        name, vsize, va, rsize, raw = struct.unpack_from("<8sIIII", data, optional + optional_size + i * 40)
        sections.append((name.rstrip(b"\0").decode(errors="replace"), va, max(vsize, rsize), raw))

    def offset(rva):
        for _, va, size, raw in sections:
            if va <= rva < va + size:
                return raw + rva - va
        raise ValueError(f"RVA {rva:#x} outside every section")

    text = next((s for s in sections if s[0] == ".text"), None)
    if text is None:
        raise SystemExit("no .text section")
    text_start, text_end = text[1], text[1] + text[2]

    exception_rva, exception_size = struct.unpack_from("<II", data, optional + 112 + 3 * 8)
    table = offset(exception_rva)
    ranges = []
    for i in range(exception_size // 12):
        begin, end, unwind = struct.unpack_from("<III", data, table + i * 12)
        if unwind & 1:  # points at another RUNTIME_FUNCTION: a chained fragment
            continue
        if (data[offset(unwind)] >> 3) & 0x4:  # UNW_FLAG_CHAININFO: part of a parent function
            continue
        ranges.append((begin, end))
    ranges.sort()

    starts = {begin for begin, _ in ranges}
    leaf = 0
    gaps = [(text_start, ranges[0][0])] + [(ranges[i][1], ranges[i + 1][0]) for i in range(len(ranges) - 1)]
    gaps.append((ranges[-1][1], text_end))
    for gap_start, gap_end in gaps:
        rva = gap_start
        while rva < gap_end:
            while rva < gap_end and data[offset(rva)] in PADDING:
                rva += 1
            if rva >= gap_end:
                break
            if rva % 16 == 0 and rva not in starts:
                starts.add(rva)
                leaf += 1
            while rva < gap_end and data[offset(rva)] != 0xCC:
                rva += 1

    ordered = sorted(starts)
    header = (
        f"# function starts for {Path(exe_path).name} timestamp={timestamp:#010x} size={len(data)} "
        f"sha256={hashlib.sha256(data).hexdigest()}\n"
        f"# text={text_start:#x}-{text_end:#x} pdata={len(ranges)} leaf={leaf}\n"
        "# one start per line as the hex delta from the previous start\n"
    )
    lines, previous = [], 0
    for rva in ordered:
        lines.append(f"{rva - previous:x}")
        previous = rva
    OUT.parent.mkdir(exist_ok=True)
    with gzip.GzipFile(OUT, "wb", mtime=0) as out:
        out.write((header + "\n".join(lines) + "\n").encode())
    print(f"{len(ordered)} functions ({len(ranges)} from .pdata, {leaf} leaf) -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
