"""Rebuild the naming progress map from names.tsv and progress/functions.gz.

    python scripts/progress.py

Writes progress/progress.json and progress/progress.svg, and refreshes the progress section of
README.md (between the progress:start and progress:end markers). Needs only the standard library.

Every function of the executable is one cell: green when names.tsv names its start RVA, grey
otherwise. Cells are grouped into regions of the .text section in address order; the linker keeps
code from one source file together, so a region roughly matches one area of the game. A region is
labelled with the class prefix most common among its named functions.
"""

import base64
import gzip
import json
import re
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from names_tsv import read_names  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FUNCTIONS = ROOT / "progress" / "functions.gz"
OUT_JSON = ROOT / "progress" / "progress.json"
OUT_SVG = ROOT / "progress" / "progress.svg"
README = ROOT / "README.md"

REGIONS = 120
WIDTH, MAP_TOP, MAP_HEIGHT = 1600, 64, 1000
NAMED, UNNAMED, BACKGROUND = (0x3F, 0xA3, 0x4D), (0x4A, 0x50, 0x5E), (0x0D, 0x11, 0x17)


def read_functions():
    with gzip.open(FUNCTIONS, "rt") as source:
        lines = source.read().splitlines()
    meta = dict(re.findall(r"(\w+)=(\S+)", " ".join(line for line in lines if line.startswith("#"))))
    starts, rva = [], 0
    for line in lines:
        if line and not line.startswith("#"):
            rva += int(line, 16)
            starts.append(rva)
    text_start, text_end = (int(part, 16) for part in meta["text"].split("-"))
    return starts, text_start, text_end, meta


# Prefixes of generic helpers (call_virtual_20, get_dword_at_48, ...) say nothing about the area.
HELPERS = {"call", "get", "set", "return", "store", "load", "zero", "test", "add", "sub", "is", "copy",
           "init", "free", "alloc", "mem", "thunk", "j", "nullsub", "noop", "jump", "tail"}


def prefix(name):
    match = re.match(r"([A-Za-z][A-Za-z0-9]*?)_", name)
    return match[1] if match and match[1] not in HELPERS else None


def squarify(sizes, x, y, w, h):
    """Squarified treemap (Bruls et al.); sizes sorted descending, returns rectangles in order."""
    total = sum(sizes)
    scaled = [s * w * h / total for s in sizes]
    rects, i = [], 0
    while i < len(scaled):
        short = min(w, h)
        row, best = [scaled[i]], None
        j = i + 1

        def worst(r):
            s = sum(r)
            return max(max(r) * short * short / (s * s), s * s / (short * short * min(r)))

        best = worst(row)
        while j < len(scaled) and worst(row + [scaled[j]]) <= best:
            row.append(scaled[j])
            best = worst(row)
            j += 1
        s = sum(row)
        if w >= h:
            col_w, cy = s / h, y
            for a in row:
                rects.append((x, cy, col_w, a / col_w))
                cy += a / col_w
            x, w = x + col_w, w - col_w
        else:
            row_h, cx = s / w, x
            for a in row:
                rects.append((cx, y, a / row_h, row_h))
                cx += a / row_h
            y, h = y + row_h, h - row_h
        i = j
    return rects


def png(width, height, pixels):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    stride = width * 3
    raw = b"".join(b"\0" + bytes(pixels[r * stride:(r + 1) * stride]) for r in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def main():
    names = read_names(ROOT / "names.tsv")
    starts, text_start, text_end, meta = read_functions()
    indexed = set(starts)
    # Named code addresses the index missed (leaf functions without padding) count as functions too.
    extra = [rva for rva in names if text_start <= rva < text_end and rva not in indexed]
    functions = sorted(indexed.union(extra))
    named = [rva in names for rva in functions]
    total, done = len(functions), sum(named)
    data_names = sum(1 for rva in names if not text_start <= rva < text_end)

    size = -(-total // REGIONS)
    regions = []
    for index in range(0, total, size):
        chunk = functions[index:index + size]
        flags = named[index:index + size]
        prefixes = Counter(p for rva, f in zip(chunk, flags) if f and (p := prefix(names[rva])))
        top = [p for p, n in prefixes.most_common(2) if n >= 3]
        regions.append({
            "start": f"{chunk[0]:#x}", "end": f"{chunk[-1]:#x}", "functions": len(chunk),
            "named": sum(flags), "label": " / ".join(top) or f"{chunk[0]:#x}", "flags": flags,
        })

    classes = Counter(p for rva in functions if rva in names and (p := prefix(names[rva])))

    # Map: regions in address order, laid out left to right; the area of a region is its function count.
    height = MAP_TOP + MAP_HEIGHT
    pixels = bytearray(bytes(BACKGROUND) * (WIDTH * height))
    labels = []
    rects = squarify([r["functions"] for r in regions], 0, MAP_TOP, WIDTH, MAP_HEIGHT)
    for region, (rx, ry, rw, rh) in zip(regions, rects):
        x0, y0 = round(rx) + 1, round(ry) + 1
        x1, y1 = round(rx + rw) - 1, round(ry + rh) - 1
        w, h, count = x1 - x0, y1 - y0, region["functions"]
        # Fill the whole tile: cells keep the tile's aspect ratio and may be fractional pixels wide.
        columns = max(1, min(w, round((count * w / h) ** 0.5)))
        rows = -(-count // columns)
        while rows > h and columns < w:
            columns += 1
            rows = -(-count // columns)
        cell_w, cell_h = w / columns, h / rows
        gap = 1 if min(cell_w, cell_h) >= 4 else 0
        for i, flag in enumerate(region["flags"]):
            c, r = i % columns, i // columns
            cx0, cx1 = x0 + round(c * cell_w), x0 + max(round((c + 1) * cell_w) - gap, round(c * cell_w) + 1)
            cy0, cy1 = y0 + round(r * cell_h), y0 + max(round((r + 1) * cell_h) - gap, round(r * cell_h) + 1)
            colour = bytes(NAMED if flag else UNNAMED) * (cx1 - cx0)
            for row in range(cy0, min(cy1, y1)):
                at = (row * WIDTH + cx0) * 3
                pixels[at:at + len(colour)] = colour
        percent = 100 * region["named"] / count
        if w > 70 and h > 18:
            labels.append((x0, y0, w, region["label"], f" {percent:.1f}%"))
        del region["flags"]

    image = base64.b64encode(png(WIDTH, height, pixels)).decode()
    summary = f"Functions named: {100 * done / total:.2f}% ({done}/{total})"
    text = [
        f'<text x="8" y="28" font-size="22" fill="#e6edf3">{escape(summary)}</text>',
        f'<text x="8" y="52" font-size="14" fill="#9da7b3">{data_names} named globals and other data'
        f' · {len(regions)} regions of .text in address order · green = named, grey = not yet</text>',
    ]
    for x, y, w, label, percent in labels:
        room = w // 7 - len(percent)
        label = (label if len(label) <= room else label[: max(room - 1, 3)] + "…") + percent
        text.append(f'<text x="{x + 3}" y="{y + 13}" font-size="12" fill="#ffffff" stroke="#0d1117" '
                    f'stroke-width="3" paint-order="stroke">{escape(label)}</text>')
    OUT_SVG.write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
        f'viewBox="0 0 {WIDTH} {height}" font-family="Segoe UI, Helvetica, Arial, sans-serif">\n'
        f'<image width="{WIDTH}" height="{height}" style="image-rendering:pixelated" '
        f'href="data:image/png;base64,{image}"/>\n' + "\n".join(text) + "\n</svg>\n", encoding="utf-8", newline="\n")

    OUT_JSON.write_text(json.dumps({
        "executable": {k: meta[k] for k in ("timestamp", "size", "sha256") if k in meta},
        "functions": total, "named": done, "percent": round(100 * done / total, 3),
        "named_data": data_names, "classes": dict(classes.most_common(15)), "regions": regions,
    }, indent=1) + "\n", encoding="utf-8", newline="\n")

    table = "\n".join(f"| `{name}` | {count} |" for name, count in classes.most_common(15))
    section = (
        "<!-- progress:start (generated by scripts/progress.py, do not edit) -->\n"
        "## Progress\n\n"
        f"**{done} / {total} functions named ({100 * done / total:.2f}%)**, plus {data_names} named globals.\n\n"
        "![Naming progress: one cell per function, green when named](progress/progress.svg)\n\n"
        f"<details><summary>Most named classes</summary>\n\n| Class | Functions |\n| --- | --- |\n{table}\n\n</details>\n"
        "<!-- progress:end -->\n"
    )
    readme = README.read_text(encoding="utf-8")
    pattern = re.compile(r"<!-- progress:start.*?<!-- progress:end -->\n", re.S)
    readme = pattern.sub(lambda _: section, readme) if pattern.search(readme) else section + "\n" + readme
    README.write_text(readme, encoding="utf-8", newline="\n")
    print(f"{summary}; {data_names} data names; map {OUT_SVG.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
