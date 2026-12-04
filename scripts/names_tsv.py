"""Read and validate the shared symbol list before an import."""

import re


def read_names(path):
    escapes = {"\\": "\\", "t": "\t", "r": "\r", "n": "\n"}
    names = {}
    with path.open(encoding="utf-8-sig") as tsv:
        if tsv.readline().rstrip("\n") != "rva\tname":
            raise ValueError(f"{path}: expected an rva/name TSV header")
        for line_number, line in enumerate(tsv, start=2):
            fields = line.rstrip("\n").split("\t")
            location = f"{path}:{line_number}"
            if len(fields) != 2 or not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", fields[0]):
                raise ValueError(f"{location}: expected a hexadecimal RVA and one name")
            rva = int(fields[0], 16)
            if rva in names:
                raise ValueError(f"{location}: duplicate RVA {fields[0]}")
            if not fields[1] or "\0" in fields[1]:
                raise ValueError(f"{location}: expected a nonempty name without NUL bytes")

            def unescape(match):
                char = match[1]
                if char not in escapes:
                    raise ValueError(f"{location}: invalid name escape {match[0]!r}")
                return escapes[char]

            names[rva] = re.sub(r"\\(.|$)", unescape, fields[1])
    return names
