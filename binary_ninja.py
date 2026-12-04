"""Run from Binary Ninja's File > Run Script menu with a binary open."""

from pathlib import Path
from tempfile import NamedTemporaryFile

from binaryninja.enums import SymbolType


def export_binary_ninja_names(view):
    if view is None:
        raise RuntimeError("Open a binary view before exporting names.")

    output = Path(__file__).resolve().with_name("names.tsv")
    base = view.image_base
    symbol_types = {
        SymbolType.FunctionSymbol,
        SymbolType.LibraryFunctionSymbol,
        SymbolType.ImportedFunctionSymbol,
        SymbolType.DataSymbol,
        SymbolType.ImportedDataSymbol,
        SymbolType.ImportAddressSymbol,
    }
    candidates = {}
    for symbol in view.get_symbols():
        if symbol.type in symbol_types and symbol.raw_name:
            candidates.setdefault(symbol.address, set()).add(symbol.raw_name)
    # Include functions with synthetic names that are absent from the symbol table.
    for function in view.functions:
        name = function.symbol.raw_name
        if name:
            candidates.setdefault(function.start, set()).add(name)

    count = 0
    temp_path = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                dir=output.parent, delete=False) as tsv:
            temp_path = Path(tsv.name)
            tsv.write("address\tname\n")
            for address, names in sorted(candidates.items()):
                if address < base or view.get_segment_at(address) is None:
                    continue
                primary = view.get_symbol_at(address) if len(names) > 1 else None
                name = primary.raw_name if primary and primary.raw_name in names else min(names)
                name = (name.replace("\\", "\\\\").replace("\t", "\\t")
                        .replace("\r", "\\r").replace("\n", "\\n"))
                tsv.write(f"0x{address - base:016x}\t{name}\n")
                count += 1
        temp_path.replace(output)
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()

    print(f"Exported {count} names to {output} (image base 0x{base:x})")


if __name__ == "__main__":
    export_binary_ninja_names(globals().get("bv"))
