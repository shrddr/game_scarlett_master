"""Run from Binary Ninja's File > Run Script menu with a binary open."""

import re
from pathlib import Path
from tempfile import NamedTemporaryFile

from binaryninja.enums import SymbolBinding, SymbolType

# Labels Binary Ninja's PE loader puts on headers and directory tables, such as
# __exception_directory_entries(10270) or __import_lookup_table_KERNEL32.
LOADER_STRUCTURE = re.compile(
    r"__(?:coff_header|dos_header|dos_stub|rich_header|te_header|pe(?:32|64)_optional_header"
    r"|section_headers|seh_table|gfids_table|tls_directory|export_directory_table"
    r"|load_configuration_directory_table|resource_directory_table|debug_directory_entries"
    r"|exception_directory_entries|(?:delay_)?import_directory_entries|reloc"
    r"|(?:delay_)?export_name(?:_ptr_table)?|(?:delay_)?import_(?:dll_name|lookup_table|name))"
    r"(?:[_(].*)?"
    r"|__pe_.+_export_(?:address|name_pointer|ordinal)_table|_TLS_Entry_[0-9a-fA-F]+", re.DOTALL)


def is_default_symbol(view, symbol):
    # IDA's placeholder for an unidentified library function, possibly imported from names.tsv.
    if re.fullmatch(r"unknown_libname_[0-9]+", symbol.raw_name):
        return True
    if not symbol.auto:
        return False
    if LOADER_STRUCTURE.fullmatch(symbol.raw_name):
        return True
    # RTTI analysis labels such as std::exception::`vftable' or X `RTTI Type Descriptor'.
    # Every tool recreates them, and Binary Ninja's spelling differs from the mangled names.
    if re.search(r"`(?:vftable|vbtable|RTTI [A-Za-z ]+)", symbol.raw_name):
        return True
    # Some automatically generated placeholders appear in the symbol table.
    # Thunks are named j_<target>, so their hex is the target's address.
    placeholder = re.fullmatch(r"(j_)*(?:sub|data|loc|label|jump_table|lookup_table)_([0-9a-fA-F]+)",
                               symbol.raw_name)
    if placeholder and (placeholder[1] or int(placeholder[2], 16) == symbol.address):
        return True
    # Automatic thunk names j_<target> follow the target, like IDA's, which are not shared.
    if symbol.raw_name.startswith("j_") and symbol.type in {SymbolType.FunctionSymbol,
                                                            SymbolType.LibraryFunctionSymbol}:
        return True
    if symbol.type == SymbolType.DataSymbol and symbol.binding == SymbolBinding.NoBinding:
        string = view.get_string_at(symbol.address)
        return string is not None and string.start == symbol.address
    return False


def export_binary_ninja_names(view):
    if view is None:
        raise RuntimeError("Open a binary view before exporting names.")

    directory = Path(__file__).resolve().parent
    output = directory.parent / "names.tsv"
    excluded = set((directory / "excluded_names.txt").read_text(encoding="utf-8").splitlines())
    base = view.image_base
    symbol_types = {
        SymbolType.FunctionSymbol,
        SymbolType.LibraryFunctionSymbol,
        SymbolType.ImportedFunctionSymbol,
        SymbolType.DataSymbol,
        SymbolType.ImportedDataSymbol,
        SymbolType.ImportAddressSymbol,
    }
    function_types = {SymbolType.FunctionSymbol, SymbolType.LibraryFunctionSymbol}
    candidates = {}
    # Library signatures often match many identical tiny functions; one name
    # automatically given to several functions cannot identify any of them.
    auto_function_addresses = {}
    user_names = {}
    for symbol in view.get_symbols():
        if symbol.type not in symbol_types:
            continue
        name = symbol.raw_name
        if not name or name in excluded:
            continue
        address = symbol.address
        if address < base:
            continue
        if is_default_symbol(view, symbol):
            continue
        auto_function = symbol.auto and symbol.type in function_types
        if auto_function:
            auto_function_addresses.setdefault(name, set()).add(address)
        names = candidates.setdefault(address, {})
        names[name] = names.get(name, True) and auto_function
        if not symbol.auto:
            user_names.setdefault(address, set()).add(name)

    ambiguous = {name for name, addresses in auto_function_addresses.items() if len(addresses) > 1}
    for address in list(candidates):
        names = {name for name, auto_function in candidates[address].items()
                 if not (auto_function and name in ambiguous)}
        if names:
            candidates[address] = names
        else:
            del candidates[address]

    count = 0
    temp_path = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                dir=output.parent, delete=False) as tsv:
            temp_path = Path(tsv.name)
            tsv.write("rva\tname\n")
            for address, names in sorted(candidates.items()):
                if view.get_segment_at(address) is None:
                    continue
                # A user name wins over an automatic one at the same address, such as
                # a reviewed name on an import stub that keeps its import symbol.
                names = (names & user_names.get(address, set())) or names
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
