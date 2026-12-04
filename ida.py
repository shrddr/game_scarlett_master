"""Run from IDA's File > Script file menu to export address names."""

from pathlib import Path
from tempfile import NamedTemporaryFile

import ida_auto
import ida_funcs
import ida_nalt
import ida_segment
import idautils


def export_ida_names():
    if ida_segment.get_segm_qty() == 0:
        raise RuntimeError("Open an analysis database before exporting names.")
    if not ida_auto.auto_wait():
        return

    output = Path(__file__).resolve().with_name("names.tsv")
    base = ida_nalt.get_imagebase()
    names = dict(idautils.Names())
    # IDA's Names window can omit function names, including default names.
    for address in idautils.Functions():
        if address not in names:
            names[address] = ida_funcs.get_func_name(address)

    count = 0
    temp_path = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                dir=output.parent, delete=False) as tsv:
            temp_path = Path(tsv.name)
            tsv.write("address\tname\n")
            for address, name in sorted(names.items()):
                if address < base or not name:
                    continue
                if ida_segment.get_segm_num(address) < 0 or ida_segment.is_spec_ea(address):
                    continue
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
    export_ida_names()
