# Shared reverse-engineering names

`names.tsv` is the reviewed list of function and global data names for one exact binary build. The exporters also pick up some address labels and import slots, depending on the tool. A named global can be exported even if it has no recovered type. Decompiler local variables, function parameters, and type definitions are outside this format.

## Export from your tool

Open the binary or its analysis database and let analysis finish. Each script writes or replaces `names.tsv` beside the script and prints the row count and image base.

| Tool | How to run |
| --- | --- |
| IDA | Choose **File → Script file…** and select `ida.py`. The script reads IDA's name list and adds function entries missing from that list. |
| Ghidra | In **Window → Script Manager**, add the script's directory to the script directories and run `ExportNames.java`. It uses Ghidra's built-in Java scripting. |
| Binary Ninja | Choose **File → Run Script…** and select `binary_ninja.py`. The script uses the current BinaryView. |

## File format

The header is `address` and `name`, separated by one tab. Rows are UTF-8 with LF line endings and sorted by address. Addresses are fixed-width hexadecimal relative virtual addresses (RVAs), calculated as `virtual address - current image base`. For example, an address of `0x140001234` with a base of `0x140000000` appears as `0x0000000000001234`. Add your local image base to the RVA to navigate to the symbol.

There is one row per address in the mapped image at or above the image base. The exporters can choose different names for aliases at the same address. In the name field, `\\`, `\t`, `\r`, and `\n` represent a literal backslash, tab, carriage return, and newline, respectively. Names can include analyzer-generated defaults such as `sub_…` and `FUN_…`.

## Collaborate through pull requests

1. **Seed the repo.** Record the target filename and SHA-256 below, export the initial names into this directory, and commit `README.md` and `names.tsv`.
2. **Use reviewed names.** Open the same binary build and check that a known function and data address map to the same RVAs in your tool. For agents, share the repo and ask them to read `names.tsv`, match each relevant RVA in the active database, and check any conflicting name before applying it.
3. **Propose changes.** Run the exporter from a scratch copy of the script. Compare its `names.tsv` with the tracked file, for example with `git diff --no-index -- names.tsv /path/to/scratch/names.tsv`. Copy the intended additions and renames into the tracked TSV in address order. A symbol missing from another tool's export can reflect a difference in analysis. Include a deletion only when you intend to propose one.
4. **Review and merge.** In the pull request, give the RVA and a short reason for each substantive name change, such as a relevant cross-reference or how the function uses the data. The maintainer verifies the proposals in their own database before merging.

| Target | Value |
| --- | --- |
| Filename | Fill in before seeding |
| SHA-256 | Fill in before seeding |
