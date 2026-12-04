// Export address names to names.tsv in the repository root.
//@category Symbol

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class from_ghidra extends GhidraScript {
    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            throw new IllegalStateException("Open a program before exporting names.");
        }

        Path directory = Path.of(getSourceFile().getAbsolutePath()).toRealPath().getParent();
        Path output = directory.resolveSibling("names.tsv");
        Set<String> excluded = new HashSet<>(Files.readAllLines(
            directory.resolve("excluded_names.txt"), StandardCharsets.UTF_8));
        Address base = currentProgram.getImageBase();
        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();
        Map<Long, String> names = new TreeMap<>(Long::compareUnsigned);

        SymbolIterator symbols = currentProgram.getSymbolTable()
            .getPrimarySymbolIterator(memory, true);
        while (symbols.hasNext()) {
            checkCancellation(monitor);
            Symbol symbol = symbols.next();
            if (symbol.getParentNamespace() instanceof Function || isDefaultName(symbol, listing)) {
                continue;
            }
            Address address = symbol.getAddress();
            String name = symbol.getName();
            if (!excluded.contains(name) && inImage(address, base, memory)) {
                names.put(address.subtract(base), name);
            }
        }

        Path temp = Files.createTempFile(output.getParent(), "names-", ".tmp");
        try {
            try (BufferedWriter tsv = Files.newBufferedWriter(temp, StandardCharsets.UTF_8)) {
                tsv.write("rva\tname\n");
                for (Map.Entry<Long, String> row : names.entrySet()) {
                    checkCancellation(monitor);
                    String name = row.getValue().replace("\\", "\\\\").replace("\t", "\\t")
                        .replace("\r", "\\r").replace("\n", "\\n");
                    tsv.write(String.format("0x%016x\t%s\n", row.getKey(), name));
                }
            }
            checkCancellation(monitor);
            Files.move(temp, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        }
        finally {
            Files.deleteIfExists(temp);
        }

        println("Exported " + names.size() + " names to " + output + " (image base " + base + ")");
    }

    static void checkCancellation(TaskMonitor monitor) throws CancelledException {
        // isCancelled is available across Ghidra versions with either spelling of the check method.
        if (monitor.isCancelled()) {
            throw new CancelledException();
        }
    }

    static boolean isDefaultName(Symbol symbol, Listing listing) {
        SourceType source = symbol.getSource();
        // IDA's placeholder for an unidentified library function, possibly imported from names.tsv.
        if (symbol.getName().matches("unknown_libname_[0-9]+")) {
            return true;
        }
        return source == SourceType.DEFAULT || (source == SourceType.ANALYSIS &&
            StringDataInstance.isString(listing.getDefinedDataAt(symbol.getAddress())));
    }

    static boolean inImage(Address address, Address base, Memory memory) {
        if (!address.getAddressSpace().equals(base.getAddressSpace()) || address.compareTo(base) < 0) {
            return false;
        }
        MemoryBlock block = memory.getBlock(address);
        return block != null && block.isLoaded() && !MemoryBlock.EXTERNAL_BLOCK_NAME.equals(block.getName());
    }
}
