// Export address names to names.tsv next to this script.
//@category Symbol

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class ExportNames extends GhidraScript {
    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            throw new IllegalStateException("Open a program before exporting names.");
        }

        Path output = Path.of(getSourceFile().getAbsolutePath()).toRealPath()
            .resolveSibling("names.tsv");
        Address base = currentProgram.getImageBase();
        Memory memory = currentProgram.getMemory();
        Map<Long, String> names = new TreeMap<>(Long::compareUnsigned);

        SymbolIterator symbols = currentProgram.getSymbolTable()
            .getPrimarySymbolIterator(memory, true);
        while (symbols.hasNext()) {
            monitor.checkCanceled();
            Symbol symbol = symbols.next();
            Address address = symbol.getAddress();
            if (inImage(address, base, memory) && !(symbol.getParentNamespace() instanceof Function)) {
                names.put(address.subtract(base), symbol.getName());
            }
        }

        // Include functions whose default names are absent from symbol iteration.
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext()) {
            monitor.checkCanceled();
            Function function = functions.next();
            Address address = function.getEntryPoint();
            if (inImage(address, base, memory)) {
                names.put(address.subtract(base), function.getName());
            }
        }

        Path temp = Files.createTempFile(output.getParent(), "names-", ".tmp");
        try {
            try (BufferedWriter tsv = Files.newBufferedWriter(temp, StandardCharsets.UTF_8)) {
                tsv.write("address\tname\n");
                for (Map.Entry<Long, String> row : names.entrySet()) {
                    monitor.checkCanceled();
                    String name = row.getValue().replace("\\", "\\\\").replace("\t", "\\t")
                        .replace("\r", "\\r").replace("\n", "\\n");
                    tsv.write(String.format("0x%016x\t%s\n", row.getKey(), name));
                }
            }
            monitor.checkCanceled();
            Files.move(temp, output, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        }
        finally {
            Files.deleteIfExists(temp);
        }

        println("Exported " + names.size() + " names to " + output + " (image base " + base + ")");
    }

    private boolean inImage(Address address, Address base, Memory memory) {
        if (!address.getAddressSpace().equals(base.getAddressSpace()) || address.compareTo(base) < 0) {
            return false;
        }
        MemoryBlock block = memory.getBlock(address);
        return block != null && block.isLoaded() && !MemoryBlock.EXTERNAL_BLOCK_NAME.equals(block.getName());
    }
}
