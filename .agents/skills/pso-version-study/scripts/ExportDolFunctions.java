import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.StringJoiner;

public class ExportDolFunctions extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] arguments = getScriptArgs();
        if (arguments.length != 1) {
            throw new IllegalArgumentException("Expected a new output TSV path");
        }
        Path output = Path.of(arguments[0]);
        try (BufferedWriter writer = Files.newBufferedWriter(output, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            writer.write("entry\tbody_bytes\tbody_ranges\n");
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext()) {
                monitor.checkCancelled();
                Function function = functions.next();
                Address entry = function.getEntryPoint();
                if (!entry.isMemoryAddress()) {
                    continue;
                }
                StringJoiner ranges = new StringJoiner(",");
                for (AddressRange range : function.getBody().getAddressRanges()) {
                    ranges.add(hex(range.getMinAddress()) + "-" +
                            Long.toHexString(range.getMaxAddress().getOffset() + 1));
                }
                writer.write(hex(entry) + "\t" + function.getBody().getNumAddresses() + "\t" + ranges + "\n");
            }
        }
    }

    private String hex(Address address) {
        return Long.toHexString(address.getOffset());
    }
}
