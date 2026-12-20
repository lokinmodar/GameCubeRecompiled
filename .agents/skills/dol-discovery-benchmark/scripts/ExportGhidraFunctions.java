import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class ExportGhidraFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        Path output = Path.of(getScriptArgs()[0]);
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        int count = 0;

        try (BufferedWriter writer = Files.newBufferedWriter(output, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW)) {
            writer.write("entry\tname\tbody_bytes\tbody_ranges\tthunk\n");
            while (functions.hasNext()) {
                monitor.checkCancelled();
                Function function = functions.next();
                StringBuilder ranges = new StringBuilder();
                AddressRangeIterator iterator = function.getBody().getAddressRanges();
                while (iterator.hasNext()) {
                    AddressRange range = iterator.next();
                    if (ranges.length() > 0) {
                        ranges.append(';');
                    }
                    ranges.append(Long.toHexString(range.getMinAddress().getOffset()));
                    ranges.append('-');
                    ranges.append(Long.toHexString(range.getMaxAddress().getOffset() + 1));
                }
                writer.write(Long.toHexString(function.getEntryPoint().getOffset()) + "\t");
                writer.write(function.getName().replace('\t', ' ') + "\t");
                writer.write(function.getBody().getNumAddresses() + "\t");
                writer.write(ranges + "\t" + function.isThunk() + "\n");
                count++;
            }
        }
        println("EXPORTED_FUNCTIONS=" + count + " LANGUAGE=" + currentProgram.getLanguageID());
    }
}
