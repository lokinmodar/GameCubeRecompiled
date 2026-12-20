import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

public class ExportReferenceBoundaries extends GhidraScript {
    private String hex(Address address) {
        return Long.toHexString(address.getOffset());
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        var listing = currentProgram.getListing();
        var references = currentProgram.getReferenceManager();
        var functions = currentProgram.getFunctionManager();
        try (var input = Files.newBufferedReader(Path.of(args[0]), StandardCharsets.UTF_8);
             var output = Files.newBufferedWriter(Path.of(args[1]), StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW)) {
            output.write("address\tcontaining_function\tinstruction\tinbound_flow_references\n");
            String line;
            while ((line = input.readLine()) != null) {
                monitor.checkCancelled();
                Address address = toAddr(Long.parseUnsignedLong(line.trim(), 16));
                var function = functions.getFunctionContaining(address);
                var instruction = listing.getInstructionAt(address);
                var incoming = references.getReferencesTo(address);
                var flows = new java.util.TreeSet<String>();
                while (incoming.hasNext()) {
                    var reference = incoming.next();
                    if (reference.getReferenceType().isFlow()) {
                        flows.add(hex(reference.getFromAddress()) + ":" + reference.getReferenceType());
                    }
                }
                Address previousAddress = address.previous();
                if (previousAddress != null) {
                    var previous = listing.getInstructionContaining(previousAddress);
                    if (previous != null && address.equals(previous.getFallThrough())) {
                        flows.add(hex(previous.getAddress()) + ":FALL_THROUGH");
                    }
                }
                output.write(hex(address) + "\t" +
                    (function == null ? "" : hex(function.getEntryPoint())) + "\t" +
                    (instruction == null ? "" : instruction.getMnemonicString()) + "\t" +
                    String.join(";", flows) + "\n");
            }
        }
        println("REFERENCE_BOUNDARIES_EXPORTED");
    }
}
