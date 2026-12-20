import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

public class ExportGapEvidence extends GhidraScript {
    private static String hex(Address a) {
        return Long.toHexString(a.getOffset());
    }

    @Override
    public void run() throws Exception {
        var args = getScriptArgs();
        var refs = currentProgram.getReferenceManager();
        var listing = currentProgram.getListing();
        var functions = currentProgram.getFunctionManager();
        try (var in = Files.newBufferedReader(Path.of(args[0]), StandardCharsets.UTF_8);
             var out = Files.newBufferedWriter(Path.of(args[1]), StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW)) {
            out.write("entry\taddress\tkind\tmnemonic\tcomputed\tflow\tfalls_through\ttarget\tref_kind\n");
            String line;
            while ((line = in.readLine()) != null) {
                monitor.checkCancelled();
                Address entry = toAddr(Long.parseUnsignedLong(line.trim(), 16));
                Function function = functions.getFunctionAt(entry);
                if (function == null) {
                    out.write(hex(entry) + "\t\tmissing\t\t\t\t\t\t\n");
                    continue;
                }
                var it = listing.getInstructions(function.getBody(), true);
                while (it.hasNext()) {
                    Instruction i = it.next();
                    var ft = i.getFlowType();
                    String prefix = hex(entry) + "\t" + hex(i.getAddress()) + "\tinsn\t"
                        + i.getMnemonicString() + "\t" + ft.isComputed() + "\t" + ft + "\t"
                        + (i.getFallThrough() == null ? "" : hex(i.getFallThrough()));
                    out.write(prefix + "\t\t\n");
                    for (Reference r : refs.getReferencesFrom(i.getAddress())) {
                        if (r.getReferenceType().isFlow() || r.getReferenceType().isData()) {
                            out.write(prefix + "\t" + hex(r.getToAddress()) + "\t" + r.getReferenceType() + "\n");
                        }
                    }
                }
                for (var r = refs.getReferencesTo(entry); r.hasNext();) {
                    Reference ref = r.next();
                    out.write(hex(entry) + "\t" + hex(ref.getFromAddress())
                        + "\tincoming\t\t\t\t\t" + hex(entry) + "\t" + ref.getReferenceType() + "\n");
                }
            }
        }
        println("GAP_EVIDENCE_EXPORTED");
    }
}
