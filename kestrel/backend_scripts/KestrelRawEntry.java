// Seed the explicitly selected raw-binary entry point. Static analysis only.
// @category Kestrel
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
public class KestrelRawEntry extends GhidraScript {
    public void run() throws Exception {
        Address entry = toAddr(getScriptArgs()[0]);
        if (!currentProgram.getMemory().contains(entry))
            throw new IllegalArgumentException("Raw entry lies outside loaded memory");
        if (!disassemble(entry))
            throw new IllegalArgumentException("Cannot disassemble raw entry using selected processor");
        if (getFunctionAt(entry) == null && createFunction(entry, "raw_entry") == null)
            throw new IllegalArgumentException("Cannot create a raw entry function");
    }
}
