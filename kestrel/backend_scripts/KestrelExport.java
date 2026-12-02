// Static function, pseudocode and basic-block export for Kestrel.
// @category Kestrel
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.pcode.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.block.*;
import ghidra.program.model.symbol.*;
import com.google.gson.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class KestrelExport extends GhidraScript {
    private JsonObject value(Varnode node, IdentityHashMap<Varnode,Integer> ids) {
        JsonObject v = new JsonObject();
        if (!ids.containsKey(node)) ids.put(node, ids.size());
        v.addProperty("id", ids.get(node));
        HighVariable high = node.getHigh();
        v.addProperty("name", high != null && high.getName() != null ? high.getName() : node.toString());
        v.addProperty("type", high != null ? high.getDataType().getName() : "unresolved");
        v.addProperty("constant", node.isConstant());
        if (node.isConstant()) v.addProperty("value", "0x" + Long.toHexString(node.getOffset()));
        return v;
    }

    public void run() throws Exception {
        String[] args = getScriptArgs();
        int limit = Integer.parseInt(args[1]);
        long deadline = System.currentTimeMillis() + Integer.parseInt(args[3]) * 1000L;
        JsonObject report = new JsonObject();
        JsonArray functions = new JsonArray();
        report.addProperty("language", currentProgram.getLanguageID().toString());
        report.addProperty("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        report.addProperty("total_functions", currentProgram.getFunctionManager().getFunctionCount());
        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.openProgram(currentProgram);
            FunctionIterator iterator = currentProgram.getFunctionManager().getFunctions(true);
            while (iterator.hasNext() && functions.size() < limit && !monitor.isCancelled() && System.currentTimeMillis() < deadline) {
                Function function = iterator.next();
                if (function.isExternal()) continue;
                String address = function.getEntryPoint().toString();
                if (!args[2].equals("all") && !function.getEntryPoint().equals(toAddr(args[2]))) continue;
                JsonObject item = new JsonObject();
                item.addProperty("address", address);
                item.addProperty("name", function.getName());
                item.addProperty("signature", function.getPrototypeString(true, true));
                JsonArray symbols = new JsonArray();
                for (Symbol symbol : currentProgram.getSymbolTable().getSymbols(function.getEntryPoint()))
                    symbols.add(symbol.getName(true));
                item.add("symbols", symbols);
                int remaining = Math.max(1, (int)((deadline - System.currentTimeMillis()) / 1000));
                DecompileResults recovered = decompiler.decompileFunction(function, Math.min(10, remaining), monitor);
                item.addProperty("source", recovered.decompileCompleted() && recovered.getDecompiledFunction() != null
                    ? recovered.getDecompiledFunction().getC() : "/* Unresolved: " + recovered.getErrorMessage().replace("*/", "* /") + " */");
                item.addProperty("status", recovered.decompileCompleted() ? "guessed" : "unresolved");
                if (recovered.decompileCompleted() && recovered.getCCodeMarkup() != null) {
                    StringBuilder source = new StringBuilder();
                    JsonArray lines = new JsonArray();
                    for (ClangLine line : DecompilerUtils.toLines(recovered.getCCodeMarkup())) {
                        source.append(line.getIndentString());
                        Set<String> addresses = new LinkedHashSet<>();
                        for (ClangToken token : line.getAllTokens()) {
                            source.append(token.getText());
                            if (token.getMinAddress() != null) addresses.add(token.getMinAddress().toString());
                        }
                        source.append('\n');
                        JsonObject mapping = new JsonObject();
                        mapping.addProperty("line", lines.size() + 1);
                        JsonArray mapped = new JsonArray();
                        for (String target : addresses) mapped.add(target);
                        mapping.add("addresses", mapped); lines.add(mapping);
                    }
                    item.addProperty("source", source.toString());
                    item.add("line_map", lines);
                    JsonArray flow = new JsonArray();
                    IdentityHashMap<Varnode,Integer> ids = new IdentityHashMap<>();
                    Iterator<PcodeOpAST> operations = recovered.getHighFunction().getPcodeOps();
                    while (operations.hasNext() && flow.size() < 2000 && System.currentTimeMillis() < deadline) {
                        PcodeOpAST op = operations.next();
                        JsonObject operation = new JsonObject();
                        operation.addProperty("address", op.getSeqnum().getTarget().toString());
                        operation.addProperty("operation", op.getMnemonic());
                        if (op.getOutput() != null) operation.add("output", value(op.getOutput(), ids));
                        JsonArray inputs = new JsonArray();
                        for (int i = 0; i < op.getNumInputs(); i++) inputs.add(value(op.getInput(i), ids));
                        operation.add("inputs", inputs); flow.add(operation);
                    }
                    item.add("data_flow", flow);
                }
                JsonArray calls = new JsonArray();
                for (Function callee : function.getCalledFunctions(monitor)) {
                    if (calls.size() >= 1000) break;
                    JsonObject call = new JsonObject();
                    call.addProperty("name", callee.getName());
                    call.addProperty("address", callee.getEntryPoint().toString());
                    calls.add(call);
                }
                item.add("calls", calls);
                JsonArray blocks = new JsonArray();
                BasicBlockModel model = new BasicBlockModel(currentProgram);
                CodeBlockIterator blockIterator = model.getCodeBlocksContaining(function.getBody(), monitor);
                while (blockIterator.hasNext() && blocks.size() < 400 && System.currentTimeMillis() < deadline) {
                    CodeBlock block = blockIterator.next();
                    JsonObject b = new JsonObject();
                    b.addProperty("address", block.getFirstStartAddress().toString());
                    JsonArray instructions = new JsonArray();
                    JsonArray instructionBytes = new JsonArray();
                    InstructionIterator ii = currentProgram.getListing().getInstructions(block, true);
                    while (ii.hasNext() && instructions.size() < 100) {
                        Instruction instruction = ii.next();
                        instructions.add(instruction.getAddress() + "  " + instruction.toString());
                        JsonObject encoded = new JsonObject();
                        encoded.addProperty("address", instruction.getAddress().toString());
                        encoded.addProperty("instruction", instruction.toString());
                        encoded.addProperty("loaded_bytes", HexFormat.of().formatHex(instruction.getBytes()));
                        instructionBytes.add(encoded);
                    }
                    b.add("instructions", instructions);
                    b.add("encoded", instructionBytes);
                    JsonArray edges = new JsonArray();
                    CodeBlockReferenceIterator destinations = block.getDestinations(monitor);
                    while (destinations.hasNext() && edges.size() < 100) {
                        CodeBlockReference edge = destinations.next();
                        JsonObject e = new JsonObject();
                        e.addProperty("target", edge.getDestinationAddress().toString());
                        e.addProperty("kind", edge.getFlowType().toString());
                        edges.add(e);
                    }
                    b.add("edges", edges);
                    blocks.add(b);
                }
                item.add("blocks", blocks);
                functions.add(item);
            }
        } finally { decompiler.dispose(); }
        report.add("functions", functions);
        report.addProperty("budget_limited", System.currentTimeMillis() >= deadline);
        report.addProperty("truncated", functions.size() >= limit || System.currentTimeMillis() >= deadline);
        Files.writeString(Path.of(args[0]), new GsonBuilder().setPrettyPrinting().create().toJson(report), StandardCharsets.UTF_8);
    }
}
