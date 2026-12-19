// Export Ghidra function metadata and decompiler output as bounded JSON.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

public class BinaryLensExport extends HeadlessScript {
    private static final int MAX_TOTAL_PSEUDOCODE_CHARS = 1000000;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException("Expected output path and limits.");
        }
        String outputPath = args[0];
        int maxFunctions = Integer.parseInt(args[1]);
        int maxPseudocodeChars = Integer.parseInt(args[2]);
        long deadline = args.length > 3 ? Long.parseLong(args[3]) : Long.MAX_VALUE;
        boolean analysisTimedOut = analysisTimeoutOccurred();
        int functionCount = 0;
        int totalPseudocodeChars = 0;
        boolean truncated = false;
        DecompInterface decompiler = new DecompInterface();
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("Could not initialize the decompiler.");
        }
        try (PrintWriter output = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(outputPath), StandardCharsets.UTF_8))) {
            output.print("{\"functions\":[");
            FunctionIterator functions =
                currentProgram.getFunctionManager().getFunctions(true);
            boolean first = true;
            while (functions.hasNext()) {
                Function function = functions.next();
                // Ghidra's EXTERNAL block holds placeholders that are not in the file.
                if (isPlaceholder(function.getEntryPoint())) {
                    continue;
                }
                long remainingMillis = deadline - System.currentTimeMillis();
                if (functionCount >= maxFunctions) {
                    truncated = true;
                    break;
                }
                if (!first) {
                    output.print(",");
                }
                first = false;
                functionCount++;

                int instructionCount = 0;
                InstructionIterator instructions =
                    currentProgram.getListing().getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    instructions.next();
                    instructionCount++;
                }

                String pseudocode = null;
                String decompilationStatus = "failed";
                if (remainingMillis <= 0) {
                    // Listing functions is fast, so only pseudocode is left out.
                    decompilationStatus = "skipped";
                    truncated = true;
                } else if (!function.isExternal()) {
                    DecompileResults result =
                        decompiler.decompileFunction(
                            function,
                            (int) Math.max(1, Math.min(30, remainingMillis / 1000)),
                            monitor);
                    if (result != null && result.decompileCompleted()
                            && result.getDecompiledFunction() != null) {
                        pseudocode = result.getDecompiledFunction().getC();
                        int remainingChars =
                            MAX_TOTAL_PSEUDOCODE_CHARS - totalPseudocodeChars;
                        int outputLimit = Math.min(maxPseudocodeChars, remainingChars);
                        if (pseudocode.length() > outputLimit) {
                            pseudocode = pseudocode.substring(0, outputLimit);
                            truncated = true;
                        }
                        totalPseudocodeChars += pseudocode.length();
                        decompilationStatus = "completed";
                    }
                }

                output.print("{\"name\":\"");
                output.print(escape(function.getName()));
                output.print("\",\"address\":\"0x");
                output.print(Long.toHexString(function.getEntryPoint().getOffset()));
                output.print("\",\"size\":");
                output.print(function.getBody().getNumAddresses());
                output.print(",\"instruction_count\":");
                output.print(instructionCount);
                output.print(",\"external\":");
                output.print(function.isExternal());
                output.print(",\"import_stub\":");
                output.print(isImportStub(function));
                SourceType nameSource = function.getSymbol().getSource();
                output.print(",\"auto_detected\":");
                output.print(nameSource == SourceType.DEFAULT
                    || nameSource == SourceType.ANALYSIS);
                output.print(",\"decompilation_status\":\"");
                output.print(decompilationStatus);
                output.print("\",\"pseudocode\":");
                if (pseudocode == null) {
                    output.print("null");
                } else {
                    output.print("\"");
                    output.print(escape(pseudocode));
                    output.print("\"");
                }
                output.print("}");
            }
            output.print("],\"image_base\":\"0x");
            output.print(Long.toHexString(currentProgram.getImageBase().getOffset()));
            output.print("\",\"analysis_timed_out\":");
            output.print(analysisTimedOut);
            output.print(",\"truncated\":");
            output.print(truncated);
            output.print("}");
        } finally {
            decompiler.dispose();
        }
    }

    private boolean isPlaceholder(Address address) {
        MemoryBlock block = currentProgram.getMemory().getBlock(address);
        return block == null || MemoryBlock.EXTERNAL_BLOCK_NAME.equals(block.getName());
    }

    private boolean isImportStub(Function function) {
        if (!function.isThunk()) {
            return false;
        }
        Function target = function.getThunkedFunction(true);
        return target != null
            && (target.isExternal() || isPlaceholder(target.getEntryPoint()));
    }

    private String escape(String value) {
        StringBuilder escaped = new StringBuilder();
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            switch (character) {
                case '"':
                    escaped.append("\\\"");
                    break;
                case '\\':
                    escaped.append("\\\\");
                    break;
                case '\n':
                    escaped.append("\\n");
                    break;
                case '\r':
                    escaped.append("\\r");
                    break;
                case '\t':
                    escaped.append("\\t");
                    break;
                default:
                    if (character < 0x20) {
                        escaped.append(String.format("\\u%04x", (int) character));
                    } else {
                        escaped.append(character);
                    }
            }
        }
        return escaped.toString();
    }
}
