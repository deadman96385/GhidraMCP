package com.lauriewired.ghidramcp.core;

import java.util.*;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;

public final class FunctionInventory {
    private FunctionInventory() {}

    public static Map<String,Object> select(Program program, FindingsRepository findings,
            List<String> addresses, String blockName, boolean includeThunks, boolean codeOnly) {
        long revision = program.getModificationNumber();
        var fm = program.getFunctionManager();
        MemoryBlock block = blockName == null ? null : program.getMemory().getBlock(blockName);
        if (addresses != null && blockName != null) throw McpException.invalidParameter("Choose one scope");
        var missing = new ArrayList<String>();
        var selected = new TreeSet<Address>(Comparator
            .comparing((Address a) -> a.getAddressSpace().getName())
            .thenComparing(Address::getOffsetAsBigInteger));
        Iterator<Function> iterator;
        if (addresses != null) {
            var exact = new ArrayList<Function>();
            for (String entry : addresses) {
                var f = fm.getFunctionAt(GhidraAnalysisService.parseAddress(program, entry));
                if (f == null) missing.add(entry);
                else exact.add(f);
            }
            iterator = exact.iterator();
        } else if (blockName != null && block == null) {
            missing.add(blockName);
            iterator = Collections.emptyIterator();
        } else {
            iterator = block == null ? fm.getFunctions(true)
                : fm.getFunctions(new ghidra.program.model.address.AddressSet(block.getStart(), block.getEnd()), true);
        }
        while (iterator.hasNext()) {
            var f = iterator.next();
            var addr = f.getEntryPoint();
            var memory = program.getMemory().getBlock(addr);
            if (f.isExternal() || (!includeThunks && f.isThunk())
                    || codeOnly && (memory == null || !memory.isExecute())) continue;
            selected.add(addr);
            if (selected.size() > 20000) throw McpException.invalidParameter("Narrow the selection to 20000 functions");
        }
        var reviewed = findings.reviewedFunctions(program);
        reviewed.retainAll(selected);
        var result = Map.<String,Object>of("identity", AnalysisContext.identity(program),
            "entries", selected.stream().map(a -> a.toString(true)).toList(), "missing", missing,
            "reviewed", reviewed.size(), "revision", revision, "version", Application.getApplicationVersion());
        if (program.getModificationNumber() != revision)
            throw new McpException("PROJECT_CHANGED", 409, "Selection changed during enumeration. Retry.");
        return result;
    }
}
