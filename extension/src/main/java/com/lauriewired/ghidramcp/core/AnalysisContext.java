package com.lauriewired.ghidramcp.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import com.google.gson.Gson;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.address.Address;

/** Durable import facts and a bounded read-back of the current project at an evidence anchor. */
public final class AnalysisContext {
    private AnalysisContext() {}

    public static String digest(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException impossible) {
            throw new AssertionError(impossible);
        }
    }

    public static Map<String, Object> identity(Program program) {
        List<List<Object>> blocks = new ArrayList<>();
        var sorted = Arrays.stream(program.getMemory().getBlocks())
            .sorted(Comparator.comparing(MemoryBlock::getStart)).toList();
        for (var block : sorted) {
            List<List<Object>> sources = new ArrayList<>();
            for (var source : block.getSourceInfos()) {
                sources.add(List.of(source.getMinAddress().toString(true), source.getLength(),
                    source.getFileBytes().isPresent() ? source.getFileBytesOffset() : -1L,
                    source.getMappedRange().map(Object::toString).orElse("")));
            }
            blocks.add(List.of(block.getStart().toString(true), block.getEnd().toString(true),
                block.getName(), block.isRead(), block.isWrite(), block.isExecute(),
                block.isInitialized(), sources));
        }
        var result = new TreeMap<String, Object>();
        result.put("binary", BinaryIdentity.of(program));
        var options = program.getOptions("GhidraMCP");
        var profile = options.getString("import_profile", null);
        if (profile != null) {
            result.put("profile_id", options.getString("profile_id", null));
            result.put("import_profile", com.google.gson.JsonParser.parseString(profile));
        }
        result.put("map_sha256", digest(new Gson().toJson(blocks).getBytes(StandardCharsets.UTF_8)));
        result.put("image_base", program.getImageBase().toString(true));
        return result;
    }

    public static Map<String, Object> describe(Program program) {
        return Map.of("identity", identity(program), "name", program.getName(),
            "unsaved", program.isChanged(), "revision", program.getModificationNumber());
    }

    public static Map<String, Object> observe(Program program, String text) {
        Address addr = GhidraAnalysisService.parseAddress(program, text);
        var out = new LinkedHashMap<String, Object>();
        var block = program.getMemory().getBlock(addr);
        if (block == null) throw McpException.invalidParameter("Anchor outside program memory");
        out.put("anchor", BinaryIdentity.Anchor.at(program, addr));
        out.put("bytes_sha256", null);
        int length = (int)Math.min(16, block.getEnd().subtract(addr) + 1);
        if (block.isInitialized() && length > 0) {
            byte[] bytes = new byte[length];
            try {
                int read = program.getMemory().getBytes(addr, bytes);
                if (read == length) out.put("bytes_sha256", digest(bytes));
            } catch (MemoryAccessException ignored) { /* Unreadable evidence stays unverified. */ }
        }
        out.put("length", length);
        var listing = program.getListing();
        var function = listing.getFunctionAt(addr);
        var data = listing.getDataAt(addr);
        var symbol = program.getSymbolTable().getPrimarySymbol(addr);
        out.put("symbol", symbol == null ? null : symbol.getName(true));
        out.put("type", data == null ? null : data.getDataType().getPathName());
        out.put("signature", function == null ? null : function.getPrototypeString(true, true));
        out.put("pre_comment", listing.getComment(CommentType.PRE, addr));
        out.put("eol_comment", listing.getComment(CommentType.EOL, addr));
        return out;
    }
}
