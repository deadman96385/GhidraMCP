package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.*;

import java.util.*;

import com.lauriewired.ghidramcp.core.Model.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

/** Bounded listing evidence used for comparisons between independently hosted programs. */
public final class FunctionSnapshots {
	private static final int MAX_INSTRUCTIONS = 20_000;
	private static final int MAX_FACTS = 2000;

	private FunctionSnapshots() {
	}

	public record Fact(String address, String site, String value, String target) {}
	public record Snapshot(BinaryIdentity binary, FunctionInfo function, FunctionCfg cfg,
			List<Fact> constants, List<Fact> strings, List<Fact> calls, boolean constantsTruncated,
			boolean stringsTruncated, boolean callsTruncated) {}
	public record TypeReference(String path, String displayName, int size, String layoutSignature) {}
	public record Argument(String name, TypeReference type) {}
	public record Signature(TypeReference returnType, List<Argument> parameters, boolean varargs,
			String callingConvention) {}
	public record Annotations(BinaryIdentity binary, FunctionRef function, String localName,
			boolean named, boolean typed, Signature signature, Map<String, String> comments) {}

	public static Snapshot read(GhidraAnalysisService service, Program program, String address,
			int blockLimit, int edgeLimit, TaskMonitor monitor) {
		Function function = functionAt(program, address);
		Address entry = function.getEntryPoint();
		FunctionInfo info = service.getFunction(program, str(entry));
		FunctionCfg cfg = ListingAnalysis.cfg(program, str(entry), blockLimit, edgeLimit, monitor);
		FunctionAnalysis analysis = service.analyzeFunction(program, str(entry), false, 1,
			MAX_FACTS, 500, 1, monitor);
		List<Fact> constants = new ArrayList<>();
		InstructionIterator iterator = program.getListing().getInstructions(function.getBody(), true);
		int scanned = 0;
		boolean truncated = false;
		outer: while (iterator.hasNext() && scanned++ < MAX_INSTRUCTIONS) {
			Instruction instruction = iterator.next();
			Set<Integer> addressOperands = new HashSet<>();
			for (var reference : instruction.getReferencesFrom()) {
				if (reference.getToAddress().isMemoryAddress() || reference.isExternalReference()) {
					addressOperands.add(reference.getOperandIndex());
				}
			}
			for (int operand = 0; operand < instruction.getNumOperands(); operand++) {
				if (addressOperands.contains(operand)) {
					continue;
				}
				int component = 0;
				for (Object value : instruction.getOpObjects(operand)) {
					if (value instanceof Scalar scalar) {
						if (constants.size() == MAX_FACTS) {
							truncated = true;
							break outer;
						}
						String hex = Long.toUnsignedString(scalar.getUnsignedValue(), 16);
						constants.add(new Fact(str(instruction.getAddress()), relative(entry, instruction.getAddress())
							+ ":" + operand + ":" + component, scalar.bitLength() + ":0x" + hex, null));
					}
					component++;
				}
			}
		}
		List<Fact> strings = analysis.strings().stream().map(item ->
			new Fact(item.from(), relative(entry, parseAddress(program, item.from())),
				item.value(), item.to())).toList();
		List<Fact> calls = analysis.callees().items().stream().map(item -> {
			String target = item.target();
			String name = item.name();
			String description;
			if (target == null) {
				description = "unresolved:" + item.refType();
			}
			else if (name != null && !name.matches("(FUN|thunk_FUN|LAB|SUB)_[0-9a-fA-F]+")) {
				description = (item.external() ? "external:" : "named:") + name;
			}
			else {
				description = "target:" + relative(program.getImageBase(), parseAddress(program, target));
			}
			return new Fact(item.callSite(), relative(entry, parseAddress(program, item.callSite())),
				description, target);
		}).toList();
		return new Snapshot(BinaryIdentity.of(program), info, cfg, constants, strings, calls,
			truncated || iterator.hasNext(), analysis.stringsTruncated() || analysis.referencesScanTruncated()
				|| analysis.strings().stream().anyMatch(ReferencedData::valueTruncated), analysis.callees().hasMore());
	}

	/** Resolve exact function entry points from a matcher export, without accepting interior addresses. */
	public static Map<String, FunctionRef> resolve(Program program, List<String> addresses) {
		Map<String, FunctionRef> result = new LinkedHashMap<>();
		for (String item : addresses) {
			Function function = null;
			try {
				Address address = parseAddress(program, item);
				function = program.getFunctionManager().getFunctionAt(address);
			}
			catch (McpException e) {
				if (!e.code().equals("BAD_ADDRESS") && !e.code().equals("MISSING_PARAMETER")) {
					throw e;
				}
			}
			result.put(item, function == null || function.isExternal() ? null : ref(function));
		}
		return result;
	}

	public static Annotations annotations(Program program, String address) {
		Function function = program.getFunctionManager().getFunctionAt(parseAddress(program, address));
		if (function == null || function.isExternal()) {
			throw McpException.functionNotFound("at the exact entry point " + address);
		}
		Map<String, String> comments = new LinkedHashMap<>();
		for (CommentType type : List.of(CommentType.PRE, CommentType.EOL, CommentType.PLATE,
				CommentType.POST, CommentType.REPEATABLE)) {
			String text = program.getListing().getComment(type, function.getEntryPoint());
			if (text != null) {
				comments.put(type.name(), text);
			}
		}
		List<Argument> arguments = Arrays.stream(function.getSignature().getArguments())
			.map(parameter -> new Argument(parameter.getName(), reference(parameter.getDataType()))).toList();
		Signature signature = new Signature(reference(function.getReturnType()), arguments,
			function.hasVarArgs(), function.getCallingConventionName());
		return new Annotations(BinaryIdentity.of(program), ref(function), function.getName(),
			function.getSymbol().getSource() != SourceType.DEFAULT,
			function.getSignatureSource() != SourceType.DEFAULT, signature, comments);
	}

	private static TypeReference reference(DataType type) {
		return new TypeReference(type.getPathName(), type.getDisplayName(), type.getLength(),
			ProgramTypes.layoutSignature(type));
	}

	private static String relative(Address base, Address address) {
		return base.hasSameAddressSpace(address)
			? address.getOffsetAsBigInteger().subtract(base.getOffsetAsBigInteger()).toString(16)
			: address.toString(true);
	}
}
