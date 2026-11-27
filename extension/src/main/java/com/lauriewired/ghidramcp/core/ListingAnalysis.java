package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.*;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import com.lauriewired.ghidramcp.core.Model.*;

import ghidra.program.model.address.*;
import ghidra.program.model.block.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Listing and memory analysis that does not depend on the decompiler. */
public final class ListingAnalysis {
	private static final int MAX_SCAN_BYTES = 16 * 1024 * 1024;
	private static final int MAX_PATTERN_BYTES = 256;
	private static final int MAX_CFG_INSTRUCTIONS = 10_000;

	private ListingAnalysis() {
	}

	public static FunctionCfg cfg(Program program, String address, int blockLimit, int edgeLimit,
			TaskMonitor monitor) {
		Function function = functionAt(program, address);
		AddressSetView body = function.getBody();
		BasicBlockModel model = new BasicBlockModel(program, true);
		List<CfgBlock> blocks = new ArrayList<>();
		List<CfgEdge> edges = new ArrayList<>();
		boolean blocksTruncated = false;
		boolean instructionsTruncated = false;
		boolean edgesTruncated = false;
		int remainingInstructions = MAX_CFG_INSTRUCTIONS;
		blockLimit = Page.clampLimit(blockLimit);
		edgeLimit = Page.clampLimit(edgeLimit);
		try {
			CodeBlockIterator iterator = model.getCodeBlocksContaining(body, monitor);
			while (iterator.hasNext()) {
				if (blocks.size() == blockLimit) {
					blocksTruncated = true;
					break;
				}
				CodeBlock block = iterator.next();
				AddressSetView intersection = body.intersect(block);
				String source = block.getFirstStartAddress().toString();
				List<String> instructions = new ArrayList<>();
				List<String> mnemonics = new ArrayList<>();
				List<Instruction> unresolved = new ArrayList<>();
				InstructionIterator listing = program.getListing().getInstructions(intersection, true);
				while (listing.hasNext() && remainingInstructions > 0) {
					Instruction instruction = listing.next();
					instructions.add(instruction.getAddress().toString());
					mnemonics.add(instruction.getMnemonicString());
					FlowType flow = instruction.getFlowType();
					if (flow.isComputed() && (flow.isCall() || flow.isJump()) &&
							instruction.getFlows().length == 0) {
						unresolved.add(instruction);
					}
					remainingInstructions--;
				}
				instructionsTruncated |= listing.hasNext();
				blocks.add(new CfgBlock(source, intersection.getMinAddress().toString(),
					intersection.getMaxAddress().toString(), instructions, mnemonics));
				Set<Address> reportedBranches = new HashSet<>();
				CodeBlockReferenceIterator destinations = block.getDestinations(monitor);
				while (destinations.hasNext()) {
					if (edges.size() == edgeLimit) {
						edgesTruncated = true;
						break;
					}
					CodeBlockReference edge = destinations.next();
					if (edge.getReferent() != null && !body.contains(edge.getReferent())) {
						continue;
					}
					CfgEdge result = cfgEdge(program, body, source, edge.getReferent(),
						edge.getReference(), edge.getFlowType());
					edges.add(result);
					if (!result.kind().equals("fallthrough")) {
						reportedBranches.add(edge.getReferent());
					}
				}
				for (Instruction instruction : unresolved) {
					if (reportedBranches.contains(instruction.getAddress())) {
						continue;
					}
					if (edges.size() == edgeLimit) {
						edgesTruncated = true;
						break;
					}
					edges.add(cfgEdge(program, body, source, instruction.getAddress(), null,
						instruction.getFlowType()));
				}
			}
		}
		catch (CancelledException e) {
			throw new McpException("CANCELLED", 409, "Control-flow analysis cancelled");
		}
		return new FunctionCfg(ref(function), blocks, edges, blocksTruncated,
			edgesTruncated || blocksTruncated || instructionsTruncated, instructionsTruncated);
	}

	private static CfgEdge cfgEdge(Program program, AddressSetView body, String source,
			Address instruction, Address target, FlowType flow) {
		String kind = flow.isFallthrough() ? "fallthrough"
				: flow.isCall() ? "call"
				: flow.isConditional() ? "conditional"
				: flow.isJump() ? "jump" : "other";
		Instruction site = instruction == null ? null : program.getListing().getInstructionAt(instruction);
		boolean conditional = flow.isConditional() ||
			(site != null && site.getFlowType().isConditional());
		if (target == Address.NO_ADDRESS) {
			target = null;
		}
		String status = target == null ? "unresolved" : body.contains(target) ? "inside" : "outside";
		String targetKey = "outside".equals(status) ? externalTargetKey(program, target) : null;
		return new CfgEdge(source, str(instruction), str(target), kind, flow.getName(), conditional,
			flow.isComputed(), status, targetKey);
	}

	private static String externalTargetKey(Program program, Address target) {
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(target);
		if (symbol != null && symbol.getSource() != SourceType.DEFAULT) {
			return symbol.getName(true);
		}
		Address base = program.getImageBase();
		if (base.hasSameAddressSpace(target)) {
			return target.getOffsetAsBigInteger().subtract(base.getOffsetAsBigInteger()).toString(16);
		}
		return target.toString(true);
	}

	public static ByteSearch findBytes(Program program, String patternText, String maskText,
			String startText, String endText, String blockName, int limit, TaskMonitor monitor) {
		byte[] pattern = hex(patternText, "pattern");
		byte[] mask = maskText == null ? null : hex(maskText, "mask");
		if (mask != null && mask.length != pattern.length) {
			throw McpException.invalidParameter("mask must have the same byte length as pattern");
		}

		Memory memory = program.getMemory();
		Address start;
		Address end;
		if (blockName != null) {
			if (startText != null || endText != null) {
				throw McpException.invalidParameter("Specify either block or start and end");
			}
			List<MemoryBlock> matches = java.util.Arrays.stream(memory.getBlocks())
				.filter(block -> block.getName().equals(blockName)).limit(2).toList();
			if (matches.isEmpty()) {
				throw McpException.notFound("No memory block named " + blockName);
			}
			if (matches.size() > 1) {
				throw McpException.ambiguous("Multiple blocks named " + blockName + "; use a range");
			}
			start = matches.getFirst().getStart();
			end = matches.getFirst().getEnd();
		}
		else {
			start = parseAddress(program, startText);
			end = parseAddress(program, endText);
		}
		requireRange(start, end, MAX_SCAN_BYTES);
		AddressSetView initialized = memory.getAllInitializedAddressSet()
			.intersect(new AddressSet(start, end));
		limit = Math.max(1, Math.min(200, limit));
		List<ByteMatch> matches = new ArrayList<>();
		boolean truncated = false;
		for (AddressRange range : initialized) {
			Address cursor = range.getMinAddress();
			Address last = range.getMaxAddress();
			while (cursor != null && cursor.compareTo(last) <= 0 &&
					last.subtract(cursor) >= pattern.length - 1L) {
				Address hit = memory.findBytes(cursor, last, pattern, mask, true, monitor);
				if (hit == null || !range.contains(hit) || last.subtract(hit) < pattern.length - 1L) {
					break;
				}
				if (matches.size() == limit) {
					truncated = true;
					break;
				}
				byte[] bytes = new byte[pattern.length];
				try {
					if (memory.getBytes(hit, bytes) != bytes.length) {
						throw new MemoryAccessException("Incomplete match");
					}
				}
				catch (MemoryAccessException e) {
					throw McpException.failed("Cannot read matched bytes at " + hit, e);
				}
				matches.add(new ByteMatch(hit.toString(), HexFormat.ofDelimiter(" ").formatHex(bytes),
					refOrNull(program.getFunctionManager().getFunctionContaining(hit))));
				cursor = hit.next();
			}
			if (truncated) {
				break;
			}
		}
		return new ByteSearch(start.toString(), end.toString(), matches, truncated,
			end.subtract(start) + 1 - initialized.getNumAddresses());
	}

	static void requireRange(Address start, Address end, int maximum) {
		if (!start.hasSameAddressSpace(end) || end.compareTo(start) < 0 ||
				end.getOffsetAsBigInteger().subtract(start.getOffsetAsBigInteger())
					.compareTo(java.math.BigInteger.valueOf(maximum)) >= 0) {
			throw McpException.invalidParameter("Expected an ascending range of at most " +
				maximum + " bytes in one address space");
		}
	}

	private static byte[] hex(String value, String name) {
		String compact = value.replaceAll("\\s+", "").toLowerCase(Locale.ROOT);
		if (compact.isEmpty() || compact.length() > MAX_PATTERN_BYTES * 2) {
			throw McpException.invalidParameter(name + " must have 1 to " + MAX_PATTERN_BYTES + " bytes");
		}
		try {
			return HexFormat.of().parseHex(compact);
		}
		catch (IllegalArgumentException e) {
			throw McpException.invalidParameter(name + " must contain whole hexadecimal bytes");
		}
	}
}
