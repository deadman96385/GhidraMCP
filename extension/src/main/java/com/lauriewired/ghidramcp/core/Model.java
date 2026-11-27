package com.lauriewired.ghidramcp.core;

import java.util.List;

/**
 * Result types returned by {@link GhidraAnalysisService}. Serialized to JSON with snake_case names.
 */
public final class Model {

	private Model() {
	}

	public record FunctionRef(String name, String address) {
	}

	public record FunctionInfo(String name, String address, String signature, String namespace,
			String bodyStart, String bodyEnd, long bodySize, String callingConvention,
			boolean isThunk, boolean isExternal) {
	}

	public record ProgramInfo(String name, String projectPath, String executablePath,
			String executableFormat, String languageId, String compilerSpec, String processor,
			String endian, int pointerSize, String imageBase, String minAddress, String maxAddress,
			long memorySize, int functionCount, int externalFunctionCount,
			List<String> entryPoints, String md5,
			String sha256) {
	}

	public record Segment(String name, String start, String end, long size, String permissions,
			boolean initialized) {
	}

	public record SymbolRef(String name, String address, String namespace) {
	}

	public record DataItem(String address, String label, String type, String value) {
	}

	public record StringItem(String address, String value, String type, int length) {
	}

	public record Decompilation(FunctionRef function, String code, boolean truncated) {
	}

	public record InstructionLine(String address, String bytes, String instruction,
			String comment) {
	}

	public record XrefTo(String from, String type, FunctionRef fromFunction) {
	}

	public record XrefFrom(String to, String type, FunctionRef toFunction, String toLabel) {
	}

	public record Caller(String callSite, FunctionRef caller, String refType, boolean direct) {
	}

	public record Callee(String callSite, String target, String name, String refType,
			boolean direct, boolean external) {
	}

	public record FunctionCalls(FunctionRef function, Page<Caller> callers,
			Page<Callee> callees) {
	}

	public record CallEdge(FunctionRef from, FunctionRef to, String target, String callSite,
			String referenceType, boolean direct, boolean external) {
	}

	public record CallFrontier(FunctionRef function, String direction, int depth, String reason) {
	}

	public record CallTraversal(List<FunctionRef> nodes, List<CallEdge> edges,
			List<CallFrontier> frontier, boolean frontierTruncated, int depthLimit, int nodeLimit) {
	}

	public record FunctionCallGraph(FunctionRef function, Page<Caller> callers,
			Page<Callee> callees, CallTraversal graph) {
	}

	public record StackSlot(String name, int offset, int size, String storage, String type,
			boolean parameter, String provenance, String firstUse) {
	}

	public record StackOverlap(StackSlot defined, StackSlot inferred, String reason) {
	}

	public record StackLayout(FunctionRef function, int frameSize, int localSize,
			int parameterSize, int parameterOffset, int returnAddressOffset,
			List<StackSlot> defined, List<StackSlot> inferred, List<StackOverlap> overlaps,
			boolean definedTruncated, boolean inferredTruncated, boolean overlapsTruncated,
			String diagnostic) {
	}

	public record PcodeStorage(String address, String space, String hexOffset, int size,
			boolean constant) {
	}

	public record PcodeInstruction(String id, String address, String opcode, List<PcodeStorage> inputs,
			PcodeStorage output) {
	}

	public record PcodeResult(String view, FunctionRef function, Page<PcodeInstruction> operations,
			String diagnostic) {
	}

	public record TraceInput(int operand, Integer node, String reason) {
	}

	public record TraceNode(int id, PcodeStorage storage, String definition, String instruction,
			String opcode, boolean merge, List<TraceInput> inputs, String stopReason) {
	}

	public record ValueTrace(FunctionRef function, int root, List<TraceNode> nodes,
			List<String> limits) {
	}

	public record FieldSite(String address, String operation, String access) {
	}

	public record FieldCandidate(long offset, int width, List<FieldSite> sites) {
	}

	public record FieldConflict(long firstOffset, int firstWidth, long secondOffset, int secondWidth) {
	}

	public record UnresolvedAccess(String address, String operation, String opcode, String reason) {
	}

	public record InferredFields(FunctionRef function, List<FieldCandidate> fields,
			List<FieldConflict> conflicts, List<UnresolvedAccess> unresolved, List<String> limits) {
	}

	public record BodyRange(String start, String end) {
	}

	public record ReferencedData(String from, String to, String refType, String label, String type,
			String value, boolean valueTruncated) {
	}

	public record Pseudocode(String status, String code, String diagnostic, boolean truncated) {
	}

	public record FunctionAnalysis(FunctionInfo function, List<BodyRange> bodyRanges,
			boolean bodyRangesTruncated, Page<Caller> callers, Page<Callee> callees,
			List<ReferencedData> strings, List<ReferencedData> data, boolean stringsTruncated,
			boolean dataTruncated, boolean referencesScanTruncated, Pseudocode pseudocode) {
	}

	public record CfgBlock(String id, String start, String end, List<String> instructions,
			List<String> mnemonics) {
	}

	public record CfgEdge(String fromBlock, String instruction, String destination, String kind,
			String flowType, boolean conditional, boolean computed, String destinationStatus,
			String externalTargetKey) {
	}

	public record FunctionCfg(FunctionRef function, List<CfgBlock> blocks, List<CfgEdge> edges,
			boolean blocksTruncated, boolean edgesTruncated, boolean instructionsTruncated) {
	}

	public record ByteMatch(String address, String bytes, FunctionRef function) {
	}

	public record ByteSearch(String start, String end, List<ByteMatch> matches, boolean truncated,
			long skippedBytes) {
	}

	public record MemoryGap(String start, String end, String reason) {
	}

	public record MemoryRead(String address, int length, String hex, String ascii,
			List<MemoryGap> gaps) {
	}

	public record Renamed(String address, String oldName, String newName) {
	}

	public record CommentSet(String address, String commentType, String comment) {
	}

	public record PrototypeSet(FunctionRef function, String signature) {
	}

	public record VariableTypeSet(FunctionRef function, String variable, String oldType,
			String newType) {
	}
}
