package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.*;

import java.util.*;
import java.util.concurrent.TimeUnit;

import com.lauriewired.ghidramcp.core.Model.*;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.util.task.TaskMonitor;

/** Read-only queries over instruction P-code and the decompiler's SSA values. */
public final class PcodeAnalysis {
	private static final int MAX_RANGE = 64 * 1024;
	private static final int MAX_DEPTH = 64;
	private static final int MAX_TRACKED = 2000;

	private PcodeAnalysis() {
	}

	public static PcodeResult read(Program program, String startText, String endText, String view,
			int offset, int limit, TaskMonitor monitor) {
		Address start = parseAddress(program, startText);
		Address end = endText == null ? start : parseAddress(program, endText);
		ListingAnalysis.requireRange(start, end, MAX_RANGE);
		Page.Builder<PcodeInstruction> page = new Page.Builder<>(offset, Math.min(limit, 500));
		if (view.equals("raw")) {
			InstructionIterator instructions = program.getListing().getInstructions(new AddressSet(start, end), true);
			for (Instruction instruction : instructions) {
				PcodeOp[] ops = instruction.getPcode();
				for (int i = 0; i < ops.length; i++) {
					PcodeOp op = ops[i];
					String rawId = instruction.getAddress() + "#" + i;
					page.offer(() -> describe(op, rawId, instruction.getAddress()));
				}
			}
			return new PcodeResult(view, null, page.build(), null);
		}
		if (!view.equals("high")) {
			throw McpException.invalidParameter("view must be raw or high");
		}
		Function function = functionAt(program, startText);
		if (!function.getBody().contains(end)) {
			throw McpException.invalidParameter("high P-code requires endpoints in a single function");
		}
		AddressSet selection = new AddressSet(start, end);
		return withDecompiler(program, function, monitor, results -> {
			Iterator<PcodeOpAST> ops = highFunction(results).getPcodeOps();
			while (ops.hasNext()) {
				PcodeOp op = ops.next();
				Address address = op.getSeqnum().getTarget();
				if (selection.contains(address)) {
					page.offer(() -> describe(op, id(op), address));
				}
			}
			return new PcodeResult(view, ref(function), page.build(), excerpt(results.getErrorMessage(), 4000));
		});
	}

	public static ValueTrace trace(Program program, String functionAddress, String operation,
			String operand, int depthLimit, int nodeLimit, int timeMs, TaskMonitor monitor) {
		validateBudget(depthLimit, nodeLimit, timeMs);
		Function function = functionAt(program, functionAddress);
		return withDecompiler(program, function, monitor, results ->
			trace(ref(function), select(highFunction(results), operation, operand),
				depthLimit, nodeLimit, timeMs));
	}

	private record PendingValue(Varnode node, int depth) {
	}

	private static ValueTrace trace(FunctionRef function, Varnode root, int depthLimit,
			int nodeLimit, int timeMs) {
		long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeMs);
		IdentityHashMap<Varnode, Integer> ids = new IdentityHashMap<>();
		ArrayDeque<PendingValue> pending = new ArrayDeque<>();
		List<TraceNode> nodes = new ArrayList<>();
		Set<String> limits = new LinkedHashSet<>();
		ids.put(root, 0);
		pending.add(new PendingValue(root, 0));
		while (!pending.isEmpty()) {
			if (System.nanoTime() >= deadline) {
				limits.add("time_limit");
				break;
			}
			PendingValue current = pending.remove();
			Varnode node = current.node();
			PcodeOp def = node.getDef();
			String reason = stopReason(node, def);
			boolean merge = def != null && def.getOpcode() == PcodeOp.MULTIEQUAL;
			List<TraceInput> inputs = new ArrayList<>();
			if (reason == null && current.depth() >= depthLimit) {
				reason = "depth_limit";
				limits.add(reason);
			}
			if (reason == null) {
				for (int i = 0; i < def.getNumInputs(); i++) {
					Varnode input = def.getInput(i);
					if (input == null) {
						inputs.add(new TraceInput(i, null, "unavailable"));
						continue;
					}
					Integer linked = ids.get(input);
					if (linked == null && ids.size() >= nodeLimit) {
						limits.add("node_limit");
						inputs.add(new TraceInput(i, null, "node_limit"));
						continue;
					}
					if (linked == null) {
						linked = ids.size();
						ids.put(input, linked);
						pending.add(new PendingValue(input, current.depth() + 1));
					}
					inputs.add(new TraceInput(i, linked, null));
				}
			}
			nodes.add(new TraceNode(ids.get(node), storage(node),
				def == null ? null : id(def),
				def == null ? null : str(def.getSeqnum().getTarget()),
				def == null ? null : def.getMnemonic(), merge, inputs, reason));
		}
		for (PendingValue item : pending) {
			nodes.add(new TraceNode(ids.get(item.node()), storage(item.node()), null, null, null,
				false, List.of(), "time_limit"));
		}
		return new ValueTrace(function, 0, nodes, new ArrayList<>(limits));
	}

	private static String stopReason(Varnode node, PcodeOp def) {
		if (node.isConstant()) {
			return "constant";
		}
		if (def == null) {
			return node.isInput() ? "function_input" : "no_definition";
		}
		return switch (def.getOpcode()) {
			case PcodeOp.LOAD -> "unresolved_load";
			case PcodeOp.CALL, PcodeOp.CALLIND -> "call_return";
			case PcodeOp.INDIRECT -> "indirect_effect";
			default -> null;
		};
	}

	public static InferredFields infer(Program program, String functionAddress, String operation,
			String operand, int depthLimit, int nodeLimit, int timeMs, TaskMonitor monitor) {
		validateBudget(depthLimit, nodeLimit, timeMs);
		Function function = functionAt(program, functionAddress);
		return withDecompiler(program, function, monitor, results ->
			infer(ref(function), select(highFunction(results), operation, operand),
				depthLimit, nodeLimit, timeMs));
	}

	private record Pointer(Varnode value, long offset, int depth) {
	}

	private record FieldKey(long offset, int width) {
	}

	private static InferredFields infer(FunctionRef function, Varnode root, int depthLimit,
			int nodeLimit, int timeMs) {
		long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeMs);
		ArrayDeque<Pointer> pending = new ArrayDeque<>();
		IdentityHashMap<Varnode, Set<Long>> seen = new IdentityHashMap<>();
		Map<FieldKey, Set<FieldSite>> evidence = new TreeMap<>(
			Comparator.comparingLong(FieldKey::offset).thenComparingInt(FieldKey::width));
		Set<UnresolvedAccess> unresolved = new LinkedHashSet<>();
		Set<String> limits = new LinkedHashSet<>();
		pending.add(new Pointer(root, 0, 0));
		seen.put(root, new HashSet<>(Set.of(0L)));
		int scheduled = 1;
		int visitedUses = 0;
		outer: while (!pending.isEmpty()) {
			Pointer pointer = pending.remove();
			Iterator<PcodeOp> uses = pointer.value().getDescendants();
			while (uses.hasNext()) {
				if (System.nanoTime() >= deadline || visitedUses++ >= nodeLimit * 8) {
					limits.add(System.nanoTime() >= deadline ? "time_limit" : "use_limit");
					break outer;
				}
				PcodeOp op = uses.next();
				int opcode = op.getOpcode();
				String address = str(op.getSeqnum().getTarget());
				if ((opcode == PcodeOp.LOAD || opcode == PcodeOp.STORE) &&
						op.getInput(1) == pointer.value()) {
					boolean read = opcode == PcodeOp.LOAD;
					int width = (read ? op.getOutput() : op.getInput(2)).getSize();
					if (evidence.size() >= 512 && !evidence.containsKey(new FieldKey(pointer.offset(), width))) {
						limits.add("field_limit");
						continue;
					}
					Set<FieldSite> sites = evidence.computeIfAbsent(new FieldKey(pointer.offset(), width),
						key -> new LinkedHashSet<>());
					if (sites.size() == 32) {
						limits.add("site_limit");
					}
					else {
						sites.add(new FieldSite(address, id(op), read ? "read" : "write"));
					}
					continue;
				}
				Long offset = derivedOffset(op, pointer);
				if (offset == null || op.getOutput() == null) {
					if (unresolved.size() < 250) {
						unresolved.add(new UnresolvedAccess(address, id(op), op.getMnemonic(),
							opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND ? "call_boundary"
								: opcode == PcodeOp.MULTIEQUAL ? "merged_pointer"
								: "unresolved_pointer_use"));
					}
					else {
						limits.add("unresolved_limit");
					}
					continue;
				}
				Set<Long> offsets = seen.get(op.getOutput());
				if (offsets != null && offsets.contains(offset)) {
					continue;
				}
				if (pointer.depth() >= depthLimit || scheduled >= nodeLimit) {
					limits.add(pointer.depth() >= depthLimit ? "depth_limit" : "node_limit");
					continue;
				}
				seen.computeIfAbsent(op.getOutput(), key -> new HashSet<>()).add(offset);
				pending.add(new Pointer(op.getOutput(), offset, pointer.depth() + 1));
				scheduled++;
			}
		}
		List<FieldCandidate> fields = new ArrayList<>();
		List<FieldConflict> conflicts = new ArrayList<>();
		for (var entry : evidence.entrySet()) {
			FieldKey key = entry.getKey();
			for (FieldCandidate prior : fields) {
				if (key.offset() - prior.offset() < 0 &&
						key.offset() >= prior.offset()) {
					continue; // subtraction overflow means the offsets are far apart
				}
				if (key.offset() - prior.offset() < prior.width()) {
					if (conflicts.size() < 512) {
						conflicts.add(new FieldConflict(prior.offset(), prior.width(), key.offset(), key.width()));
					}
					else {
						limits.add("conflict_limit");
					}
				}
			}
			fields.add(new FieldCandidate(key.offset(), key.width(), new ArrayList<>(entry.getValue())));
		}
		return new InferredFields(function, fields, conflicts, new ArrayList<>(unresolved),
			new ArrayList<>(limits));
	}

	private static Long derivedOffset(PcodeOp op, Pointer pointer) {
		Varnode base = pointer.value();
		if (op.getNumInputs() == 0) {
			return null;
		}
		try {
			return switch (op.getOpcode()) {
				case PcodeOp.COPY, PcodeOp.CAST -> pointer.offset();
				case PcodeOp.PTRSUB, PcodeOp.INT_SUB, PcodeOp.INT_ADD, PcodeOp.PTRADD -> {
					boolean onLeft = op.getInput(0) == base;
					Varnode constant = op.getInput(onLeft ? 1 : 0);
					if ((!onLeft && op.getOpcode() != PcodeOp.INT_ADD) || !constant.isConstant()) {
						yield null;
					}
					long delta = signedConstant(constant);
					if (op.getOpcode() == PcodeOp.PTRADD) {
						Varnode scale = op.getInput(2);
						if (!scale.isConstant()) {
							yield null;
						}
						delta = Math.multiplyExact(delta, signedConstant(scale));
					}
					yield op.getOpcode() == PcodeOp.INT_SUB
						? Math.subtractExact(pointer.offset(), delta) : Math.addExact(pointer.offset(), delta);
				}
				default -> null;
			};
		}
		catch (ArithmeticException e) {
			return null;
		}
	}

	private static long signedConstant(Varnode constant) {
		int shift = Math.max(0, 64 - constant.getSize() * 8);
		return constant.getOffset() << shift >> shift;
	}

	private static void validateBudget(int depth, int nodes, int timeMs) {
		if (depth < 1 || depth > MAX_DEPTH || nodes < 1 || nodes > MAX_TRACKED ||
				timeMs < 1 || timeMs > 5000) {
			throw McpException.invalidParameter("depth must be 1â€“64, node_limit 1â€“2000, time_ms 1â€“5000");
		}
	}

	private static Varnode select(HighFunction high, String operation, String operand) {
		Iterator<PcodeOpAST> ops = high.getPcodeOps();
		while (ops.hasNext()) {
			PcodeOp op = ops.next();
			if (!id(op).equals(operation)) {
				continue;
			}
			if ("output".equals(operand) && op.getOutput() != null) {
				return op.getOutput();
			}
			try {
				int index = Integer.parseInt(operand);
				if (index >= 0 && index < op.getNumInputs()) {
					return op.getInput(index);
				}
			}
			catch (NumberFormatException e) {
				// The selected operation has no operand with that name.
			}
			throw McpException.invalidParameter("operand must be an available zero-based input or output");
		}
		throw McpException.notFound("High P-code operation " + operation + " does not exist");
	}

	private static PcodeInstruction describe(PcodeOp op, String id, Address address) {
		return new PcodeInstruction(id, str(address), op.getMnemonic(),
			Arrays.stream(op.getInputs()).map(PcodeAnalysis::storage).toList(), storage(op.getOutput()));
	}

	private static PcodeStorage storage(Varnode node) {
		return node == null ? null : new PcodeStorage(str(node.getAddress()),
			node.getAddress().getAddressSpace().getName(), Long.toUnsignedString(node.getOffset(), 16),
			node.getSize(), node.isConstant());
	}

	private static String id(PcodeOp op) {
		return op.getSeqnum().getTarget() + "#" + op.getSeqnum().getTime();
	}
}
