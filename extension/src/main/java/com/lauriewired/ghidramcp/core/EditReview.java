package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.*;

import java.time.Instant;
import java.util.*;
import java.util.function.Supplier;

import com.google.gson.*;

import ghidra.app.services.DataTypeQueryService;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/** A review binds proposed edits to a program and a revision of its database. */
public final class EditReview {
	private static final int MAX_PENDING = 128;
	private static final int MAX_OPERATIONS = 64;
	private static final int TTL_SECONDS = 900;

	public enum Policy {
		DIRECT, REVIEW, READ_ONLY;

		public static Policy configured() {
			String value = System.getProperty("ghidra.mcp.writePolicy",
				System.getenv().getOrDefault("GHIDRA_MCP_WRITE_POLICY", "direct"));
			return switch (value) {
				case "direct" -> DIRECT;
				case "review" -> REVIEW;
				case "read_only" -> READ_ONLY;
				default -> throw new IllegalArgumentException("Invalid GhidraMCP write policy: " + value);
			};
		}

		public String wireName() {
			return name().toLowerCase(Locale.ROOT);
		}

		public void requireDirect() {
			requireWritable();
			if (this == REVIEW) {
				throw new McpException("REVIEW_REQUIRED", 403, "Preview and approve this edit as a batch");
			}
		}

		public void requireWritable() {
			if (this == READ_ONLY) {
				throw new McpException("READ_ONLY", 403, "Program writes are disabled");
			}
		}
	}

	public record Change(String operation, String target, Object before, Object after) {}
	public record Preview(String previewId, String programName, String binarySha256,
			String expiresAt, List<Change> changes) {}
	public record Applied(String previewId, List<Object> results, boolean needsSave) {}

	private record Prepared(Change change, String key, Supplier<Object> apply) {}
	private record Pending(Program program, long modification, Instant expires, List<Prepared> edits) {}

	private final GhidraAnalysisService service;
	private final Policy policy;
	private final Map<String, Pending> pending = new LinkedHashMap<>();

	public EditReview(GhidraAnalysisService service, Policy policy) {
		this.service = service;
		this.policy = policy;
	}

	public Preview preview(Program program, List<JsonObject> operations,
			DataTypeQueryService queryService) {
		policy.requireWritable();
		if (!program.isChangeable()) {
			throw new McpException("READ_ONLY", 403, "This program is not changeable");
		}
		if (operations.isEmpty() || operations.size() > MAX_OPERATIONS) {
			throw McpException.invalidParameter("A batch must contain 1â€“64 operations");
		}
		long modification = program.getModificationNumber();
		Map<String, DataType> stagedTypes = new HashMap<>();
		List<Prepared> edits = operations.stream().map(op -> prepare(program, op, queryService, stagedTypes)).toList();
		checkConflicts(program, edits);
		ensureCurrent(program, modification);
		Instant now = Instant.now();
		String id = UUID.randomUUID().toString();
		Instant expires = now.plusSeconds(TTL_SECONDS);
		synchronized (this) {
			pending.values().removeIf(item -> !item.expires().isAfter(now) || item.program().isClosed());
			if (pending.size() >= MAX_PENDING) {
				throw new McpException("PREVIEW_LIMIT", 409, "Too many pending previews; apply or discard one");
			}
			pending.put(id, new Pending(program, modification, expires, edits));
		}
		return new Preview(id, program.getName(), program.getExecutableSHA256(),
			expires.toString(), edits.stream().map(Prepared::change).toList());
	}

	public Preview preview(Program program, String json, DataTypeQueryService queryService) {
		return preview(program, parseObjects(json, MAX_OPERATIONS), queryService);
	}

	public Applied apply(Program program, String previewId) {
		policy.requireWritable();
		Pending item = take(program, previewId);
		List<Object> results = service.write(program, "Apply GhidraMCP review batch", () -> {
			ensureCurrent(program, item.modification());
			List<Object> applied = new ArrayList<>();
			for (Prepared operation : item.edits()) {
				applied.add(operation.apply().get());
			}
			return applied;
		});
		return new Applied(previewId, results, program.isChanged());
	}

	public boolean discard(Program program, String previewId) {
		take(program, previewId);
		return true;
	}

	private synchronized Pending take(Program program, String id) {
		Pending item = pending.get(id);
		if (item == null || item.program() != program || !item.expires().isAfter(Instant.now())) {
			throw McpException.notFound("No pending preview for this program");
		}
		pending.remove(id);
		return item;
	}

	private static void ensureCurrent(Program program, long expected) {
		// The revision covers inspected fields as well as indirect type and namespace dependencies.
		if (program.isClosed() || program.getModificationNumber() != expected) {
			throw new McpException("STALE_PREVIEW", 409, "Program changed after preview; request a new preview");
		}
	}

	private static void checkConflicts(Program program, List<Prepared> edits) {
		Set<String> keys = new HashSet<>();
		Map<Address, Address> spans = new TreeMap<>();
		for (Prepared edit : edits) {
			if (!keys.add(edit.key())) {
				throw McpException.conflict("Multiple changes to " + edit.change().target());
			}
			if (edit.change().after() instanceof ProgramTypes.DataTarget target) {
				Address start = parseAddress(program, target.address());
				Address end = start.add(target.width() - 1L);
				for (var span : spans.entrySet()) {
					if (start.hasSameAddressSpace(span.getKey()) && start.compareTo(span.getValue()) <= 0 &&
							end.compareTo(span.getKey()) >= 0) {
						throw McpException.conflict("Overlapping data writes at " + start);
					}
				}
				spans.put(start, end);
			}
		}
	}

	private Prepared prepare(Program program, JsonObject edit, DataTypeQueryService queryService,
			Map<String, DataType> stagedTypes) {
		String op = required(edit, "operation");
		TaskMonitor monitor = TaskMonitor.DUMMY;
		return switch (op) {
			case "rename_function", "rename_function_by_address" -> {
				Function function = op.equals("rename_function")
					? functionByName(program, required(edit, "old_name"))
					: functionAt(program, required(edit, "function_address"));
				String address = str(function.getEntryPoint());
				String name = required(edit, "new_name");
				yield change(op, address, "signature:" + address, function.getName(), name,
					() -> service.renameFunctionByAddress(program, address, name));
			}
			case "rename_data" -> {
				Address address = parseAddress(program, required(edit, "address"));
				Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
				Function function = program.getFunctionManager().getFunctionAt(address);
				String key = function == null ? "label:" + address : "signature:" + address;
				if (symbol == null && program.getListing().getDefinedDataAt(address) == null) {
					throw McpException.notFound("No defined data or symbol at " + address);
				}
				String name = required(edit, "new_name");
				yield change(op, str(address), key, symbol == null ? null : symbol.getName(), name,
					() -> service.renameData(program, str(address), name));
			}
			case "set_decompiler_comment", "set_disassembly_comment", "set_comment" -> {
				CommentType type = switch (op) {
					case "set_decompiler_comment" -> CommentType.PRE;
					case "set_disassembly_comment" -> CommentType.EOL;
					default -> commentType(required(edit, "comment_type"));
				};
				Address address = parseAddress(program, required(edit, "address"));
				String comment = present(edit, "comment");
				yield change(op, str(address), type.name() + ":" + address,
					program.getListing().getComment(type, address), comment.isEmpty() ? null : comment,
					() -> service.setComment(program, str(address), comment, type));
			}
			case "set_function_prototype" -> {
				Function function = functionAt(program, required(edit, "function_address"));
				String address = str(function.getEntryPoint());
				var parsed = service.parsePrototype(program, function, required(edit, "prototype"), queryService);
				yield change(op, address, "signature:" + address, function.getSignature().getPrototypeString(),
					parsed.getPrototypeString(), () -> service.applyPrototype(program, function, parsed, monitor));
			}
			case "set_function_signature" -> signature(program, edit, monitor);
			case "rename_variable", "set_local_variable_type" -> variable(program, edit, op, monitor);
			case "define_struct", "define_enum" -> defineType(program, edit, op, stagedTypes);
			case "apply_data_type" -> applyType(program, edit, stagedTypes);
			default -> throw McpException.invalidParameter("Unsupported edit operation: " + op);
		};
	}

	private Prepared signature(Program program, JsonObject edit, TaskMonitor monitor) {
		Function function = functionAt(program, required(edit, "function_address"));
		String address = str(function.getEntryPoint());
		var signature = new FunctionDefinitionDataType(required(edit, "name"), program.getDataTypeManager());
		signature.setReturnType(transferType(program, object(edit, "return_type")));
		List<JsonObject> args = objects(edit, "parameters", 128, true);
		ParameterDefinition[] parameters = new ParameterDefinition[args.size()];
		for (int i = 0; i < args.size(); i++) {
			JsonObject arg = args.get(i);
			parameters[i] = new ParameterDefinitionImpl(optional(arg, "name"),
				transferType(program, object(arg, "type")), null);
		}
		signature.setArguments(parameters);
		signature.setVarArgs(flag(edit, "varargs"));
		String convention = optional(edit, "calling_convention");
		if (convention != null) {
			try {
				signature.setCallingConvention(convention);
			}
			catch (ghidra.util.exception.InvalidInputException e) {
				throw McpException.invalidParameter("Unsupported calling convention: " + convention);
			}
		}
		return change("set_function_signature", address, "signature:" + address,
			function.getSignature().getPrototypeString(), signature.getPrototypeString(),
			() -> service.applyPrototype(program, function, signature, monitor));
	}

	private static DataType transferType(Program program, JsonObject type) {
		String path = required(type, "path");
		DataType resolved;
		try {
			resolved = ProgramTypes.byPath(program, path);
		}
		catch (McpException e) {
			if (!e.code().equals("NOT_FOUND")) {
				throw e;
			}
			String name = required(type, "display_name");
			if (!(name.endsWith("*") || name.contains("["))) {
				throw e;
			}
			resolved = ProgramTypes.reference(program, name);
		}
		String layout = optional(type, "layout_signature");
		if (resolved.getLength() != integer(type, "size") || "unsupported".equals(layout) ||
				!Objects.equals(layout, ProgramTypes.layoutSignature(resolved))) {
			throw McpException.conflict("Incompatible destination type " + path);
		}
		return resolved;
	}

	private static CommentType commentType(String name) {
		try {
			return CommentType.valueOf(name);
		}
		catch (IllegalArgumentException e) {
			throw McpException.invalidParameter("Unknown comment type " + name);
		}
	}

	private static JsonObject object(JsonObject source, String key) {
		JsonElement value = source.get(key);
		if (value == null || !value.isJsonObject()) {
			throw McpException.invalidParameter(key + " must be an object");
		}
		return value.getAsJsonObject();
	}

	private Prepared variable(Program program, JsonObject edit, String op, TaskMonitor monitor) {
		boolean rename = op.equals("rename_variable");
		String functionAddress = optional(edit, "function_address");
		Function function = functionAddress == null
			? functionByName(program, required(edit, "function_name"))
			: functionAt(program, functionAddress);
		String variable = required(edit, rename ? "old_name" : "variable_name");
		String requested = required(edit, rename ? "new_name" : "new_type");
		String address = str(function.getEntryPoint());
		DataType next = rename ? null : resolveDataType(program, requested);
		return withDecompiler(program, function, monitor, results -> {
			Iterator<HighSymbol> symbols = highFunction(results).getLocalSymbolMap().getSymbols();
			HighSymbol target = null;
			while (symbols.hasNext()) {
				HighSymbol symbol = symbols.next();
				if (rename && symbol.getName().equals(requested)) {
					throw McpException.conflict("Variable already exists: " + requested);
				}
				if (symbol.getName().equals(variable)) {
					if (target != null) {
						throw McpException.ambiguous("Multiple variables named " + variable);
					}
					target = symbol;
				}
			}
			if (target == null) {
				throw McpException.notFound("Variable " + variable + " not found at " + address);
			}
			String key = address + ":" + target.getStorage().getSerializationString() + ":" + target.getPCAddress();
			return change(op, address + " " + variable, "variable:" + key,
				rename ? variable : target.getDataType().getPathName(), rename ? requested : next.getPathName(),
				() -> rename ? service.renameVariable(program, null, address, variable, requested, monitor)
					: service.setLocalVariableType(program, address, variable, requested, monitor));
		});
	}

	private Prepared defineType(Program program, JsonObject edit, String op, Map<String, DataType> staged) {
		DataType type = ProgramTypes.definition(program, edit, op.equals("define_struct"));
		DataTypeManager manager = program.getDataTypeManager();
		String path = type.getPathName();
		DataType old = manager.getDataType(path);
		boolean replace = flag(edit, "replace");
		if (old != null && !replace) {
			throw McpException.conflict("Data type already exists: " + path);
		}
		if (old != null && ((old instanceof Structure) != (type instanceof Structure) ||
				(old instanceof ghidra.program.model.data.Enum) != (type instanceof ghidra.program.model.data.Enum))) {
			throw McpException.conflict("Existing data type is a different kind: " + path);
		}
		staged.put(path, type);
		return change(op, path, "type:" + path, old == null ? null : ProgramTypes.inspect(old),
			ProgramTypes.inspect(type), () -> ProgramTypes.inspect(manager.addDataType(type,
				replace ? DataTypeConflictHandler.REPLACE_HANDLER : DataTypeConflictHandler.KEEP_HANDLER)));
	}

	private Prepared applyType(Program program, JsonObject edit, Map<String, DataType> staged) {
		Address address = parseAddress(program, required(edit, "address"));
		String name = required(edit, "type");
		boolean useStaged = staged.containsKey(name);
		DataType type = useStaged ? staged.get(name) : ProgramTypes.reference(program, name);
		boolean replace = flag(edit, "replace");
		ProgramTypes.DataTarget target = ProgramTypes.destination(program, address, type, replace);
		return change("apply_data_type", target.address(), "data:" + address, target.existingType(),
			target, () -> service.write(program, "Apply data type", () -> {
				DataType resolved = useStaged ? ProgramTypes.byPath(program, name) : type;
				ProgramTypes.DataTarget current = ProgramTypes.destination(program, address, resolved, replace);
				Listing listing = program.getListing();
				if (current.existingType() != null) {
					listing.clearCodeUnits(address, address.addNoWrap(target.width() - 1L), false);
				}
				Data applied = listing.createData(address, resolved);
				return new ProgramTypes.DataTarget(str(address), target.existingType(), applied.getLength(),
					applied.getDataType().getPathName());
			}));
	}

	private static Prepared change(String operation, String target, String key, Object before, Object after,
			Supplier<Object> apply) {
		return new Prepared(new Change(operation, target, before, after), key, apply);
	}

	static List<JsonObject> parseObjects(String json, int maximum) {
		if (json.length() > 128_000) {
			throw McpException.invalidParameter("JSON input exceeds 128000 characters");
		}
		try {
			JsonObject wrapper = new JsonObject();
			wrapper.add("items", JsonParser.parseString(json));
			return objects(wrapper, "items", maximum, false);
		}
		catch (JsonParseException e) {
			throw McpException.invalidParameter("Invalid JSON input");
		}
	}

	static List<JsonObject> objects(JsonObject object, String key, int limit, boolean allowEmpty) {
		JsonElement value = object.get(key);
		if (value == null || !value.isJsonArray()) {
			throw McpException.invalidParameter(key + " must be an array");
		}
		List<JsonObject> results = new ArrayList<>();
		for (JsonElement member : value.getAsJsonArray()) {
			if (!member.isJsonObject() || results.size() >= limit) {
				throw McpException.invalidParameter(key + " must contain up to " + limit + " objects");
			}
			results.add(member.getAsJsonObject());
		}
		if (!allowEmpty && results.isEmpty()) {
			throw McpException.invalidParameter(key + " may not be empty");
		}
		return results;
	}

	static String required(JsonObject object, String key) {
		String value = present(object, key);
		if (value.isBlank()) {
			throw McpException.missingParameter(key);
		}
		return value;
	}

	static String present(JsonObject object, String key) {
		String value = optional(object, key);
		if (value == null) {
			throw McpException.missingParameter(key);
		}
		return value;
	}

	static String optional(JsonObject object, String key) {
		JsonElement value = object.get(key);
		if (value == null || value.isJsonNull()) {
			return null;
		}
		if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()) {
			throw McpException.invalidParameter(key + " must be a string");
		}
		return value.getAsString();
	}

	static int integer(JsonObject object, String key) {
		JsonElement value = object.get(key);
		try {
			if (value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isNumber()) {
				return new java.math.BigDecimal(value.getAsString()).intValueExact();
			}
		}
		catch (ArithmeticException | NumberFormatException e) {
			// Reject fractional and out-of-range numbers.
		}
		throw McpException.invalidParameter(key + " must be a 32-bit integer");
	}

	static boolean flag(JsonObject object, String key) {
		JsonElement value = object.get(key);
		if (value == null) {
			return false;
		}
		if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isBoolean()) {
			throw McpException.invalidParameter(key + " must be true or false");
		}
		return value.getAsBoolean();
	}
}
