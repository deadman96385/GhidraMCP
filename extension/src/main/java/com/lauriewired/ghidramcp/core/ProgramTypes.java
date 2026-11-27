package com.lauriewired.ghidramcp.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

import com.google.gson.JsonObject;

import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;

/** Program-owned data types and validation of data write destinations. */
public final class ProgramTypes {
	private static final int MAX_MEMBERS = 512;
	private static final int MAX_SIZE = 1_048_576;

	private ProgramTypes() {
	}

	public record TypeInfo(String path, String kind, int size, String displayName) {}
	public record Component(int offset, int width, String name, String typePath) {}
	public record EnumValue(String name, String value) {}
	public record TypeDetails(TypeInfo type, List<Component> fields, List<EnumValue> values,
			boolean truncated) {}
	public record DataTarget(String address, String existingType, int width, String newType) {}

	public static Page<TypeInfo> list(Program program, String filter, int offset, int limit) {
		List<DataType> all = new ArrayList<>();
		program.getDataTypeManager().getAllDataTypes(all);
		String needle = filter == null ? "" : filter.toLowerCase(Locale.ROOT);
		Page.Builder<TypeInfo> page = new Page.Builder<>(offset, Math.min(500, limit));
		all.stream().filter(type -> type.getPathName().toLowerCase(Locale.ROOT).contains(needle))
			.sorted(Comparator.comparing(DataType::getPathName))
			.forEach(type -> page.offer(() -> info(type)));
		return page.build();
	}

	public static TypeDetails inspect(DataType type) {
		List<Component> fields = new ArrayList<>();
		List<EnumValue> values = new ArrayList<>();
		boolean truncated = false;
		if (type instanceof Composite composite) {
			DataTypeComponent[] components = composite.getDefinedComponents();
			truncated = components.length > MAX_MEMBERS;
			for (DataTypeComponent component : Arrays.stream(components).limit(MAX_MEMBERS).toList()) {
				fields.add(new Component(component.getOffset(), component.getLength(),
					component.getFieldName(), component.getDataType().getPathName()));
			}
		}
		if (type instanceof ghidra.program.model.data.Enum enumeration) {
			String[] names = enumeration.getNames();
			truncated = names.length > MAX_MEMBERS;
			for (String name : Arrays.stream(names).sorted().limit(MAX_MEMBERS).toList()) {
				values.add(new EnumValue(name, Long.toString(enumeration.getValue(name))));
			}
		}
		return new TypeDetails(info(type), fields, values, truncated);
	}

	static String layoutSignature(DataType type) {
		// Include the referred-to layout when transferring pointers to named structures.
		if (type instanceof Pointer pointer && pointer.getDataType() != null) {
			type = pointer.getDataType();
		}
		if (!(type instanceof Composite) && !(type instanceof ghidra.program.model.data.Enum)) {
			return null;
		}
		TypeDetails details = inspect(type);
		if (details.truncated()) {
			return "unsupported";
		}
		try {
			byte[] hash = MessageDigest.getInstance("SHA-256")
				.digest(details.toString().getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(hash);
		}
		catch (NoSuchAlgorithmException e) {
			throw new AssertionError(e);
		}
	}

	private static TypeInfo info(DataType type) {
		String kind = switch (type) {
			case Structure ignored -> "struct";
			case ghidra.program.model.data.Enum ignored -> "enum";
			case Union ignored -> "union";
			case Pointer ignored -> "pointer";
			case Array ignored -> "array";
			case TypeDef ignored -> "typedef";
			case FunctionDefinition ignored -> "function";
			default -> "other";
		};
		return new TypeInfo(type.getPathName(), kind, type.getLength(), type.getDisplayName());
	}

	public static DataType byPath(Program program, String path) {
		if (!path.startsWith("/") || path.endsWith("/")) {
			throw McpException.invalidParameter("Use a complete data type path, for example /uint");
		}
		DataType type = program.getDataTypeManager().getDataType(path);
		if (type == null) {
			type = BuiltInDataTypeManager.getDataTypeManager().getDataType(path);
		}
		if (type == null) {
			throw McpException.notFound("Data type " + path + " not found");
		}
		return type;
	}

	static DataType reference(Program program, String name) {
		return name.startsWith("/") ? byPath(program, name)
			: GhidraAnalysisService.resolveDataType(program, name);
	}

	static DataType definition(Program program, JsonObject edit, boolean structure) {
		String name = EditReview.required(edit, "name");
		String path = EditReview.optional(edit, "category");
		int size = EditReview.integer(edit, "size");
		if (name.contains("/") || name.chars().anyMatch(Character::isISOControl)) {
			throw McpException.invalidParameter("Invalid data type name: " + name);
		}
		try {
			CategoryPath category = path == null ? CategoryPath.ROOT : new CategoryPath(path);
			return structure ? structure(program, edit, name, size, category)
				: enumeration(program, edit, name, size, category);
		}
		catch (IllegalArgumentException e) {
			throw McpException.invalidParameter(e.getMessage());
		}
	}

	private static DataType structure(Program program, JsonObject edit, String name, int size,
			CategoryPath category) {
		if (size < 1 || size > MAX_SIZE) {
			throw McpException.invalidParameter("Structure size must be 1â€“1048576 bytes");
		}
		StructureDataType type = new StructureDataType(category, name, size, program.getDataTypeManager());
		record Field(int offset, int width, String name, DataType type) {}
		List<Field> fields = new ArrayList<>();
		Set<String> names = new HashSet<>();
		for (JsonObject field : EditReview.objects(edit, "fields", MAX_MEMBERS, true)) {
			int offset = EditReview.integer(field, "offset");
			int width = EditReview.integer(field, "width");
			String fieldName = EditReview.required(field, "name");
			DataType fieldType = reference(program, EditReview.required(field, "type"));
			if (offset < 0 || width < 1 || (long) offset + width > size ||
					fieldType.getLength() != width || !names.add(fieldName)) {
				throw McpException.invalidParameter("Invalid offset, width, type size or duplicate name for " + fieldName);
			}
			fields.add(new Field(offset, width, fieldName, fieldType));
		}
		fields.sort(Comparator.comparingInt(Field::offset));
		int end = 0;
		for (Field field : fields) {
			if (field.offset() < end) {
				throw McpException.invalidParameter("Overlapping field " + field.name());
			}
			type.replaceAtOffset(field.offset(), field.type(), field.width(), field.name(), null);
			end = field.offset() + field.width();
		}
		return type;
	}

	private static DataType enumeration(Program program, JsonObject edit, String name, int size,
			CategoryPath category) {
		if (size != 1 && size != 2 && size != 4 && size != 8) {
			throw McpException.invalidParameter("Enum size must be 1, 2, 4, or 8 bytes");
		}
		Set<String> names = new HashSet<>();
		EnumDataType type = new EnumDataType(category, name, size, program.getDataTypeManager());
		for (JsonObject value : EditReview.objects(edit, "values", MAX_MEMBERS, false)) {
			String member = EditReview.required(value, "name");
			String text = EditReview.required(value, "value");
			try {
				long parsed = text.startsWith("0x") ? Long.parseUnsignedLong(text.substring(2), 16)
					: Long.parseLong(text);
				if (!names.add(member) || (size < 8 &&
						(parsed < -(1L << (size * 8 - 1)) || parsed >= (1L << (size * 8))))) {
					throw McpException.invalidParameter("Duplicate enum member or out-of-range value: " + member);
				}
				type.add(member, parsed);
			}
			catch (NumberFormatException e) {
				throw McpException.invalidParameter("Invalid integer enum value for " + member);
			}
		}
		return type;
	}

	static DataTarget destination(Program program, Address address, DataType type, boolean replace) {
		int width = type.getLength();
		if (width < 1 || width > MAX_SIZE) {
			throw McpException.invalidParameter("Applying a data type requires a fixed size of 1â€“1048576 bytes");
		}
		Address end;
		try {
			end = address.addNoWrap(width - 1L);
		}
		catch (AddressOverflowException e) {
			throw McpException.invalidParameter("Data range overflows its address space");
		}
		if (!program.getMemory().getAllInitializedAddressSet().contains(address, end)) {
			throw McpException.invalidParameter("Data destination must be fully initialized memory");
		}
		Listing listing = program.getListing();
		CodeUnit first = listing.getCodeUnitContaining(address);
		if (first instanceof Instruction || first instanceof Data data && data.isDefined() &&
				(!replace || !address.equals(data.getMinAddress()) || !end.equals(data.getMaxAddress()))) {
			throw McpException.conflict("Destination overlaps existing code or data at " + address);
		}
		AddressSet range = new AddressSet(address, end);
		if (listing.getInstructions(range, true).hasNext()) {
			throw McpException.conflict("Destination overlaps instructions at " + address);
		}
		DataIterator defined = listing.getDefinedData(range, true);
		while (defined.hasNext()) {
			Data data = defined.next();
			if (!replace || !data.getMinAddress().equals(address) || !data.getMaxAddress().equals(end)) {
				throw McpException.conflict("Destination overlaps defined data at " + data.getAddress());
			}
		}
		Data existing = listing.getDefinedDataAt(address);
		return new DataTarget(address.toString(), existing == null ? null : existing.getDataType().getPathName(),
			width, type.getPathName());
	}
}
