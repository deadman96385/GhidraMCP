package com.lauriewired.ghidramcp.core;

import java.util.Locale;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.listing.Program;

/** Identifies imported bytes and records anchors independently of a live program ID. */
public record BinaryIdentity(String sha256, String languageId, String compilerSpec) {
	public static BinaryIdentity of(Program program) {
		String hash = program.getExecutableSHA256();
		if (hash == null || !hash.matches("[0-9a-fA-F]{64}")) {
			throw new McpException("BINARY_ID_UNAVAILABLE", 409, "Program has no executable SHA-256");
		}
		return new BinaryIdentity(hash.toLowerCase(Locale.ROOT), program.getLanguageID().toString(),
			program.getCompilerSpec().getCompilerSpecID().toString());
	}

	public String key() {
		return sha256 + "|" + languageId + "|" + compilerSpec;
	}

	public record Anchor(String space, String location, boolean imageRelative, String originalAddress) {
		public static Anchor at(Program program, Address address) {
			Address base = program.getImageBase();
			boolean relative = base.hasSameAddressSpace(address) && address.isMemoryAddress();
			String location = relative
				? address.getOffsetAsBigInteger().subtract(base.getOffsetAsBigInteger()).toString(16)
				: address.toString(true);
			return new Anchor(address.getAddressSpace().getName(), location, relative, address.toString());
		}

		public String key() {
			return space + "|" + imageRelative + "|" + location;
		}

		public String resolve(Program program) {
			try {
				Address address = imageRelative
					? program.getImageBase().addNoWrap(new java.math.BigInteger(location, 16))
					: program.getAddressFactory().getAddress(location);
				return address != null && address.getAddressSpace().getName().equals(space)
					? address.toString() : null;
			}
			catch (AddressOverflowException e) {
				return null;
			}
		}
	}
}
