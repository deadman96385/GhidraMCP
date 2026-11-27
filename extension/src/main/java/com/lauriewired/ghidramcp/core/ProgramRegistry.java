package com.lauriewired.ghidramcp.core;

import java.util.*;

import ghidra.program.model.listing.Program;

/** Stable live IDs for the programs owned by one backend. */
public final class ProgramRegistry {
	public record SelectedProgram(String programId, String name, String projectPath,
			String sha256, String languageId, String compilerSpec, String imageBase, boolean active,
			String mode, String writePolicy) {}
	public record ProgramList(List<SelectedProgram> programs, String defaultProgramId) {}

	public static final class Lease implements AutoCloseable {
		private final Program program;

		private Lease(Program program) {
			this.program = program;
			if (program != null && !program.addConsumer(this)) {
				throw missing();
			}
		}

		public Program program() {
			return program;
		}

		@Override
		public void close() {
			if (program != null) {
				program.release(this);
			}
		}
	}

	private final ProgramProvider provider;
	private final String writePolicy;
	private final Map<Program, String> ids = new IdentityHashMap<>();

	public ProgramRegistry(ProgramProvider provider, EditReview.Policy policy) {
		this.provider = provider;
		this.writePolicy = policy.wireName();
	}

	public synchronized ProgramList list() {
		Program current = provider.getProgram();
		List<Program> open = refresh();
		List<SelectedProgram> programs = open.stream().filter(program -> !program.isClosed())
			.map(program -> new SelectedProgram(ids.get(program), program.getName(),
				program.getDomainFile() == null ? null : program.getDomainFile().getPathname(),
				program.getExecutableSHA256(), program.getLanguageID().toString(),
				program.getCompilerSpec().getCompilerSpecID().toString(),
				program.getImageBase().toString(), program == current, provider.mode(), writePolicy)).toList();
		return new ProgramList(programs, ids.get(current));
	}

	public synchronized String idOf(Program program) {
		refresh();
		return ids.get(program);
	}

	public synchronized Lease lease(String id) {
		if (id == null) {
			return new Lease(provider.getProgram());
		}
		for (Program program : refresh()) {
			if (id.equals(ids.get(program))) {
				return new Lease(program);
			}
		}
		throw missing();
	}

	private List<Program> refresh() {
		List<Program> open = provider.getOpenPrograms();
		Set<Program> live = Collections.newSetFromMap(new IdentityHashMap<>());
		live.addAll(open);
		ids.keySet().removeIf(program -> !live.contains(program) || program.isClosed());
		for (Program program : open) {
			if (!program.isClosed()) {
				ids.computeIfAbsent(program, key -> "program-" + UUID.randomUUID());
			}
		}
		return open;
	}

	private static McpException missing() {
		return new McpException("PROGRAM_NOT_FOUND", 404, "The selected program is closed or unknown");
	}
}
