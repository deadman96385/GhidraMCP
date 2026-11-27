package com.lauriewired.ghidramcp.core;

import static com.lauriewired.ghidramcp.core.GhidraAnalysisService.parseAddress;

import java.io.IOException;
import java.nio.file.*;
import java.sql.*;
import java.time.Instant;
import java.util.*;

import com.google.gson.*;

import ghidra.framework.Application;
import ghidra.program.model.listing.Program;

/** Stores analyst findings outside the Ghidra database, with a binary-scoped FTS index. */
public final class FindingsRepository {
	private static final Gson JSON = new GsonBuilder()
		.setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES).serializeNulls().create();
	private static final Set<String> STATUSES = Set.of("open", "reviewed", "rejected");
	private static final int MAX_PAGE = 100;

	public record Evidence(BinaryIdentity.Anchor anchor, String address, String label) {}
	public record Finding(String id, BinaryIdentity binary, BinaryIdentity.Anchor anchor,
			String address, String title, String body, String author, String status, String reviewer,
			String createdAt, String updatedAt, List<Evidence> evidence, List<JsonObject> artifacts, String profileId) {}
	public record SearchResult(List<Finding> items, int offset, boolean hasMore, Integer nextOffset) {}
	public record ExportResult(String jsonl, int count, boolean hasMore, Integer nextOffset) {}
	private record SavedEvidence(BinaryIdentity.Anchor anchor, String label) {}

	private final Path configuredPath;
	private boolean initialized;

	public FindingsRepository() {
		String setting = System.getenv("GHIDRA_MCP_FINDINGS_DB");
		configuredPath = setting == null || setting.isBlank() ? null : Path.of(setting).toAbsolutePath();
	}

	private static String scope(Program program, BinaryIdentity binary) {
		String profile = program.getOptions("GhidraMCP").getString("profile_id", "");
		return profile.isEmpty() ? binary.key() : binary.key() + "|" + profile;
	}

	private Path databasePath() {
		return configuredPath != null ? configuredPath
			: Application.getUserSettingsDirectory().toPath().resolve("ghidramcp-findings.sqlite");
	}

	private Connection connect() throws SQLException, IOException {
		Path path = databasePath();
		Files.createDirectories(path.getParent());
		Connection connection = DriverManager.getConnection("jdbc:sqlite:" + path);
		try (Statement statement = connection.createStatement()) {
			statement.execute("PRAGMA busy_timeout=5000");
			initialize(connection);
			return connection;
		}
		catch (SQLException | RuntimeException e) {
			connection.close();
			throw e;
		}
	}

	private synchronized void initialize(Connection connection) throws SQLException {
		if (initialized) {
			return;
		}
		try (Statement sql = connection.createStatement()) {
			sql.execute("PRAGMA journal_mode=WAL");
			connection.setAutoCommit(false);
			try {
				sql.execute("""
					CREATE TABLE IF NOT EXISTS findings (
						id TEXT PRIMARY KEY, binary_key TEXT NOT NULL, anchor_key TEXT NOT NULL,
						anchor TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
						author TEXT NOT NULL, status TEXT NOT NULL, reviewer TEXT,
						created_at TEXT NOT NULL, updated_at TEXT NOT NULL, evidence TEXT NOT NULL
					)
					""");
				sql.execute("""
					CREATE TABLE IF NOT EXISTS finding_artifacts (
						finding_id TEXT NOT NULL, name TEXT NOT NULL, artifact TEXT NOT NULL,
						PRIMARY KEY(finding_id,name), FOREIGN KEY(finding_id) REFERENCES findings(id))
					""");
				sql.execute("""
					CREATE INDEX IF NOT EXISTS findings_binary_anchor ON findings(binary_key, anchor_key)
					""");
				sql.execute("""
					CREATE VIRTUAL TABLE IF NOT EXISTS findings_fts USING fts5(
						title, body, content='findings', content_rowid='rowid'
					)
					""");
				sql.execute("""
					CREATE TRIGGER IF NOT EXISTS findings_insert AFTER INSERT ON findings BEGIN
						INSERT INTO findings_fts(rowid, title, body) VALUES (new.rowid, new.title, new.body);
					END
					""");
				connection.commit();
				initialized = true;
			}
			catch (SQLException e) {
				connection.rollback();
				throw e;
			}
			finally {
				connection.setAutoCommit(true);
			}
		}
	}

	public Finding create(Program program, String address, String title, String body, String author,
			String evidenceJson, String artifactJson) {
		validateText("title", title, 256);
		validateText("body", body, 8_000);
		validateText("author", author, 128);
		BinaryIdentity binary = BinaryIdentity.of(program);
		BinaryIdentity.Anchor anchor = anchor(program, address);
		List<SavedEvidence> evidence = evidenceJson == null || evidenceJson.equals("[]") ? List.of()
			: EditReview.parseObjects(evidenceJson, 32).stream().map(item -> {
				String label = EditReview.required(item, "label");
				validateText("evidence label", label, 256);
				return new SavedEvidence(anchor(program, EditReview.required(item, "address")), label);
			}).toList();
		List<JsonObject> artifacts = artifactJson == null || artifactJson.equals("[]") ? List.of()
			: EditReview.parseObjects(artifactJson, 32);
		Set<String> names = new HashSet<>();
		for (JsonObject item : artifacts) {
			String name = EditReview.required(item, "name");
			validateText("artifact name", name, 128);
			validateText("kind", EditReview.required(item, "kind"), 128);
			validateText("basis", EditReview.required(item, "basis"), 64);
			if (!names.add(name) || !EditReview.required(item, "sha256").matches("[0-9a-f]{64}")
					|| !item.has("locator") || !item.get("locator").isJsonObject()
					|| item.toString().length() > 8192) {
				throw McpException.invalidParameter("Invalid or duplicate artifact reference");
			}
			validateText("locator type", EditReview.required(item.getAsJsonObject("locator"), "type"), 80);
		}
		String id = UUID.randomUUID().toString();
		String now = Instant.now().toString();
		try (Connection connection = connect();
				PreparedStatement sql = connection.prepareStatement("""
					INSERT INTO findings (id, binary_key, anchor_key, anchor, title, body, author,
						status, created_at, updated_at, evidence) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
					""")) {
			connection.setAutoCommit(false);
			bind(sql, List.of(id, scope(program, binary), anchor.key(), JSON.toJson(anchor), title, body,
				author, now, now, JSON.toJson(evidence)));
			sql.executeUpdate();
			try (PreparedStatement insert = connection.prepareStatement(
					"INSERT INTO finding_artifacts (finding_id,name,artifact) VALUES (?,?,?)")) {
				for (JsonObject item : artifacts) {
					bind(insert, List.of(id, item.get("name").getAsString(), JSON.toJson(item)));
					insert.addBatch();
				}
				insert.executeBatch();
			}
			Finding result = byId(connection, program, binary, id);
			connection.commit();
			return result;
		}
		catch (IOException | SQLException e) {
			throw storeFailure(e);
		}
	}

	public Finding review(Program program, String id, String status, String reviewer) {
		validateStatus(status);
		validateText("reviewer", reviewer, 128);
		BinaryIdentity binary = BinaryIdentity.of(program);
		try (Connection connection = connect();
				PreparedStatement sql = connection.prepareStatement("""
					UPDATE findings SET status=?, reviewer=?, updated_at=? WHERE id=? AND binary_key=?
					""")) {
			connection.setAutoCommit(false);
			bind(sql, List.of(status, reviewer, Instant.now().toString(), id, scope(program, binary)));
			if (sql.executeUpdate() == 0) {
				throw McpException.notFound("No finding with this ID for the selected binary");
			}
			Finding result = byId(connection, program, binary, id);
			connection.commit();
			return result;
		}
		catch (IOException | SQLException e) {
			throw storeFailure(e);
		}
	}

	public Finding get(Program program, String id) {
		BinaryIdentity binary = BinaryIdentity.of(program);
		try (Connection connection = connect()) {
			return byId(connection, program, binary, id);
		}
		catch (IOException | SQLException e) {
			throw storeFailure(e);
		}
	}

	public SearchResult search(Program program, String query, String address, String status,
			int offset, int limit, boolean legacy) {
		BinaryIdentity binary = BinaryIdentity.of(program);
		List<Object> args = new ArrayList<>();
		args.add(legacy ? binary.key() : scope(program, binary));
		boolean fts = query != null && !query.isBlank();
		StringBuilder sql = new StringBuilder("SELECT f.* FROM findings f ");
		if (fts) {
			sql.append("JOIN findings_fts ON findings_fts.rowid=f.rowid ");
		}
		sql.append("WHERE f.binary_key=?");
		if (fts) {
			validateText("query", query, 256);
			sql.append(" AND findings_fts MATCH ?");
			args.add("\"" + query.trim().replace("\"", "\"\"") + "\"");
		}
		if (address != null) {
			sql.append(" AND f.anchor_key=?");
			args.add(anchor(program, address).key());
		}
		if (status != null) {
			validateStatus(status);
			sql.append(" AND f.status=?");
			args.add(status);
		}
		sql.append(" ORDER BY f.created_at DESC, f.id LIMIT ? OFFSET ?");
		offset = Math.max(0, Math.min(offset, Integer.MAX_VALUE - MAX_PAGE));
		limit = Math.max(1, Math.min(limit, MAX_PAGE));
		args.add(limit + 1);
		args.add(offset);
		try (Connection connection = connect();
				PreparedStatement statement = connection.prepareStatement(sql.toString())) {
			bind(statement, args);
			try (ResultSet rows = statement.executeQuery()) {
				List<Finding> items = new ArrayList<>();
				while (items.size() < limit && rows.next()) {
					items.add(read(rows, program, binary));
				}
				boolean more = rows.next();
				return new SearchResult(items, offset, more, more ? offset + items.size() : null);
			}
		}
		catch (IOException | SQLException e) {
			throw storeFailure(e);
		}
	}

	public Set<ghidra.program.model.address.Address> reviewedFunctions(Program program) {
		var result = new HashSet<ghidra.program.model.address.Address>();
		try (Connection connection = connect(); PreparedStatement sql = connection.prepareStatement(
				"SELECT anchor FROM findings WHERE binary_key=? AND status='reviewed'")) {
			sql.setString(1, scope(program, BinaryIdentity.of(program)));
			try (ResultSet rows = sql.executeQuery()) {
				while (rows.next()) {
					String address = JSON.fromJson(rows.getString(1), BinaryIdentity.Anchor.class).resolve(program);
					if (address == null) continue;
					var fn = program.getFunctionManager().getFunctionContaining(
						GhidraAnalysisService.parseAddress(program, address));
					if (fn != null) result.add(fn.getEntryPoint());
				}
			}
			return result;
		} catch (IOException | SQLException e) {
			throw storeFailure(e);
		}
	}

	public ExportResult export(Program program, String status, int offset, int limit) {
		SearchResult page = search(program, null, null, status, offset, limit, false);
		StringBuilder output = new StringBuilder();
		for (Finding finding : page.items()) {
			output.append(JSON.toJson(finding)).append('\n');
		}
		return new ExportResult(output.toString(), page.items().size(), page.hasMore(), page.nextOffset());
	}

	private static Finding byId(Connection connection, Program program, BinaryIdentity binary,
			String id) throws SQLException {
		try (PreparedStatement statement = connection.prepareStatement(
				"SELECT * FROM findings WHERE id=? AND binary_key=?")) {
			bind(statement, List.of(id, scope(program, binary)));
			try (ResultSet result = statement.executeQuery()) {
				if (!result.next()) {
					throw McpException.notFound("No finding with this ID for the selected binary");
				}
				return read(result, program, binary);
			}
		}
	}

	private static Finding read(ResultSet row, Program program, BinaryIdentity binary) throws SQLException {
		BinaryIdentity.Anchor anchor = JSON.fromJson(row.getString("anchor"), BinaryIdentity.Anchor.class);
		SavedEvidence[] saved = JSON.fromJson(row.getString("evidence"), SavedEvidence[].class);
		List<Evidence> evidence = Arrays.stream(saved).map(item ->
			new Evidence(item.anchor(), item.anchor().resolve(program), item.label())).toList();
		List<JsonObject> artifacts = new ArrayList<>();
		try (PreparedStatement sql = row.getStatement().getConnection().prepareStatement(
				"SELECT artifact FROM finding_artifacts WHERE finding_id=? ORDER BY name")) {
			sql.setString(1, row.getString("id"));
			try (ResultSet items = sql.executeQuery()) {
				while (items.next()) artifacts.add(JSON.fromJson(items.getString(1), JsonObject.class));
			}
		}
		return new Finding(row.getString("id"), binary, anchor, anchor.resolve(program),
			row.getString("title"), row.getString("body"), row.getString("author"),
			row.getString("status"), row.getString("reviewer"), row.getString("created_at"),
			row.getString("updated_at"), evidence, artifacts, row.getString("binary_key").equals(binary.key())
				? null : program.getOptions("GhidraMCP").getString("profile_id", null));
	}

	private static BinaryIdentity.Anchor anchor(Program program, String address) {
		var parsed = parseAddress(program, address);
		if (!program.getMemory().contains(parsed)) {
			throw McpException.invalidParameter("Finding address must be mapped program memory: " + address);
		}
		return BinaryIdentity.Anchor.at(program, parsed);
	}

	private static void bind(PreparedStatement statement, List<?> values) throws SQLException {
		for (int i = 0; i < values.size(); i++) {
			statement.setObject(i + 1, values.get(i));
		}
	}

	private static void validateStatus(String status) {
		if (!STATUSES.contains(status)) {
			throw McpException.invalidParameter("Finding status must be open, reviewed, or rejected");
		}
	}

	private static void validateText(String field, String value, int maximum) {
		if (value.isBlank() || value.length() > maximum) {
			throw McpException.invalidParameter(field + " must contain 1â€“" + maximum + " characters");
		}
	}

	private static McpException storeFailure(Exception e) {
		return McpException.failed("Findings database operation failed: " + e.getMessage(), e);
	}
}
