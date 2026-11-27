package com.lauriewired.ghidramcp.http;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.lauriewired.ghidramcp.core.EditReview;
import com.lauriewired.ghidramcp.core.FindingsRepository;
import com.lauriewired.ghidramcp.core.FunctionSnapshots;
import com.lauriewired.ghidramcp.core.ProgramTypes;
import com.lauriewired.ghidramcp.core.GhidraAnalysisService;
import com.lauriewired.ghidramcp.core.ListingAnalysis;
import com.lauriewired.ghidramcp.core.PcodeAnalysis;
import com.lauriewired.ghidramcp.core.McpException;
import com.lauriewired.ghidramcp.core.ProgramProvider;
import com.lauriewired.ghidramcp.core.ProgramRegistry;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ghidra.framework.Application;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Loopback-only HTTP backend used by the ghidra-mcp Python server. Requests are handled one at a
 * time on a dedicated thread.
 */
public final class BackendHttpServer {

	public static final String VERSION = "2.1.0";

	private static final Set<String> ALLOWED_HOSTS = Set.of("127.0.0.1", "localhost", "[::1]");

	@FunctionalInterface
	private interface Handler {
		Object handle(Request request, Program program);
	}

	private record Route(String method, boolean needsProgram, Handler handler) {
	}

	private final ProgramProvider provider;
	private final GhidraAnalysisService service;
	private final EditReview.Policy writePolicy;
	private final EditReview reviews;
	private final ProgramRegistry programs;
	private final FindingsRepository findings = new FindingsRepository();
	private final Map<String, Route> routes = new LinkedHashMap<>();
	private HttpServer server;
	private ExecutorService executor;

	public BackendHttpServer(ProgramProvider provider) {
		this.provider = provider;
		this.service = new GhidraAnalysisService(provider::runWrite);
		this.writePolicy = EditReview.Policy.configured();
		this.reviews = new EditReview(service, writePolicy);
		this.programs = new ProgramRegistry(provider, writePolicy);
		registerRoutes();
	}

	/** Starts listening on 127.0.0.1. Pass port 0 to pick a free port. */
	public synchronized void start(int port) throws IOException {
		stop();
		server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
		server.createContext("/", this::dispatch);
		executor = Executors.newSingleThreadExecutor(r -> {
			Thread t = new Thread(r, "GhidraMCP-HTTP");
			t.setDaemon(true);
			return t;
		});
		server.setExecutor(executor);
		server.start();
		Msg.info(this, "GhidraMCP backend listening on 127.0.0.1:" + getPort());
	}

	public synchronized int getPort() {
		return server != null ? server.getAddress().getPort() : -1;
	}

	public synchronized void stop() {
		if (server != null) {
			server.stop(1);
			server = null;
		}
		if (executor != null) {
			executor.shutdownNow();
			executor = null;
		}
	}

	private void registerRoutes() {
		TaskMonitor monitor = TaskMonitor.DUMMY;

		routes.put("/health", new Route("GET", false, (q, p) -> health(p)));
		routes.put("/programs", new Route("GET", false, (q, p) -> programs.list()));
		post("/inventory_selection", (q, p) -> com.lauriewired.ghidramcp.core.FunctionInventory.select(
			p, findings, q.optional("addresses") == null ? null : q.stringList("addresses", 1000),
			q.optional("block"), q.flag("include_thunks"), q.flag("code_only")));
		get("/analysis_context", (q, p) -> com.lauriewired.ghidramcp.core.AnalysisContext.describe(p));
		get("/anchor_observation", (q, p) -> com.lauriewired.ghidramcp.core.AnalysisContext.observe(p, q.required("address")));
		get("/program_info", (q, p) -> service.getProgramInfo(p));

		get("/functions", (q, p) -> service.listFunctions(p, q.optional("filter"), q.offset(), q.limit(100)));
		get("/classes", (q, p) -> service.listClasses(p, q.offset(), q.limit(100)));
		get("/namespaces", (q, p) -> service.listNamespaces(p, q.offset(), q.limit(100)));
		get("/segments", (q, p) -> service.listSegments(p, q.offset(), q.limit(100)));
		get("/imports", (q, p) -> service.listImports(p, q.offset(), q.limit(100)));
		get("/exports", (q, p) -> service.listExports(p, q.offset(), q.limit(100)));
		get("/data", (q, p) -> service.listDefinedData(p, q.offset(), q.limit(100)));
		get("/strings", (q, p) -> service.listStrings(p, q.optional("filter"), q.offset(), q.limit(200)));

		get("/function_snapshot", (q, p) -> FunctionSnapshots.read(service, p, q.required("address"),
			Math.min(512, q.intParam("block_limit", 256)), Math.min(1200, q.intParam("edge_limit", 512)),
			monitor));
		get("/function_annotations", (q, p) -> FunctionSnapshots.annotations(p, q.required("address")));
		post("/resolve_function_entries", (q, p) -> FunctionSnapshots.resolve(p, q.stringList("addresses", 250)));

		get("/function_analysis", (q, p) -> service.analyzeFunction(p, q.required("address"),
			q.flag("include_pseudocode"), q.intParam("range_limit", 100),
			q.intParam("call_limit", 100), q.intParam("reference_limit", 100),
			q.intParam("code_limit", 20000), monitor));
		get("/function_cfg", (q, p) -> ListingAnalysis.cfg(p, q.required("address"),
			q.intParam("block_limit", 256), q.intParam("edge_limit", 512), monitor));
		get("/find_bytes", (q, p) -> ListingAnalysis.findBytes(p, q.required("pattern"),
			q.optional("mask"), q.optional("start"), q.optional("end"), q.optional("block"),
			q.limit(100), monitor));
		get("/function", (q, p) -> service.getFunction(p, q.required("address")));
		get("/current_address", (q, p) -> Map.of("address", provider.getCurrentAddress(p).toString()));
		get("/current_function", (q, p) -> service.getFunctionContaining(p, provider.getCurrentAddress(p)));
		get("/decompile", (q, p) -> service.decompileByName(p, q.required("name"), monitor));
		get("/decompile_function", (q, p) -> service.decompileByAddress(p, q.required("address"), monitor));
		get("/disassemble_function", (q, p) -> service.disassemble(p, q.required("address"), q.offset(), q.limit(500)));

		get("/xrefs_to", (q, p) -> service.getXrefsTo(p, q.required("address"), q.offset(), q.limit(100)));
		get("/xrefs_from", (q, p) -> service.getXrefsFrom(p, q.required("address"), q.offset(), q.limit(100)));
		get("/function_xrefs", (q, p) -> service.getFunctionXrefs(p, q.optional("name"), q.optional("address"), q.offset(), q.limit(100)));
		get("/function_calls", (q, p) -> q.optional("depth") == null && q.optional("node_limit") == null
			? service.getFunctionCalls(p, q.required("address"), q.optional("direction"), q.offset(), q.limit(100))
			: service.traverseCalls(p, q.required("address"), q.optional("direction"), q.offset(), q.limit(100),
				q.intParam("depth", 1), q.intParam("node_limit", 100)));
		get("/pcode", (q, p) -> PcodeAnalysis.read(p, q.required("start"), q.optional("end"),
			q.required("view"), q.offset(), q.limit(100), monitor));
		get("/trace_value", (q, p) -> PcodeAnalysis.trace(p, q.required("function_address"),
			q.required("operation"), q.required("operand"), q.intParam("depth", 16),
			q.intParam("node_limit", 250), q.intParam("time_ms", 1000), monitor));
		get("/infer_struct_fields", (q, p) -> PcodeAnalysis.infer(p, q.required("function_address"),
			q.required("operation"), q.required("operand"), q.intParam("depth", 16),
			q.intParam("node_limit", 250), q.intParam("time_ms", 1000), monitor));
		get("/stack_frame", (q, p) -> service.stackLayout(p, q.required("address"),
			q.flag("include_inferred"), q.limit(100), monitor));
		get("/read_memory", (q, p) -> service.readMemory(p, q.required("address"), q.intParam("length", 64)));

		get("/finding", (q, p) -> findings.get(p, q.required("id")));
		get("/findings", (q, p) -> findings.search(p, q.optional("query"), q.optional("address"),
			q.optional("status"), q.offset(), q.limit(50), q.flag("legacy")));
		get("/export_findings", (q, p) -> findings.export(p, q.optional("status"), q.offset(), q.limit(50)));
		post("/create_finding", (q, p) -> findings.create(p, q.required("address"),
			q.required("title"), q.required("body"), q.required("author"), q.optional("evidence"), q.optional("artifacts")));
		post("/review_finding", (q, p) -> findings.review(p, q.required("id"),
			q.required("status"), q.required("reviewer")));

		get("/data_types", (q, p) -> ProgramTypes.list(p, q.optional("filter"), q.offset(), q.limit(100)));
		get("/data_type", (q, p) -> ProgramTypes.inspect(ProgramTypes.byPath(p, q.required("path"))));
		post("/preview_edits", (q, p) -> reviews.preview(p, q.required("operations"), provider.getDataTypeService()));
		post("/apply_edits", (q, p) -> reviews.apply(p, q.required("preview_id")));
		post("/discard_edits", (q, p) -> Map.of("discarded", reviews.discard(p, q.required("preview_id"))));

		directPost("/rename_function", (q, p) -> service.renameFunctionByName(p, q.required("old_name"), q.required("new_name")));
		directPost("/rename_function_by_address", (q, p) -> service.renameFunctionByAddress(p, q.required("function_address"), q.required("new_name")));
		directPost("/rename_data", (q, p) -> service.renameData(p, q.required("address"), q.required("new_name")));
		directPost("/rename_variable", (q, p) -> service.renameVariable(p, q.optional("function_name"), q.optional("function_address"), q.required("old_name"), q.required("new_name"), monitor));
		directPost("/set_decompiler_comment", (q, p) -> service.setComment(p, q.required("address"), q.present("comment"), CommentType.PRE));
		directPost("/set_disassembly_comment", (q, p) -> service.setComment(p, q.required("address"), q.present("comment"), CommentType.EOL));
		directPost("/set_function_prototype", (q, p) -> service.setFunctionPrototype(p, q.required("function_address"), q.required("prototype"), provider.getDataTypeService(), monitor));
		directPost("/set_local_variable_type", (q, p) -> service.setLocalVariableType(p, q.required("function_address"), q.required("variable_name"), q.required("new_type"), monitor));
	}

	private void get(String path, Handler handler) {
		routes.put(path, new Route("GET", true, handler));
	}

	private void post(String path, Handler handler) {
		routes.put(path, new Route("POST", true, handler));
	}

	private void directPost(String path, Handler handler) {
		post(path, (request, program) -> {
			writePolicy.requireDirect();
			return handler.handle(request, program);
		});
	}


	private Map<String, Object> health(Program program) {
		Map<String, Object> health = new LinkedHashMap<>();
		health.put("status", "ok");
		health.put("version", VERSION);
		health.put("api_build", "agent-workflows-v1");
		health.put("ghidra_version", Application.getApplicationVersion());
		health.put("mode", provider.mode());
		health.put("write_policy", writePolicy.wireName());
		health.put("capabilities", new TreeSet<>(provider.capabilities()));
		if (program != null) {
			Map<String, Object> info = new LinkedHashMap<>();
			info.put("name", program.getName());
			info.put("sha256", program.getExecutableSHA256());
			info.put("image_base", program.getImageBase().toString());
			health.put("program_id", programs.idOf(program));
			info.put("project_path",
				program.getDomainFile() != null ? program.getDomainFile().getPathname() : null);
			info.put("language_id", program.getLanguageID().toString());
			health.put("program", info);
		}
		else {
			health.put("program", null);
		}
		return health;
	}

	private void dispatch(HttpExchange exchange) throws IOException {
		try {
			// Browsers attach an Origin header and DNS-rebound requests carry a foreign Host.
			if (exchange.getRequestHeaders().containsKey("Origin") || !hostAllowed(exchange)) {
				throw new McpException("FORBIDDEN", 403, "Cross-origin requests are not allowed");
			}
			String path = exchange.getRequestURI().getPath();
			if (path.length() > 1 && path.endsWith("/")) {
				path = path.substring(0, path.length() - 1);
			}
			Route route = routes.get(path);
			if (route == null) {
				throw new McpException("UNKNOWN_ENDPOINT", 404, "Unknown endpoint: " + path);
			}
			if (!route.method().equalsIgnoreCase(exchange.getRequestMethod())) {
				throw new McpException("METHOD_NOT_ALLOWED", 405,
					path + " requires " + route.method());
			}
			Request request = Request.parse(exchange);
			if (path.equals("/programs")) {
				send(exchange, 200, Json.success(programs.list()));
				return;
			}
			try (ProgramRegistry.Lease lease = programs.lease(request.optional("program_id"))) {
				Program program = lease.program();
				if (route.needsProgram() && program == null) {
					throw McpException.noProgram();
				}
				send(exchange, 200, Json.success(route.handler().handle(request, program)));
			}
		}
		catch (McpException e) {
			send(exchange, e.status(), Json.error(e.code(), e.getMessage()));
		}
		catch (Throwable t) {
			Msg.error(this, "GhidraMCP request failed", t);
			String message = t.getMessage() != null ? t.getMessage() : t.getClass().getName();
			send(exchange, 500, Json.error("INTERNAL_ERROR", message));
		}
	}

	private static boolean hostAllowed(HttpExchange exchange) {
		String host = exchange.getRequestHeaders().getFirst("Host");
		if (host == null) {
			return true;
		}
		int colon = host.lastIndexOf(':');
		if (colon > 0 && host.indexOf(']') < colon) {
			host = host.substring(0, colon);
		}
		return ALLOWED_HOSTS.contains(host.toLowerCase());
	}

	private static void send(HttpExchange exchange, int status, String json) throws IOException {
		byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
		exchange.sendResponseHeaders(status, bytes.length);
		try (OutputStream os = exchange.getResponseBody()) {
			os.write(bytes);
		}
	}
}
