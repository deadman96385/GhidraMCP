import importlib.util
import json
import os
from pathlib import Path
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest


ROOT = Path(__file__).resolve().parent.parent


def pytest_addoption(parser):
    group = parser.getgroup("ghidra")
    group.addoption("--require-ghidra", action="store_true",
                    help="fail on missing Ghidra prerequisites or skipped tests")
    group.addoption("--ghidra-gui", action="store_true",
                    help="run CodeBrowser tests on the current display")


def _missing_ghidra():
    install = os.environ.get("GHIDRA_INSTALL_DIR")
    jar = Path(os.environ.get("GHIDRA_MCP_EXTENSION_JAR", ROOT / "extension/build/libs/GhidraMCP.jar"))
    missing = []
    if not install or not (Path(install) / "Ghidra").is_dir():
        missing.append("set GHIDRA_INSTALL_DIR to a Ghidra installation")
    if not jar.is_file():
        missing.append(f"build the extension JAR at {jar}")
    java_home = os.environ.get("JAVA_HOME")
    java = "java.exe" if os.name == "nt" else "java"
    if not java_home or not (Path(java_home) / "bin" / java).is_file():
        missing.append("set JAVA_HOME to the JDK used by Ghidra")
    if importlib.util.find_spec("pyghidra") is None:
        missing.append("install the headless dependencies")
    return missing


def pytest_collection_modifyitems(config, items):
    wants_gui = config.getoption("--ghidra-gui")
    if not wants_gui:
        deselected = [item for item in items if item.get_closest_marker("ghidra_gui")]
        items[:] = [item for item in items if not item.get_closest_marker("ghidra_gui")]
        if deselected:
            config.hook.pytest_deselected(items=deselected)
    ghidra_tests = [item for item in items if item.get_closest_marker("ghidra")]
    if config.getoption("--require-ghidra") and not ghidra_tests:
        raise pytest.UsageError("--require-ghidra requires selected Ghidra tests")
    missing = _missing_ghidra() if ghidra_tests else []
    if missing:
        reason = "; ".join(missing)
        if config.getoption("--require-ghidra"):
            raise pytest.UsageError(reason)
        for item in ghidra_tests:
            item.add_marker(pytest.mark.skip(reason=reason))


def pytest_sessionfinish(session, exitstatus):
    if not session.config.getoption("--require-ghidra"):
        return
    reports = session.config.pluginmanager.get_plugin("terminalreporter")
    if reports is not None and reports.stats.get("skipped"):
        reports.write_sep("=", "--require-ghidra rejected skipped tests")
        if exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture(scope="session", autouse=True)
def isolate_ghidra_state(tmp_path_factory):
    root = tmp_path_factory.mktemp("ghidra-state")
    with pytest.MonkeyPatch.context() as env:
        for key, name in (("XDG_CONFIG_HOME", "config"), ("XDG_CACHE_HOME", "cache")):
            path = root / name
            path.mkdir()
            env.setenv(key, str(path))
        env.setenv("GHIDRA_MCP_FINDINGS_DB", str(root / "findings.sqlite"))
        env.setenv("GHIDRA_MCP_WRITE_POLICY", "direct")
        yield


class FakeBackend:
    """A stand-in for the Java backend. `routes` maps path -> (status, body or callable)."""

    def __init__(self):
        self.routes: dict[str, tuple[int, object]] = {}
        self.requests: list[tuple[str, str, dict]] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self, method):
                parsed = urlparse(self.path)
                params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    body = self.rfile.read(length).decode()
                    params.update({k: v[0] for k, v in parse_qs(body).items()})
                fake.requests.append((method, parsed.path, params))
                status, payload = fake.routes.get(
                    parsed.path,
                    (404, {"success": False, "error": {"code": "UNKNOWN_ENDPOINT", "message": parsed.path}}),
                )
                if callable(payload):
                    payload = payload(params)
                raw = payload.encode() if isinstance(payload, str) else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def ok(self, path, data):
        self.routes[path] = (200, {"success": True, "data": data})

    def fail(self, path, status, code, message):
        self.routes[path] = (status, {"success": False, "error": {"code": code, "message": message}})

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake_backend():
    fake = FakeBackend()
    yield fake
    fake.close()
