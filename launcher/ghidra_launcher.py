"""Local session controls for the GhidraMCP tools.

The parent speaks MCP over stdio. A child owns each headless JVM and saves its
project on a close request or parent-pipe EOF. Binary files are never executed.
"""
from __future__ import annotations

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from ghidra_mcp.backend import BackendError, DeferredBackend, GhidraBackend
from ghidra_mcp.server import create_server
from ghidra_mcp import profiles
from mcp.server.fastmcp.exceptions import ToolError

ROOT = Path.home() / ".ghidramcp"
GHIDRA = Path(os.environ["GHIDRA_INSTALL_DIR"]) if os.environ.get("GHIDRA_INSTALL_DIR") else None
JAVA = Path(os.environ["JAVA_HOME"]) if os.environ.get("JAVA_HOME") else None
LOG = logging.getLogger("ghidra_launcher")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def snapshot(path: str, state_dir: Path) -> dict:
    """Copy once, then name the persistent project by the copied bytes and filename."""
    source = Path(path).expanduser()
    if not source.is_absolute():
        raise BackendError("INVALID_PATH", "Use an absolute path to the binary.")
    source = source.resolve(strict=True)
    if not source.is_file() or source.stat().st_size == 0:
        raise BackendError("INVALID_PATH", "The binary must be a nonempty regular file.")
    state_dir.mkdir(parents=True, exist_ok=True)
    state_dir = state_dir.resolve()
    stage = Path(tempfile.mkdtemp(prefix=".import-", dir=state_dir))
    try:
        (stage / "binary").mkdir()
        copied = stage / "binary" / source.name
        before = source.stat()
        digest = hashlib.sha256()
        with source.open("rb") as src, copied.open("xb") as dst:
            while chunk := src.read(1024 * 1024):
                digest.update(chunk)
                dst.write(chunk)
        after = source.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise BackendError("BINARY_CHANGED", "The source changed while copying; retry when it is stable.")
        checksum = digest.hexdigest()
        name_key = hashlib.sha256(source.name.encode("utf-8")).hexdigest()[:16]
        cache = state_dir / f"{checksum}-{name_key}"
        try:
            stage.rename(cache)
        except OSError:
            # Another client may have published the identical snapshot first.
            existing = cache / "binary" / source.name
            if not existing.is_file() or sha256(existing) != checksum:
                raise
        return {
            "path": str(source), "sha256": checksum,
            "snapshot": str(cache / "binary" / source.name),
            "project_dir": str(cache / "project"), "project_name": "analysis",
        }
    finally:
        if stage.exists():
            # Only remove the temporary directory allocated above, never a project.
            resolved = stage.resolve()
            if resolved.parent != state_dir or not resolved.name.startswith(".import-"):
                raise RuntimeError("Refusing to remove an unexpected staging directory")
            shutil.rmtree(resolved)


class ManagedSession:
    def __init__(self, details: dict, ghidra: Path, java: Path):
        self.details = {**details, "program_id": f"headless-{uuid.uuid4()}"}
        self.state = "loading"
        self.error = None
        self.saved = None
        self.backend = None
        self.program = None
        self.write_policy = None
        self.closing = False
        self.lock = threading.Lock()
        self.finished = threading.Event()
        logs = Path(details["project_dir"]).parent / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        self.log_path = logs / f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}.log"
        env = dict(os.environ)
        if java is not None:
            env["JAVA_HOME"] = str(java)
        if ghidra is not None:
            env["GHIDRA_INSTALL_DIR"] = str(ghidra)
        command = [sys.executable, "-u", str(Path(__file__).resolve()), "--worker",
                   "--binary", details["snapshot"], "--project", details["project_dir"]]
        if ghidra is not None:
            command.extend(["--ghidra-install-dir", str(ghidra)])
        if java is not None:
            command.extend(["--java-home", str(java)])
        if details.get("import_profile"):
            command.extend(["--import-profile", json.dumps(details["import_profile"])])
        with self.log_path.open("w", encoding="utf-8") as log:
            self.process = subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                text=True, encoding="utf-8", env=env,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
        threading.Thread(target=self._read_events, daemon=True, name="ghidra-worker-events").start()

    def _read_events(self):
        try:
            for line in self.process.stdout:
                event = json.loads(line)
                with self.lock:
                    if event["event"] == "ready" and not self.closing:
                        self.backend = GhidraBackend(event["url"])
                        self.program = event["program"]
                        self.write_policy = event.get("write_policy")
                        self.state = "ready"
                    elif event["event"] == "failed":
                        self.error = event["error"]
                        self.state = "failed"
                    elif event["event"] == "closed":
                        self.saved = event["saved"]
                        if not self.saved:
                            self.error = event.get("error", "Project save failed")
        except Exception as exc:
            with self.lock:
                self.error = f"Worker communication failed: {exc}"
            # A broken control channel must not leave an unattended worker running.
            if self.process.stdin:
                self.process.stdin.close()
        finally:
            self.process.wait()
            self.process.stdout.close()
            with self.lock:
                if self.closing and self.saved is True and self.process.returncode == 0:
                    self.state = "closed"
                else:
                    self.state = "failed"
                    self.error = self.error or f"Headless worker exited ({self.process.returncode}); see {self.log_path}"
            self.finished.set()

    def status(self) -> dict:
        with self.lock:
            result = {"mode": "headless", "status": self.state, **self.details,
                      "pid": self.process.pid, "log": str(self.log_path), "saved": self.saved}
            if self.program is not None:
                result["program"] = self.program
            if self.error:
                result["error"] = self.error
            return result

    def request(self, method, endpoint, params):
        with self.lock:
            state, backend, error = self.state, self.backend, self.error
        if state != "ready":
            raise BackendError("BINARY_" + state.upper(), error or
                               "Use get_binary_status to check loading/closing. No analysis call was sent.")
        if endpoint in {"current_address", "current_function"}:
            raise BackendError("GUI_ONLY", "This target is headless and has no cursor. Use address-based tools.")
        return backend.request(method, endpoint, params)

    def close(self, timeout: float = 30) -> bool:
        with self.lock:
            if not self.closing and not self.finished.is_set():
                self.closing = True
                self.state = "closing"
                try:
                    self.process.stdin.close()  # EOF cancels loading, saves, and releases the project.
                except OSError:
                    pass
        if not self.finished.wait(timeout):
            return False
        if self.saved is not True:
            raise BackendError("SAVE_UNCONFIRMED", self.error or f"Check {self.log_path}")
        return True


class SwitchingBackend:
    """Route optional live program IDs while preserving the default switching behavior."""
    MAX_WORKERS = 8

    def __init__(self, gui_url: str, state_dir: Path, ghidra: Path, java: Path):
        self.gui = GhidraBackend(gui_url)
        self.state_dir, self.ghidra, self.java = state_dir, ghidra, java
        self.active: ManagedSession | None = None
        self.workers: dict[str, ManagedSession] = {}
        self.failure: dict | None = None
        self.lock = threading.RLock()

    def _worker(self, program_id: str) -> ManagedSession:
        worker = self.workers.get(program_id)
        if worker is None:
            raise BackendError("PROGRAM_NOT_FOUND", "The selected headless program is closed or unknown.")
        return worker

    def _programs(self) -> dict:
        try:
            gui = self.gui.get("programs")
            if not isinstance(gui, dict) or not isinstance(gui.get("programs"), list):
                raise BackendError("BAD_RESPONSE", "Invalid GUI program catalog")
        except BackendError as exc:
            if exc.code not in {"BACKEND_UNAVAILABLE", "UNKNOWN_ENDPOINT", "BAD_RESPONSE", "BACKEND_TIMEOUT"}:
                raise
            gui = {"programs": [], "default_program_id": None}
        programs = list(gui["programs"])
        sessions = []
        for program_id, worker in self.workers.items():
            status = worker.status()
            sessions.append({"program_id": program_id, "status": status["status"],
                             "error": status.get("error")})
            if status["status"] != "ready":
                continue
            program = status["program"]
            programs.append({
                "program_id": program_id, "mode": "headless", "active": worker is self.active,
                "name": program["name"], "project_path": program.get("project_path"),
                "sha256": program.get("sha256") or status["sha256"],
                "language_id": program.get("language_id"), "compiler_spec": program.get("compiler_spec"),
                "image_base": program.get("image_base"), "write_policy": worker.write_policy,
            })
        if self.active is not None:
            default = self.active.details["program_id"]
        else:
            default = None if self.failure else gui.get("default_program_id")
        for program in programs:
            program["active"] = program["program_id"] == default
        return {"programs": programs, "default_program_id": default, "sessions": sessions}

    def request(self, method, endpoint, params=None):
        params = dict(params or {})
        program_id = params.pop("program_id", None)
        with self.lock:
            if endpoint == "programs":
                return self._programs()
            if program_id is not None:
                if program_id.startswith("headless-"):
                    return self._worker(program_id).request(method, endpoint, params)
                return self.gui.request(method, endpoint, {**params, "program_id": program_id})
            if self.active is not None:
                data = self.active.request(method, endpoint, params)
                if endpoint == "health":
                    data = {**data, "program_id": self.active.details["program_id"]}
                return data
            if self.failure is not None:
                raise BackendError("HEADLESS_FAILED", self.failure["error"])
            return self.gui.request(method, endpoint, params)

    def status(self, program_id: str | None = None):
        with self.lock:
            if program_id is not None:
                return self._worker(program_id).status()
            if self.active is not None:
                return self.active.status()
            if self.failure is not None:
                return dict(self.failure)
            health = self.gui.health()
            return {"mode": "gui", "status": "ready" if health and health.get("program") else "unavailable",
                    "backend_url": self.gui.base_url, "health": health}

    def _remove(self, worker: ManagedSession) -> None:
        self.workers.pop(worker.details["program_id"], None)
        if self.active is worker:
            self.active = None

    def handoff_candidate(self, manifest, binary_path):
        checksum = manifest["identity"]["binary"]["sha256"]
        name = manifest.get("project_name", "")
        if not isinstance(name, str) or not name or Path(name).name != name or name in {".", ".."}:
            raise BackendError("INVALID_MANIFEST", "Invalid project filename.")
        if binary_path is None:
            name_key = hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]
            binary_path = self.state_dir / f"{checksum}-{name_key}" / "binary" / name
            if not binary_path.is_file():
                raise BackendError("MISSING_PROJECT", "Supply a binary path or open the saved GUI project.")
        saved_profile = manifest["identity"].get("import_profile")
        if saved_profile is not None:
            if not isinstance(saved_profile, dict) or profiles.profile_id(saved_profile) != manifest["identity"].get("profile_id"):
                raise BackendError("INVALID_MANIFEST", "Inconsistent import profile identity.")
        return self.open(str(binary_path), keep_open=True, expected_hash=checksum, select=False,
                         resume_profile=saved_profile)

    def open(self, path: str, keep_open: bool = False, *, expected_hash=None, select=True, import_profile=None, resume_profile=None):
        with self.lock:
            try:
                details = snapshot(path, self.state_dir)
            except (OSError, ValueError) as exc:
                raise BackendError("INVALID_PATH", str(exc)) from exc
            if expected_hash and details['sha256'] != expected_hash:
                raise BackendError('TARGET_MISMATCH', 'Input bytes differ from the handoff.')
            if import_profile is not None or resume_profile is not None:
                try:
                    profile = resume_profile if resume_profile is not None else profiles.canonical(
                        import_profile, Path(details["snapshot"]).stat().st_size, details["sha256"])
                except (ValueError, TypeError, KeyError, OSError) as error:
                    raise BackendError("INVALID_PROFILE", str(error)) from error
                folder = Path(details["project_dir"]).parent / "profiles" / profiles.profile_id(profile)
                if resume_profile is not None and not (folder / "project/analysis.gpr").is_file():
                    raise BackendError("MISSING_PROJECT", "Open the saved profile project explicitly.")
                details.update(project_dir=str(folder / "project"), import_profile=profile)
            candidate = None
            for worker in self.workers.values():
                status = worker.status()
                if status["project_dir"] != details["project_dir"]:
                    continue
                if status["status"] in {"ready", "loading"}:
                    candidate = worker
                    break
                if status["status"] == "closing":
                    raise BackendError("BINARY_CLOSING", "This project is still closing. Poll its status and retry.")
            if self.active is not None and self.active is not candidate and not keep_open:
                if not self.active.close():
                    raise BackendError("BINARY_CLOSING", "The previous project is still saving; poll its status and retry.")
                self._remove(self.active)

            if candidate is not None:
                if select:
                    self.active = candidate
                self.failure = None
                return {**candidate.status(), "reused": True}
            if len(self.workers) >= self.MAX_WORKERS:
                raise BackendError("WORKER_LIMIT", "Close a headless session before opening another.")

            try:
                worker = ManagedSession(details, self.ghidra, self.java)
            except OSError as exc:
                if self.active is None:
                    self.failure = {"mode": "headless", "status": "failed", **details, "error": str(exc)}
                raise BackendError("START_FAILED", str(exc)) from exc
            if select:
                self.active = worker
            self.workers[worker.details["program_id"]] = worker
            self.failure = None
            return {**worker.status(), "reused": False,
                    "next_step": "Poll get_binary_status with this program_id until ready."}

    def close(self, program_id: str | None = None):
        with self.lock:
            worker = self._worker(program_id) if program_id is not None else self.active
            previous = None
            if worker is not None:
                try:
                    if not worker.close():
                        return worker.status()
                except BackendError:
                    # Retire failed or unsuccessfully saved workers without claiming durability.
                    if worker.finished.is_set():
                        self._remove(worker)
                    raise
                previous = worker.status()
                self._remove(worker)
            if program_id is None:
                self.failure = None
            default_id = self.active.details["program_id"] if self.active is not None else None
            return {"mode": "headless" if default_id else "gui", "status": "closed",
                    "saved": previous["saved"] if previous else None, "closed_binary": previous,
                    "default_program_id": default_id,
                    "next_step": "Use list_programs or get_program_info to confirm the next target."}

    def shutdown(self):
        def save(worker):
            try:
                if not worker.close(timeout=120):
                    LOG.error("Worker is still closing after EOF: %s", worker.log_path)
            except Exception:
                LOG.exception("Could not confirm project save during shutdown")

        with self.lock:
            workers = list(self.workers.values())
            if workers:
                with ThreadPoolExecutor(max_workers=len(workers)) as executor:
                    list(executor.map(save, workers))


def run_worker(args):
    from ghidra_mcp.headless import HeadlessOptions, HeadlessSession, protect_stdout
    protect_stdout()  # JVM output must not corrupt the private JSON event pipe.
    if args.java_home is not None:
        os.environ["JAVA_HOME"] = str(args.java_home)
    if args.ghidra_install_dir is not None:
        os.environ["GHIDRA_INSTALL_DIR"] = str(args.ghidra_install_dir)
    backend = DeferredBackend(5, 90, 1)
    session = HeadlessSession(HeadlessOptions(
        binary=args.binary, project_dir=args.project, project_name="analysis",
        save=True, ghidra_install_dir=args.ghidra_install_dir,
        import_profile=json.loads(args.import_profile) if args.import_profile else None,
    ), backend)
    stopped = threading.Event()

    def emit(event):
        try:
            print(json.dumps(event), flush=True)
        except (BrokenPipeError, OSError):
            stopped.set()
            session.request_stop()

    def watch_parent():
        try:
            while os.read(sys.stdin.fileno(), 4096):
                pass  # Parent closes this pipe to request a clean shutdown.
        finally:
            stopped.set()
            session.request_stop()

    exit_code = 0
    try:
        session.start()
        # On Windows JVM startup can touch the CRT stdin descriptor. Do not hold
        # it in a blocking read until startup has completed.
        threading.Thread(target=watch_parent, daemon=True, name="parent-lifetime").start()
        if not stopped.is_set():
            session.load()
            if not stopped.is_set():
                emit({"event": "ready", "url": backend.base_url, "program": backend.get("program_info"),
                      "write_policy": backend.get("health").get("write_policy")})
                stopped.wait()
    except Exception as exc:
        if not stopped.is_set():
            LOG.exception("Headless load failed")
            emit({"event": "failed", "error": f"{type(exc).__name__}: {exc}"})
            exit_code = 1
    finally:
        try:
            session.close()
            emit({"event": "closed", "saved": True})
        except Exception as exc:
            LOG.exception("Headless save/close failed")
            emit({"event": "closed", "saved": False, "error": str(exc)})
            exit_code = 1
    # Ghidra can retain non-daemon JVM threads after its project is released.
    os._exit(exit_code)


def build_server(router):
    policy = os.environ.get("GHIDRA_MCP_WRITE_POLICY")
    if not policy:
        health = router.gui.health()
        policy = (health or {}).get("write_policy")
    server = create_server(router, capabilities=None, write_policy=policy)

    async def control(function, *args):
        try:
            return await asyncio.to_thread(function, *args)
        except BackendError as exc:
            raise ToolError(str(exc)) from exc

    @server.tool()
    async def open_binary(path: str, keep_open: bool = False, import_profile: dict | None = None) -> dict:
        """Open an absolute local binary path for headless Ghidra analysis; never execute it.
        Returns loading promptly. Poll get_binary_status until ready, then get_program_info.
        The new program becomes the default. Use keep_open to retain the previous worker and
        address both by program_id. By default switching saves and closes the previous target.
        Projects persist by file hash and filename, so reopen restores saved annotations.
        Close the same managed project in another client before opening it here.
        """
        return await control(lambda: router.open(path, keep_open, import_profile=import_profile))

    @server.tool()
    async def inspect_binary(path: str) -> dict:
        """Identify native, managed CLR, mixed-mode or unknown input from its headers."""
        return await asyncio.to_thread(profiles.inspect, path)

    @server.tool()
    async def get_binary_status(program_id: str | None = None) -> dict:
        """Check GUI/headless target, loading/ready/failed/closing state, source hash, project,
        log path and startup errors. Analysis calls fail while a headless target is not ready.
        """
        return await control(router.status, program_id)

    @server.tool()
    async def close_binary(program_id: str | None = None) -> dict:
        """Save and close one headless binary by program_id, or close the default worker.
        If still closing, poll its status and call again to confirm saved=true."""
        return await control(router.close, program_id)

    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-server", default="http://127.0.0.1:8080/")
    parser.add_argument("--state-dir", type=Path, default=ROOT / "managed-projects")
    parser.add_argument("--ghidra-install-dir", type=Path, default=GHIDRA)
    parser.add_argument("--java-home", type=Path, default=JAVA)
    parser.add_argument("--import-profile", help=argparse.SUPPRESS)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--binary", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--project", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    if args.worker:
        if args.binary is None or args.project is None:
            parser.error("Worker requires binary and project paths")
        run_worker(args)
    else:
        router = SwitchingBackend(args.ghidra_server, args.state_dir, args.ghidra_install_dir, args.java_home)
        try:
            build_server(router).run(transport="stdio")
        finally:
            router.shutdown()


if __name__ == "__main__":
    main()
