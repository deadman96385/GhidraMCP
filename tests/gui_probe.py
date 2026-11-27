"""Subprocess entry point for the CodeBrowser integration check."""

import json
import os
from pathlib import Path
import sys
import threading
import traceback

import jpype
from pyghidra.launcher import GuiPyGhidraLauncher, HeadlessPyGhidraLauncher

from fixtures.two_builds import BRANCH, generate
from ghidra_mcp.backend import BackendError, GhidraBackend
from ghidra_mcp.comparison import compare_functions, import_matches

J = jpype.JClass
PROJECT = "McpRegression"


def configure(launcher, directory):
    launcher.add_vmargs("-Dghidra.extensions.classpath.restricted=true",
                        f"-Dapplication.settingsdir={directory / 'settings'}")
    launcher.add_class_files(os.environ["GHIDRA_MCP_EXTENSION_JAR"])


def prepare(directory):
    reference, target, _ = generate(directory / "inputs")
    launcher = HeadlessPyGhidraLauncher(install_dir=Path(os.environ["GHIDRA_INSTALL_DIR"]))
    configure(launcher, directory)
    launcher.start()
    scripts = J("ghidra.app.script.GhidraScriptUtil")
    scripts.acquireBundleHostReference()
    project = J("ghidra.base.project.GhidraProject").createProject(str(directory), PROJECT, False)
    try:
        for name, filename in (("reference", reference), ("target", target)):
            program = project.importProgram(J("java.io.File")(str(filename)))
            project.analyze(program, True)
            tx = program.startTransaction("Mark fixture analyzed")
            J("ghidra.program.util.GhidraProgramUtilities").markProgramAnalyzed(program)
            program.endTransaction(tx, True)
            project.saveAs(program, "/", name, True)
    finally:
        project.close()
        scripts.releaseBundleHostReference()
    os._exit(0)


class TestCodeBrowserLauncher(GuiPyGhidraLauncher):
    """Initialize Ghidra's GUI services; the test opens its own disposable project."""

    def _launch(self):
        config = J("ghidra.framework.GhidraApplicationConfiguration")()
        config.setShowSplashScreen(False)
        J("ghidra.framework.Application").initializeApplication(self._layout, config)
        J("ghidra.base.help.GhidraHelpService").install()


def _on_edt(action):
    J("ghidra.util.Swing").runNow(jpype.JProxy("java.lang.Runnable", dict(run=action)))


def _open_tabs(ghidra_project):
    opened = {}

    def action():
        project = ghidra_project.getProject()
        front_end = J("ghidra.framework.main.FrontEndTool")(ghidra_project.getProjectManager())
        front_end.setActiveProject(project)
        data = project.getProjectData()
        files = J("java.util.ArrayList")()
        files.add(data.getFile("/reference"))
        tool = project.getToolServices().launchDefaultTool(files)
        manager = tool.getService(J("ghidra.app.services.ProgramManager").class_)
        reference = manager.getCurrentProgram()
        target = manager.openProgram(data.getFile("/target"))
        manager.setCurrentProgram(reference)
        opened.update(tool=tool, manager=manager, reference=reference, target=target)

    _on_edt(action)
    return opened


def _verify(directory):
    backend_server = None
    status = 1
    try:
        project = J("ghidra.base.project.GhidraProject").openProject(str(directory), PROJECT, True)
        opened = _open_tabs(project)
        backend_server = J("com.lauriewired.ghidramcp.http.BackendHttpServer")(
            J("com.lauriewired.ghidramcp.gui.GuiProgramProvider")(opened["tool"])
        )
        backend_server.start(0)
        backend = GhidraBackend(f"http://127.0.0.1:{backend_server.getPort()}")
        catalog = backend.get("programs")
        assert len(catalog["programs"]) == 2
        reference_id = catalog["default_program_id"]
        target_id = next(program["program_id"] for program in catalog["programs"]
                         if program["program_id"] != reference_id)
        assert backend.health()["write_policy"] == "review"
        assert backend.get("health", program_id=target_id)["program_id"] == target_id
        from ghidra_mcp import handoffs
        finding = backend.post("create_finding", program_id=reference_id, address=BRANCH,
                               title="GUI handoff", body="Pinned tab", author="GUI")
        brief = handoffs.create(backend, reference_id, [finding["id"]], "Observed entry", "Which tab?", "Reopen")
        assert handoffs.resume(backend, brief, target_id, None)["status"] == "target_mismatch"
        assert handoffs.resume(backend, brief, reference_id, None)["status"] == "verified"

        export = json.loads((directory / "inputs" / "matches.json").read_bytes())
        matches = import_matches(backend.get, backend.post, reference_id, target_id, export)
        assert all(row["status"] == "valid" for row in matches["matches"]), matches
        comparison = compare_functions(backend.get, reference_id, BRANCH, target_id, BRANCH, 5)
        assert comparison["constants"]["counts"] == {"changed": 1}, comparison

        old_name = backend.get("function", address=BRANCH, program_id=reference_id)["name"]
        try:
            backend.post("set_disassembly_comment", address=BRANCH, comment="blocked",
                         program_id=reference_id)
            raise AssertionError("Direct CodeBrowser mutation succeeded in review mode")
        except BackendError as error:
            assert error.code == "REVIEW_REQUIRED", error
        edits = json.dumps([
            {"operation": "rename_function_by_address", "function_address": BRANCH,
             "new_name": "reviewed_name"},
            {"operation": "set_disassembly_comment", "address": BRANCH, "comment": "reviewed note"},
        ])
        preview = backend.post("preview_edits", program_id=reference_id, operations=edits)
        _on_edt(lambda: opened["manager"].setCurrentProgram(opened["target"]))
        assert backend.get("programs")["default_program_id"] == target_id
        assert backend.post("apply_edits", program_id=reference_id, preview_id=preview["preview_id"])["needs_save"]
        assert backend.get("function", program_id=reference_id, address=BRANCH)["name"] == "reviewed_name"
        assert backend.get("function", address=BRANCH)["name"] == old_name
        _on_edt(opened["reference"].undo)
        restored = backend.post("preview_edits", program_id=reference_id, operations=edits)
        assert [item["before"] for item in restored["changes"]] == [
            item["before"] for item in preview["changes"]
        ]
        print("CodeBrowser comparison, target selection, review policy, and one-step undo passed", flush=True)
        status = 0
    except Exception:
        traceback.print_exc()
    finally:
        if backend_server is not None:
            backend_server.stop()
        os._exit(status)


if __name__ == "__main__":
    root = Path(sys.argv[2])
    watchdog = threading.Timer(120, lambda: os._exit(124))
    watchdog.daemon = True
    watchdog.start()
    if sys.argv[1] == "prepare":
        prepare(root)
    else:
        gui = TestCodeBrowserLauncher(install_dir=Path(os.environ["GHIDRA_INSTALL_DIR"]))
        configure(gui, root)
        gui.start()
        _verify(root)
