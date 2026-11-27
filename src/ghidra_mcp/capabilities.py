"""Describe the intersection of client discovery and the selected Ghidra backend."""
from . import __version__
from .backend import BackendError

LOCAL = {"get_function_inventory", "inspect_binary", "open_binary", "get_binary_status", "close_binary", "get_session_capabilities"}
REVIEWS = {"preview_edits", "apply_edits", "discard_edits", "preview_annotation_transfer"}


def describe(backend, registered, program_id, detailed, direct_edits, cursor_tools):
    try:
        health = backend.request("GET", "health", {"program_id": program_id})
        status = "ready" if health.get("program") else "no_program"
    except BackendError as error:
        health = {}
        status = error.code.lower()
    policy = health.get("write_policy")
    report = {"client_version": __version__, "client_build": "agent-workflows-v1",
              "extension_version": health.get("version"), "extension_build": health.get("api_build"),
              "ghidra_version": health.get("ghidra_version"), "mode": health.get("mode"),
              "program": health.get("program"), "program_id": program_id or health.get("program_id"),
              "status": status, "write_policy": policy}
    groups = {}
    for name in sorted(registered):
        if name in LOCAL:
            reason = "available"
        elif name == "list_programs" and status == "no_program":
            reason = "available" if health.get("api_build") else "unknown_backend_support"
        elif status != "ready":
            reason = status
        elif name in cursor_tools and health.get("mode") == "headless":
            reason = "gui_only"
        elif (name in direct_edits and policy in {"read_only", "review"}) or (name in REVIEWS and policy == "read_only"):
            reason = "write_policy"
        elif health.get("api_build") != "agent-workflows-v1":
            reason = "unknown_backend_support"
        else:
            reason = "available"
        groups.setdefault(reason, []).append(name)
    report["tool_counts"] = {key: len(names) for key, names in groups.items()}
    if detailed:
        report["tools"] = groups
    return report
