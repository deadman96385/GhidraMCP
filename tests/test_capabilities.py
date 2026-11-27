from test_server import call
from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.server import create_server


def test_capabilities_follow_selected_backend(fake_backend):
    backend = create_server(GhidraBackend(fake_backend.url))
    for mode, policy in [("headless", "review"), ("gui", "direct")]:
        fake_backend.ok("/health", {"mode": mode, "program": {"name": "sample"},
                                   "write_policy": policy, "api_build": "agent-workflows-v1"})
        report = call(backend, "get_session_capabilities", detailed=True)
        assert report["status"] == "ready"
        assert ("get_current_function" in report["tools"]["available"]) == (mode == "gui")
        assert ("rename_data" in report["tools"]["available"]) == (policy == "direct")
    fake_backend.ok("/health", {"mode": "gui", "program": None})
    assert call(backend, "get_session_capabilities")["status"] == "no_program"
    fake_backend.fail("/health", 503, "BACKEND_UNAVAILABLE", "offline")
    assert call(backend, "get_session_capabilities")["status"] == "backend_unavailable"
