import pytest
from ghidra_mcp import inventory
from ghidra_mcp.backend import BackendError


class Fixture:
    identity = {"sha": "same"}
    entries = list("abcde")

    def request(self, method, route, params):
        if route == "inventory_selection":
            return {"identity": self.identity, "entries": self.entries, "reviewed": 1, "revision": 0, "version": "fixture"}
        if route == "analysis_context":
            return {"identity": self.identity, "revision": 0}
        assert route == "decompile_function"
        if params["address"] == "d":
            raise BackendError("DECOMPILE_FAILED", "timed out")
        return {"function": {"name": params["address"]}, "code": "sample", "truncated": params["address"] == "c"}


def test_resume_replay_and_coverage(tmp_path, monkeypatch):
    monkeypatch.setenv("GHIDRA_MCP_INVENTORY_DIR", str(tmp_path))
    backend = Fixture()
    run = inventory.start(backend, "target", None, None, False, True, True)
    key, cursor = run["inventory_id"], run["next_cursor"]
    first = inventory.advance(backend, key, cursor, 4, "target")
    assert first["counts"] == dict(complete=2, truncated=1, failed=0, timed_out=1, pending=1)
    assert (tmp_path / first["entries"][0]["artifact"]["path"]).read_text() == "sample"
    assert inventory.advance(Fixture(), key, cursor, 1, "fresh") == first
    tail = inventory.inspect(key, 4, 1)
    assert tail["entries"] == [{"address": "e", "status": "pending"}] and tail["next_offset"] is None
    assert inventory.inspect(key, 0, 2)["next_offset"] == 2
    last = inventory.advance(Fixture(), key, first["next_cursor"], 3, "fresh")
    assert last["counts"]["complete"] == 3 and last["total"] == 5 and last["reviewed_functions"] == 1
    with pytest.raises(ValueError):
        inventory.advance(backend, key, "different:0", 1, "target")
    backend.entries = []
    assert inventory.advance(backend, key, cursor, 1, "target")["status"] == "stale"
    assert len(inventory.inspect(key, 0, 25)["entries"]) == 5
    empty = inventory.start(backend, "target", [], None, False, True, False)
    assert empty["total"] == 0 and empty["next_cursor"] is None
