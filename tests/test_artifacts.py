from hashlib import sha256
import struct

from ghidra_mcp.artifacts import verify


def test_independent_artifacts_and_locators(tmp_path):
    log = tmp_path / "moved.log"
    log.write_bytes(b"one\ntwo\n")
    entry = {"name": "log", "sha256": sha256(log.read_bytes()).hexdigest(),
             "locator": {"type": "lines.v1", "start": 2, "end": 2}}
    changed = {**entry, "name": "map", "sha256": "0" * 64}
    paths = {"log": str(log), "map": str(log)}
    assert [r["status"] for r in verify([entry, changed], paths)] == ["verified", "changed"]
    entry["locator"]["end"] = 3
    assert verify([entry], paths)[0]["status"] == "unresolved_locator"
    assert verify([entry], {})[0]["status"] == "missing"


def test_classic_capture_frame(tmp_path):
    path = tmp_path / "sample.pcap"
    path.write_bytes(bytes.fromhex("d4c3b2a1") + bytes(20) + struct.pack("<IIII", 0, 0, 2, 2) + b"ab")
    ref = {"name": "capture", "sha256": sha256(path.read_bytes()).hexdigest(),
           "locator": {"type": "pcap-frame.v1", "frame": 1}}
    assert verify([ref], {"capture": path})[0]["status"] == "verified"
    ref["locator"]["frame"] = 2
    assert verify([ref], {"capture": path})[0]["status"] == "unresolved_locator"
