"""Portable project handoffs. All live reads are pinned to a single program."""
import hashlib
import json
from . import artifacts
import re

from .backend import BackendError

FORMAT = "ghidramcp.handoff.v1"


def digest(value):
    canonical = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def checked_text(value, label):
    if not isinstance(value, str) or not value.strip() or len(value) > 8000:
        raise ValueError(f"{label} must contain 1 to 8000 characters")
    return value


def get(backend, target, endpoint, **params):
    return backend.request("GET", endpoint, dict(program_id=target, **params))


def capture_finding(backend, target, finding_id):
    finding = get(backend, target, "finding", id=finding_id)
    addresses = dict.fromkeys([finding["address"]] + [e["address"] for e in finding["evidence"]])
    if None in addresses:
        raise BackendError("UNRESOLVED_ANCHOR", "A finding anchor cannot be resolved in this program.")
    anchors = [get(backend, target, "anchor_observation", address=a) for a in addresses if a]
    if finding.get("profile_id") is None:
        finding.pop("profile_id", None)
    attachments = finding.get("artifacts", [])
    if not attachments:
        finding.pop("artifacts", None)  # Preserve digests from v1 address-only handoffs.
    return {**({"artifacts": attachments} if attachments else {}), "id": finding_id, "digest": digest(finding), "review_status": finding["status"],
            "anchors": anchors, "address": finding["address"]}


def create(backend, program_id, finding_ids, observation, open_question, next_check):
    if not program_id or not 1 <= len(finding_ids) <= 32 or len(set(finding_ids)) != len(finding_ids):
        raise ValueError("Supply an explicit target and 1 to 32 distinct finding IDs")
    brief = {k: checked_text(v, k) for k, v in
             (("observation", observation), ("open_question", open_question), ("next_check", next_check))}
    ctx = get(backend, program_id, "analysis_context")
    findings = [capture_finding(backend, program_id, i) for i in finding_ids]
    if ctx["revision"] != get(backend, program_id, "analysis_context")["revision"]:
        raise ValueError("Project changed while capturing the handoff. Retry.")
    return {"format": FORMAT, "identity": ctx["identity"], "project_name": ctx["name"],
            "unsaved_at_capture": ctx["unsaved"], "findings": findings, "brief": brief}


def outcome(status, action, **facts):
    return {"status": status, "next_action": action, **facts}


def resume(backend, manifest, program_id, binary_path, artifact_paths=None):
    if manifest.get("format") != FORMAT:
        return outcome("unsupported_version", "Use a client supporting the manifest version.")
    identity = manifest.get("identity", {})
    binary = identity.get("binary", {}) if isinstance(identity, dict) else {}
    sha = binary.get("sha256") if isinstance(binary, dict) else None
    rows = manifest.get("findings")
    if program_id is not None and binary_path is not None:
        raise ValueError("Select a live program or a local file, not both")
    if (not isinstance(sha, str) or not re.fullmatch("[0-9a-f]{64}", sha)
            or not isinstance(rows, list) or not 1 <= len(rows) <= 32
            or not all(isinstance(row, dict) and isinstance(row.get("id"), str) for row in rows)):
        raise ValueError("Invalid handoff identity or findings")
    try:
        if not program_id:
            catalog = backend.request("GET", "programs")
            matches = [p["program_id"] for p in catalog["programs"] if p.get("sha256") == sha]
            if binary_path is None:
                matches = [pid for pid in matches if get(backend, pid, "analysis_context")["identity"] == identity]
            if binary_path is None and len(matches) > 1:
                return outcome("ambiguous", "Select a program_id.", candidates=matches)
            if binary_path is None and matches:
                program_id = matches[0]
            elif hasattr(backend, "handoff_candidate"):
                candidate = backend.handoff_candidate(manifest, binary_path)
                program_id = candidate["program_id"]
                if candidate["status"] != "ready":
                    return outcome(candidate["status"], "Poll get_binary_status, then resume with this ID.",
                                   program_id=program_id)
            else:
                return outcome("missing_project", "Open the saved project and supply its program_id.")
        ctx = get(backend, program_id, "analysis_context")
        if ctx["identity"] != identity:
            return outcome("target_mismatch", "Select the project matching the manifest.",
                           program_id=program_id, observed=ctx["identity"])
        checks = []
        for expected in rows:
            try:
                actual = capture_finding(backend, program_id, expected["id"])
                if actual != expected:
                    status = "changed"
                elif not actual["anchors"] or any(not a["bytes_sha256"] for a in actual["anchors"]):
                    status = "unverified"
                else:
                    status = "verified"
                linked = artifacts.verify(actual.get("artifacts", []), artifact_paths or {})
                if status == "verified" and any(a["status"] != "verified" for a in linked):
                    status = "unverified"
                checks.append({"id": expected["id"], "status": status, "current": actual, "artifacts": linked})
            except BackendError as error:
                checks.append({"id": expected["id"], "status": error.code.lower(), "detail": error.message})
        if ctx["revision"] != get(backend, program_id, "analysis_context")["revision"]:
            return outcome("project_changed", "Repeat verification on the same target.", program_id=program_id)
        status = "verified" if all(c["status"] == "verified" for c in checks) else "needs_review"
        return {"status": status, "program_id": program_id, "identity": identity, "checks": checks,
                "recorded": manifest.get("brief"), "unsaved_now": ctx["unsaved"],
                "unsaved_at_capture": manifest.get("unsaved_at_capture")}
    except BackendError as error:
        status = "project_locked" if "locked" in error.message.lower() else error.code.lower()
        return outcome(status, "Check the project location, lock and worker status, then retry.",
                       program_id=program_id, detail=error.message)
