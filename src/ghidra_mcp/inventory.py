"""Persist explicit, bounded function inventories and replay committed pages across clients."""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import uuid

from .backend import BackendError
from .handoffs import digest, get


def now():
    return datetime.now(timezone.utc).isoformat()


def root_dir():
    explicit = os.environ.get("GHIDRA_MCP_INVENTORY_DIR")
    sidecar = os.environ.get("GHIDRA_MCP_FINDINGS_DB")
    if explicit:
        return Path(explicit).resolve()
    if sidecar:
        return Path(sidecar).resolve().with_suffix(".inventories")
    return Path.home() / ".ghidramcp" / "inventories"


def connect():
    root = root_dir()
    root.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(root / "inventories.sqlite", timeout=10)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, identity TEXT, scope TEXT,
            entries TEXT, membership TEXT, reviewed INTEGER, observed TEXT, code INTEGER,
            next_pos INTEGER DEFAULT 0, stale INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS entries(run TEXT, pos INTEGER, status TEXT, data TEXT,
            PRIMARY KEY(run,pos));
        CREATE TABLE IF NOT EXISTS pages(run TEXT, pos INTEGER, data TEXT, PRIMARY KEY(run,pos));
    """)
    return db


def target_id(backend, program_id):
    if program_id:
        return program_id
    catalog = backend.request("GET", "programs")
    if not catalog.get("default_program_id"):
        raise ValueError("Select an open program")
    return catalog["default_program_id"]


def selection(backend, target, scope):
    return backend.request("POST", "inventory_selection", {"program_id": target,
        "addresses": json.dumps(scope["addresses"]) if scope["addresses"] is not None else None,
        "block": scope["block"], "include_thunks": str(scope["include_thunks"]).lower(),
        "code_only": str(scope["code_only"]).lower()})


def counts(db, key, total):
    result = dict(complete=0, truncated=0, failed=0, timed_out=0)
    for state, n in db.execute("SELECT status,count(*) FROM entries WHERE run=? GROUP BY status", (key,)):
        result[state] = n
    result["pending"] = total - sum(result.values())
    return result


def start(backend, program_id, addresses, block, include_thunks, code_only, include_code):
    if addresses is not None and (block is not None or len(addresses) > 1000):
        raise ValueError("Select a block or up to 1000 entry addresses")
    target = target_id(backend, program_id)
    scope = dict(addresses=addresses, block=block, include_thunks=include_thunks, code_only=code_only)
    selected = selection(backend, target, scope)
    if selected.get("missing"):
        raise ValueError("Missing block or exact function entries: " + str(selected["missing"][:8]))
    entries = selected["entries"]
    identity = selected["identity"]
    key, captured = uuid.uuid4().hex, now()
    membership = digest(entries)
    with closing(connect()) as db, db:
        db.execute("INSERT INTO runs(id,identity,scope,entries,membership,reviewed,observed,code) VALUES(?,?,?,?,?,?,?,?)",
                   (key, json.dumps(identity), json.dumps(scope), json.dumps(entries), membership,
                    selected["reviewed"], captured, include_code))
        return {"inventory_id": key, "format": "ghidramcp.inventory.v1", "identity": identity,
                "selection": scope, "selection_sha256": membership, "total": len(entries),
                "counts": counts(db, key, len(entries)), "reviewed_functions": selected["reviewed"],
                "review_observed_at": captured, "external_functions_included": False,
                "next_cursor": key + ":0" if entries else None, "artifact_root": str(root_dir())}


def publish_code(code):
    content = code.encode("utf-8")
    checksum = hashlib.sha256(content).hexdigest()
    relative = Path("code") / (checksum + ".c")
    path = root_dir() / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != checksum:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temp = Path(output.name)
            output.write(content)
        try:
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)
    return {"sha256": checksum, "path": relative.as_posix()}


def entry_result(backend, target, entry, include_code, version):
    row = {"address": entry, "observed_at": now(), "analysis_version": version}
    try:
        result = get(backend, target, "decompile_function", address=entry)
        row.update(status="truncated" if result["truncated"] else "complete", name=result["function"]["name"])
        if include_code:
            row["artifact"] = publish_code(result["code"])
    except BackendError as error:
        if error.code in {"PROGRAM_NOT_FOUND", "BINARY_CLOSING", "BACKEND_UNAVAILABLE", "BINARY_FAILED"}:
            raise
        timeout = "timeout" in str(error).lower() or "timed out" in str(error).lower()
        row.update(status="timed_out" if timeout else "failed", error=str(error))
    return row


def advance(backend, key, cursor, limit, program_id):
    if not 1 <= limit <= 25 or not cursor.startswith(key + ":"):
        raise ValueError("Cursor must belong to this inventory, with a page size from 1 to 25")
    pos = int(cursor[len(key)+1:])
    if pos < 0 or str(pos) != cursor[len(key)+1:]:
        raise ValueError("Invalid cursor position")
    target = target_id(backend, program_id)
    with closing(connect()) as db:
        run = db.execute("SELECT * FROM runs WHERE id=?", (key,)).fetchone()
        if run is None:
            raise ValueError("Unknown inventory ID")
        entries = json.loads(run["entries"])
        scope = json.loads(run["scope"])
        identity = json.loads(run["identity"])
        selected = selection(backend, target, scope)
        if selected["identity"] != identity:
            return {"status": "target_mismatch", "inventory_id": key}
        if run["stale"] or selected.get("missing") or digest(selected["entries"]) != run["membership"]:
            with db:
                db.execute("UPDATE runs SET stale=1 WHERE id=?", (key,))
            return {"status": "stale", "inventory_id": key, "counts": counts(db, key, len(entries))}
        cached = db.execute("SELECT data FROM pages WHERE run=? AND pos=?", (key, pos)).fetchone()
        if cached:
            return json.loads(cached[0])
        if pos != run["next_pos"] or pos >= len(entries):
            raise ValueError("Use the next_cursor returned by this inventory")
        rows = []
        deadline = time.monotonic() + 12
        for entry in entries[pos:pos+limit]:
            rows.append(entry_result(backend, target, entry, run["code"], selected["version"]))
            if time.monotonic() >= deadline:
                break
        ctx = get(backend, target, "analysis_context")
        if ctx["revision"] != selected["revision"] or ctx["identity"] != identity:
            return {"status": "project_changed", "inventory_id": key, "retry_cursor": cursor}
        with db:
            db.execute("BEGIN IMMEDIATE")
            cached = db.execute("SELECT data FROM pages WHERE run=? AND pos=?", (key, pos)).fetchone()
            if cached:
                return json.loads(cached[0])
            if db.execute("SELECT stale FROM runs WHERE id=?", (key,)).fetchone()[0]:
                return {"status": "stale", "inventory_id": key}
            for index, row in enumerate(rows, pos):
                db.execute("INSERT INTO entries VALUES(?,?,?,?)", (key, index, row["status"], json.dumps(row)))
            end = pos + len(rows)
            page = {"inventory_id": key, "status": "complete" if end == len(entries) else "partial",
                    "next_cursor": f"{key}:{end}" if end < len(entries) else None, "entries": rows,
                    "counts": counts(db, key, len(entries)), "total": len(entries),
                    "reviewed_functions": run["reviewed"], "review_observed_at": run["observed"],
                    "artifact_root": str(root_dir())}
            db.execute("INSERT INTO pages VALUES(?,?,?)", (key, pos, json.dumps(page)))
            db.execute("UPDATE runs SET next_pos=? WHERE id=?", (end, key))
            return page


def inspect(key, offset, limit):
    if offset < 0 or not 1 <= limit <= 100:
        raise ValueError("Use a nonnegative offset and limit from 1 to 100")
    with closing(connect()) as db:
        run = db.execute("SELECT * FROM runs WHERE id=?", (key,)).fetchone()
        if run is None:
            raise ValueError("Unknown inventory")
        addresses = json.loads(run["entries"])
        total = len(addresses)
        end = min(offset + limit, total)
        stored = {row[0]: json.loads(row[1]) for row in db.execute(
            "SELECT pos,data FROM entries WHERE run=? AND pos>=? AND pos<?", (key, offset, end))}
        rows = [stored.get(pos, {"address": addresses[pos], "status": "pending"}) for pos in range(offset, end)]
        return {"inventory_id": key, "identity": json.loads(run["identity"]),
                "selection": json.loads(run["scope"]), "selection_sha256": run["membership"],
                "reviewed_functions": run["reviewed"], "review_observed_at": run["observed"],
                "total": total, "counts": counts(db, key, total), "stale": bool(run["stale"]),
                "next_cursor": f"{key}:{run['next_pos']}" if not run["stale"] and run["next_pos"] < total else None,
                "entries": rows, "next_offset": end if end < total else None, "artifact_root": str(root_dir())}
