"""Evidence-based comparison and explicit matcher export import."""

from __future__ import annotations

from collections import Counter, defaultdict
from difflib import SequenceMatcher
import json
import math
import re
from typing import Any, Callable

from mcp.server.fastmcp.exceptions import ToolError

Result = dict[str, Any]
Request = Callable[..., Any]
MAX_MATCHES = 250
MATCH_FORMAT = "ghidramcp.function-matches.v1"


def _error(message: str) -> ToolError:
    return ToolError(f"[INVALID_PARAMETER] {message}")


def _align_blocks(left: list[Result], right: list[Result]) -> tuple[list[Result], list[Result], bool]:
    """Align unique mnemonic sequences, then bounded mutually best similar pairs."""
    grouped_left: dict[tuple, list[Result]] = defaultdict(list)
    grouped_right: dict[tuple, list[Result]] = defaultdict(list)
    for block in left:
        grouped_left[tuple(block["mnemonics"])].append(block)
    for block in right:
        grouped_right[tuple(block["mnemonics"])].append(block)

    pairs = []
    matched_left: set[str] = set()
    matched_right: set[str] = set()
    for signature, candidates in grouped_left.items():
        peers = grouped_right.get(signature, [])
        if signature and len(candidates) == len(peers) == 1:
            old, new = candidates[0], peers[0]
            matched_left.add(old["id"])
            matched_right.add(new["id"])
            pairs.append({"reference": old["id"], "target": new["id"], "similarity": 1.0})

    remaining_left = [block for block in left if block["id"] not in matched_left]
    remaining_right = [block for block in right if block["id"] not in matched_right]
    scored_left: dict[str, list[tuple[float, str]]] = defaultdict(list)
    scored_right: dict[str, list[tuple[float, str]]] = defaultdict(list)
    exact_right: dict[tuple, list[str]] = {
        key: [block["id"] for block in candidates if block["id"] not in matched_right]
        for key, candidates in grouped_right.items()
    }
    truncated = len(remaining_left) * len(remaining_right) > 4096
    if not truncated:
        for old in remaining_left:
            old_ops = old["mnemonics"]
            if not old_ops:
                continue
            for new in remaining_right:
                new_ops = new["mnemonics"]
                if not new_ops or min(len(old_ops), len(new_ops)) * 2 < max(len(old_ops), len(new_ops)):
                    continue
                if len(old_ops) > 128 or len(new_ops) > 128:
                    truncated = True
                    continue
                score = SequenceMatcher(None, old_ops, new_ops, autojunk=False).ratio()
                if score >= 0.60:
                    scored_left[old["id"]].append((score, new["id"]))
                    scored_right[new["id"]].append((score, old["id"]))

    ambiguous = []
    for old in remaining_left:
        old_id = old["id"]
        scores = sorted(scored_left.get(old_id, []), reverse=True)
        if not scores:
            exact = exact_right.get(tuple(old["mnemonics"]), []) if old["mnemonics"] else []
            if len(exact) > 1:
                ambiguous.append({"reference": old_id, "targets": exact[:16], "similarity": 1.0})
            continue
        best_score = scores[0][0]
        best = [peer for score, peer in scores if score == best_score]
        reverse = sorted(scored_right[best[0]], reverse=True)
        back = [peer for score, peer in reverse if score == reverse[0][0]]
        if len(best) == 1 and back == [old_id]:
            pairs.append({"reference": old_id, "target": best[0], "similarity": round(best_score, 4)})
        else:
            ambiguous.append({"reference": old_id, "targets": best[:16], "similarity": round(best_score, 4)})
    return pairs, ambiguous, truncated


def _diff_facts(left: list[Result], right: list[Result], limit: int) -> Result:
    # Unchanged values at a shared site get first use of repeated occurrences. Match remaining
    # values as multisets so moving an instruction alone does not produce a semantic change.
    def unmatched(first: list[Result], second: list[Result]) -> list[Result]:
        exact = Counter((fact["site"], fact["value"]) for fact in second)
        pending = []
        for fact in first:
            key = (fact["site"], fact["value"])
            if exact[key]:
                exact[key] -= 1
            else:
                pending.append(fact)
        return pending

    removed = unmatched(left, right)
    added = unmatched(right, left)

    def remove_shared(first: list[Result], second: list[Result]) -> list[Result]:
        values = Counter(fact["value"] for fact in second)
        remaining = []
        for fact in first:
            if values[fact["value"]]:
                values[fact["value"]] -= 1
            else:
                remaining.append(fact)
        return remaining

    removed, added = remove_shared(removed, added), remove_shared(added, removed)
    by_added_site: dict[str, list[int]] = defaultdict(list)
    by_removed_site: Counter = Counter(fact["site"] for fact in removed)
    for index, fact in enumerate(added):
        by_added_site[fact["site"]].append(index)

    changes = []
    consumed = set()
    for fact in removed:
        candidates = by_added_site[fact["site"]]
        if len(candidates) == 1 and by_removed_site[fact["site"]] == 1:
            consumed.add(candidates[0])
            changes.append({"kind": "changed", "reference": fact, "target": added[candidates[0]]})
        else:
            changes.append({"kind": "removed", "reference": fact, "target": None})
    for index, fact in enumerate(added):
        if index not in consumed:
            changes.append({"kind": "added", "reference": None, "target": fact})
    counts = Counter(change["kind"] for change in changes)
    return {"changes": changes[:limit], "counts": dict(counts), "truncated": len(changes) > limit}


def _edges(cfg: Result, labels: dict[str, str]) -> tuple[list[Result], list[Result]]:
    aliases = {}
    for block in cfg["blocks"]:
        label = labels.get(block["id"])
        if label is None:
            continue
        aliases[block["id"]] = label
        aliases[block["start"]] = label
        for instruction in block["instructions"]:
            aliases.setdefault(instruction, label)
    facts = []
    undetermined = []
    for edge in cfg["edges"]:
        if edge["kind"] == "call":
            continue
        origin = aliases.get(edge["from_block"])
        destination = edge["destination"]
        if edge["destination_status"] == "inside":
            to = aliases.get(destination)
        else:
            to = edge.get("external_target_key") or edge["destination_status"]
        if origin is None or to is None:
            undetermined.append(edge)
            continue
        site = f"{origin}:{edge['kind']}"
        facts.append({
            "address": edge["instruction"], "site": site,
            "value": f"{site}:{to}:{edge['flow_type']}", "target": destination,
            "edge": edge,
        })
    return facts, undetermined


def compare_functions(
    get: Request, reference_id: str, reference_address: str, target_id: str, target_address: str,
    limit: int,
) -> Result:
    _distinct(reference_id, target_id)
    if not 1 <= limit <= 200:
        raise _error("limit must be between 1 and 200")
    left = get("function_snapshot", program_id=reference_id, address=reference_address)
    right = get("function_snapshot", program_id=target_id, address=target_address)
    left_cfg, right_cfg = left["cfg"], right["cfg"]
    pairs, ambiguous, alignment_truncated = _align_blocks(left_cfg["blocks"], right_cfg["blocks"])
    left_labels = {pair["reference"]: f"pair:{i}" for i, pair in enumerate(pairs)}
    right_labels = {pair["target"]: f"pair:{i}" for i, pair in enumerate(pairs)}
    sections = {}
    for key in ("constants", "strings", "calls"):
        section = _diff_facts(left[key], right[key], limit)
        section["input_truncated"] = left[f"{key}_truncated"] or right[f"{key}_truncated"]
        sections[key] = section
    unmatched_reference = [block for block in left_cfg["blocks"] if block["id"] not in left_labels]
    unmatched_target = [block for block in right_cfg["blocks"] if block["id"] not in right_labels]

    def locations(blocks: list[Result]) -> list[Result]:
        return [{key: block[key] for key in ("id", "start", "end")} for block in blocks[:limit]]

    left_edges, left_undetermined = _edges(left_cfg, left_labels)
    right_edges, right_undetermined = _edges(right_cfg, right_labels)
    sections["cfg"] = {
        **_diff_facts(left_edges, right_edges, limit),
        "undetermined_reference_edges": left_undetermined[:limit],
        "undetermined_target_edges": right_undetermined[:limit],
        "undetermined_edges_truncated": max(len(left_undetermined), len(right_undetermined)) > limit,
        "alignment": pairs,
        "ambiguous_alignment": ambiguous,
        "alignment_truncated": alignment_truncated,
        "unmatched_reference_blocks": locations(unmatched_reference),
        "unmatched_target_blocks": locations(unmatched_target),
        "unmatched_blocks_truncated": max(len(unmatched_reference), len(unmatched_target)) > limit,
        "reference_blocks": len(left_cfg["blocks"]),
        "target_blocks": len(right_cfg["blocks"]),
        "input_truncated": any(
            cfg[key] for cfg in (left_cfg, right_cfg)
            for key in ("blocks_truncated", "edges_truncated", "instructions_truncated")
        ),
    }
    return {
        "reference": {"program_id": reference_id, "binary": left["binary"], "function": left["function"]},
        "target": {"program_id": target_id, "binary": right["binary"], "function": right["function"]},
        **sections,
    }


def _distinct(reference_id: str, target_id: str) -> None:
    if not reference_id or not target_id:
        raise _error("Two explicit program IDs are required")
    if reference_id == target_id:
        raise _error("The reference and target must be different open programs")


def _sha256(value: Any) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-fA-F]{64}", value) is None:
        raise _error("An export must include the SHA-256 of each binary")
    return value.lower()


def _verify_programs(get: Request, reference_id: str, target_id: str, reference_hash: str,
                     target_hash: str) -> None:
    listed = {item["program_id"]: item for item in get("programs")["programs"]}
    for program_id, checksum in ((reference_id, reference_hash), (target_id, target_hash)):
        program = listed.get(program_id)
        if program is None:
            raise ToolError(f"[PROGRAM_NOT_FOUND] Program {program_id} is closed or unknown")
        if (program.get("sha256") or "").lower() != checksum:
            raise ToolError(f"[BINARY_MISMATCH] The export SHA-256 does not match {program_id}")


def import_matches(get: Request, post: Request, reference_id: str, target_id: str, export: Result) -> Result:
    _distinct(reference_id, target_id)
    if export.get("format") != MATCH_FORMAT:
        raise _error(f"Unsupported match export format. Expected {MATCH_FORMAT}")
    reference_hash = _sha256(export.get("reference_sha256"))
    target_hash = _sha256(export.get("target_sha256"))
    rows = export.get("matches")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_MATCHES:
        raise _error(f"matches must contain between 1 and {MAX_MATCHES} function pairs")
    if len(json.dumps(export, ensure_ascii=False)) > 128_000:
        raise _error("Export exceeds 128000 characters")
    for row in rows:
        if not isinstance(row, dict):
            raise _error("Each match must be an object")
        for key in ("reference_address", "target_address"):
            if not isinstance(row.get(key), str) or not 1 <= len(row[key].strip()) <= 128:
                raise _error(f"Each match must include a {key} string")
        confidence = row.get("confidence")
        if confidence is not None and (
            type(confidence) not in (int, float) or not 0 <= confidence <= 1
            or not math.isfinite(confidence)
        ):
            raise _error("Match confidence must be between 0 and 1")

    _verify_programs(get, reference_id, target_id, reference_hash, target_hash)

    def resolve(program: str, key: str) -> Result:
        addresses = list(dict.fromkeys(row[key] for row in rows))
        return post("resolve_function_entries", program_id=program, addresses=json.dumps(addresses))

    reference = resolve(reference_id, "reference_address")
    target = resolve(target_id, "target_address")
    pairs = [(reference.get(row["reference_address"]), target.get(row["target_address"])) for row in rows]
    targets: dict[str, set[str]] = defaultdict(set)
    references: dict[str, set[str]] = defaultdict(set)
    for old, new in pairs:
        if old and new:
            targets[old["address"]].add(new["address"])
            references[new["address"]].add(old["address"])

    results = []
    for row, (old, new) in zip(rows, pairs, strict=True):
        if not old or not new:
            status = "stale"
        elif len(targets[old["address"]]) > 1 or len(references[new["address"]]) > 1:
            status = "ambiguous"
        else:
            status = "valid"
        results.append({
            **row, "status": status, "reference_function": old, "target_function": new,
        })
    return {"format": MATCH_FORMAT, "reference_program_id": reference_id,
            "target_program_id": target_id, "reference_sha256": reference_hash,
            "target_sha256": target_hash, "provenance": export.get("provenance"), "matches": results}


def preview_transfer(
    get: Request, post: Request, reference_id: str, reference_address: str, target_id: str,
    target_address: str, reference_sha256: str, target_sha256: str, names: bool,
    types: bool, comments: bool,
) -> Result:
    _distinct(reference_id, target_id)
    reference_hash, target_hash = _sha256(reference_sha256), _sha256(target_sha256)
    source = get("function_annotations", program_id=reference_id, address=reference_address)
    target = get("function_annotations", program_id=target_id, address=target_address)
    if source["binary"]["sha256"] != reference_hash or target["binary"]["sha256"] != target_hash:
        raise ToolError("[BINARY_MISMATCH] Reference or target SHA-256 changed")

    same_architecture = all(
        source["binary"][key] == target["binary"][key] for key in ("language_id", "compiler_spec")
    )
    target_address = target["function"]["address"]
    target_name = target["local_name"]
    new_name = source["local_name"] if names and source["named"] else target_name
    skipped = []
    operations: list[Result] = []
    if types and source["typed"] and same_architecture:
        signature = source["signature"]
        operations.append({
            **signature, "operation": "set_function_signature",
            "function_address": target_address, "name": new_name,
        })
    else:
        if types:
            skipped.append("reference_signature_unavailable" if same_architecture else "different_language_or_compiler")
        if new_name != target_name:
            operations.append({"operation": "rename_function_by_address",
                               "function_address": target_address, "new_name": new_name})
    if comments:
        for kind, comment in source["comments"].items():
            if target["comments"].get(kind) != comment:
                operations.append({
                    "operation": "set_comment", "address": target_address,
                    "comment_type": kind, "comment": comment,
                })
    preview = post("preview_edits", program_id=target_id,
                   operations=json.dumps(operations, ensure_ascii=False)) if operations else None
    return {"reference_program_id": reference_id, "target_program_id": target_id,
            "reference_function": source["function"], "target_function": target["function"],
            "skipped": skipped, "preview": preview}
