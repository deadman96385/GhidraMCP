"""Declarative import profiles for Ghidra's raw, PE and ELF loaders."""
import hashlib
import json
import re
import struct
from pathlib import Path

LOADERS = {"raw": "BinaryLoader", "pe": "PeLoader", "elf": "ElfLoader"}


def file_hash(path):
    with Path(path).open("rb") as src:
        result = hashlib.sha256()
        for block in iter(lambda: src.read(1048576), b""):
            result.update(block)
        return result.hexdigest()


def number(value):
    if type(value) is int:
        result = value
    elif isinstance(value, str):
        result = int(value, 0)
    else:
        raise ValueError("Expected an integer or 0x-prefixed address")
    if not 0 <= result < 2**64:
        raise ValueError("Address or length out of range")
    return result


def canonical(profile, source_size, imported_hash):
    if not isinstance(profile, dict) or profile.keys() - {
            "loader", "language", "compiler", "image_base", "ranges", "original_path", "transformation"}:
        raise ValueError("Unsupported import profile fields")
    loader = profile.get("loader")
    if loader not in LOADERS or loader == "raw" and not profile.get("language"):
        raise ValueError("Use raw with a language ID, pe, or elf")
    result = {"loader": loader, "imported_sha256": imported_hash}
    for key in ("language", "compiler"):
        if key in profile:
            v = profile[key]
            if not isinstance(v, str) or not v or len(v) > 128:
                raise ValueError("Invalid language or compiler")
            result[key] = v
    if "image_base" in profile:
        result["image_base"] = number(profile["image_base"])
    ranges = profile.get("ranges", [])
    if not isinstance(ranges, list) or len(ranges) > 128:
        raise ValueError("Provide at most 128 named ranges")
    items = []
    for row in ranges:
        if not isinstance(row, dict) or set(row) != {"name", "kind", "offset", "address", "length"}:
            raise ValueError("Each range takes name, kind, offset, address and length")
        if not isinstance(row["name"], str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", row["name"]):
            raise ValueError("Invalid block name")
        item = {**row, **{k: number(row[k]) for k in ("offset", "address", "length")}}
        if (row["kind"] not in ("code", "data") or item["length"] == 0
                or item["offset"] + item["length"] > source_size
                or item["address"] + item["length"] > 2**64):
            raise ValueError("Invalid range bounds or classification")
        items.append(item)
    if len({r["name"] for r in items}) != len(items):
        raise ValueError("Block names must be distinct")
    for k in ("address", "offset"):
        ordered = sorted(items, key=lambda r: r[k])
        if any(a[k] + a["length"] > b[k] for a, b in zip(ordered, ordered[1:])):
            raise ValueError("Overlapping source or destination ranges")
    result["ranges"] = sorted(items, key=lambda r: r["address"])
    if "original_path" in profile:
        original = Path(profile["original_path"])
        if not original.is_absolute() or not original.is_file():
            raise ValueError("original_path must identify an existing absolute file")
        result["original_sha256"] = file_hash(original)
    if "transformation" in profile:
        transformation = profile["transformation"]
        if not result.get("original_sha256") or not isinstance(transformation, dict) or len(json.dumps(transformation)) > 4096:
            raise ValueError("A transformation requires original_path and bounded descriptive metadata")
        result["transformation"] = transformation
    return result


def profile_id(profile):
    return hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def address(program, value):
    space = program.getAddressFactory().getDefaultAddressSpace()
    addr = space.getAddress(hex(value)[2:])
    if addr is None or int(str(addr), 16) != value:
        raise ValueError("Address is outside the selected language's default space")
    return addr


def apply(program, profile, monitor):
    """Called on the unsaved primary import. Roll back all mapping changes on failure."""
    token = program.startTransaction("Apply import profile")
    commit = False
    try:
        if "image_base" in profile:
            program.setImageBase(address(program, profile["image_base"]), True)
        memory = program.getMemory()
        ranges = profile["ranges"]
        if ranges and profile["loader"] == "raw":
            files = list(memory.getAllFileBytes())
            if len(files) != 1:
                raise ValueError("Raw import did not create one file-backed byte source")
            for block in list(memory.getBlocks()):
                memory.removeBlock(block, monitor)
            for row in ranges:
                memory.createInitializedBlock(row["name"], address(program, row["address"]),
                                              files[0], row["offset"], row["length"], False)
        for row in ranges:
            block = memory.getBlock(address(program, row["address"]))
            if (block is None or not block.getStart().equals(address(program, row["address"]))
                    or block.getSize() != row["length"]):
                raise ValueError("Named range does not match an imported memory block")
            sources = list(block.getSourceInfos())
            if len(sources) != 1 or not sources[0].getFileBytes().isPresent() or sources[0].getFileBytesOffset() != row["offset"]:
                raise ValueError("Observed file offset differs from the requested mapping")
            block.setName(row["name"])
            block.setExecute(row["kind"] == "code")
        if "image_base" in profile and not program.getImageBase().equals(address(program, profile["image_base"])):
            raise ValueError("Observed image base differs from profile")
        if program.getExecutableSHA256() != profile["imported_sha256"]:
            raise ValueError("Imported bytes differ from profile")
        opts = program.getOptions("GhidraMCP")
        opts.setString("import_profile", json.dumps(profile, sort_keys=True))
        opts.setString("profile_id", profile_id(profile))
        commit = True
    finally:
        program.endTransaction(token, commit)


def inspect(path):
    """Inspect native and CLR headers without loading the program."""
    result = {"classification": "unknown", "format": "unknown", "suggested_tool": None}
    with Path(path).open("rb") as f:
        head = f.read(64)
        if head.startswith(b"\x7fELF"):
            if (len(head) < 16 or head[4] not in (1, 2) or head[5] not in (1, 2)
                    or head[6] != 1 or len(head) < {1: 52, 2: 64}[head[4]]):
                return result
            return dict(classification="native", format="ELF", suggested_tool="Ghidra")
        if head[:2] != b"MZ" or len(head) < 64:
            return result
        f.seek(int.from_bytes(head[60:64], "little"))
        coff = f.read(24)
        if len(coff) != 24 or coff[:4] != b"PE\0\0":
            return result
        sections, optsize = struct.unpack_from("<H", coff, 6)[0], struct.unpack_from("<H", coff, 20)[0]
        opt = f.read(optsize)
        if len(opt) < 2 or sections > 1024:
            return result
        offset = {0x10b: 96, 0x20b: 112}.get(int.from_bytes(opt[:2], "little"))
        if offset is None or len(opt) < offset:
            return result
        clr = 0
        if int.from_bytes(opt[offset-4:offset], "little") >= 15:
            if len(opt) < offset + 120:
                return result
            clr = int.from_bytes(opt[offset+112:offset+116], "little")
        if not clr:
            return dict(classification="native", format="PE", suggested_tool="Ghidra")
        for _ in range(sections):
            section = f.read(40)
            if len(section) != 40:
                break
            va, size, raw = struct.unpack_from("<III", section, 12)
            if va <= clr and clr + 20 <= va + size:
                f.seek(raw + clr - va)
                hdr = f.read(20)
                if len(hdr) == 20:
                    il = bool(int.from_bytes(hdr[16:20], "little") & 1)
                    return dict(classification="managed" if il else "mixed", format="PE/CLR",
                                suggested_tool="ILSpy" if il else "ILSpy and Ghidra")
                break
    return result
