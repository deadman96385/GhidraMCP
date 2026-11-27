"""Verify caller-mapped local artifacts without storing their contents in findings."""
from hashlib import sha256
from pathlib import Path
import os
import struct


def frame_exists(stream, target, size):
    header = stream.read(24)
    orders = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
              b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
    order = orders.get(header[:4])
    if not order or len(header) != 24:
        return False
    for _ in range(target):
        packet = stream.read(16)
        if len(packet) != 16:
            return False
        captured = struct.unpack_from(order + "I", packet, 8)[0]
        if stream.tell() + captured > size:
            return False
        stream.seek(captured, 1)
    return True


def resolve(stream, locator, size):
    kind = locator.get("type")
    if kind == "file.v1":
        return True
    if kind == "pcap-frame.v1":
        frame = locator.get("frame")
        return type(frame) is int and frame > 0 and frame_exists(stream, frame, size)
    if kind == "lines.v1":
        start, end = locator.get("start"), locator.get("end")
        if type(start) is not int or type(end) is not int or not 0 < start <= end:
            return False
        return any(n == end for n, _ in enumerate(stream, 1))
    if kind == "map-symbol.v1":
        symbol = locator.get("symbol")
        if not isinstance(symbol, str) or not symbol or len(symbol) > 1024:
            return False
        token = symbol.encode("utf-8")
        return any(token in line.split() for line in stream)
    return False


def verify(artifacts, paths):
    results = []
    for item in artifacts:
        name = item["name"]
        result = {"name": name, "status": "missing"}
        results.append(result)
        if name not in paths:
            continue
        path = Path(paths[name])
        try:
            if not path.is_file():
                continue
            with path.open("rb") as stream:
                before = os.fstat(stream.fileno())
                digest = sha256()
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                result["observed_sha256"] = digest.hexdigest()
                result["status"] = "changed"
                if result["observed_sha256"] == item["sha256"]:
                    stream.seek(0)
                    located = resolve(stream, item["locator"], before.st_size)
                    result["status"] = "verified" if located else "unresolved_locator"
                after = path.stat()
                if (before.st_ino, before.st_size, before.st_mtime_ns) != (
                        after.st_ino, after.st_size, after.st_mtime_ns):
                    result["status"] = "changed"
        except OSError as error:
            result.update(status="unavailable", detail=str(error))
    return results
