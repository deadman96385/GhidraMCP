"""Generate two deterministic arithmetic ELF inputs and a normalized match export.

The tests import these ELF files into Ghidra for static analysis. The generator uses the
standard library so CI can regenerate the exact bytes independently of a compiler.
"""

import hashlib
import json
from pathlib import Path
import struct
import sys

IMAGE_BASE = 0x400000
ENTRY = "00401000"
BRANCH = "00401040"
MIXED_WIDTH = "00401060"
INDIRECT = "00401080"


def _image(value: int) -> bytes:
    image = bytearray(0x10b0)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    image[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, 62, 1, IMAGE_BASE + 0x1000, 64, 0, 0,
        64, 56, 1, 0, 0, 0,
    )
    image[64:120] = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, IMAGE_BASE, IMAGE_BASE, len(image), len(image), 0x1000,
    )

    def place(offset, data):
        image[offset:offset + len(data)] = data

    # Call branch(7), mixed_width(numbers), and indirect(branch, branch), then exit.
    place(0x1000, bytes.fromhex(
        "bf07000000 e836000000 488d3d8f000000 e84a000000 "
        "488d3d23000000 488d351c000000 e857000000 31ff b83c000000 0f05"
    ))
    # test edi, edi; jz alternate; mov eax, value; ret; alternate: xor eax, eax; ret
    place(0x1040, bytes.fromhex("85ff 7406 b8") + struct.pack("<I", value) +
          bytes.fromhex("c3 31c0 c3"))
    # movzx eax, byte [rdi+4]; xor eax, dword [rdi+4]; ret
    place(0x1060, bytes.fromhex("0fb64704 334704 c3"))
    # Move the first callback to RAX, call it with zero, then tail-jump to the second.
    place(0x1080, bytes.fromhex("4889f8 31ff ffd0 ffe6"))
    place(0x10a0, bytes.fromhex("0102030405060708"))
    return bytes(image)


def generate(directory: Path) -> tuple[Path, Path, Path]:
    builds, checksums = [], []
    for name, value in (("reference", 7), ("target", 11)):
        path = directory / name / "arithmetic.elf"
        path.parent.mkdir(parents=True, exist_ok=True)
        content = _image(value)
        path.write_bytes(content)
        builds.append(path)
        checksums.append(hashlib.sha256(content).hexdigest())

    export = directory / "matches.json"
    export.write_text(json.dumps({
        "format": "ghidramcp.function-matches.v1",
        "reference_sha256": checksums[0], "target_sha256": checksums[1],
        "provenance": "deterministic arithmetic fixture",
        "matches": [
            {"reference_address": address, "target_address": address, "confidence": 1,
             "evidence": [f"Known entry point {address}"]}
            for address in (ENTRY, BRANCH, MIXED_WIDTH, INDIRECT)
        ],
    }, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
    return builds[0], builds[1], export


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
