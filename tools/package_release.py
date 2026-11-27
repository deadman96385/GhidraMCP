"""Stage a self-describing, checksummed local release from checkout build outputs."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tomllib
import zipfile


def stage(output):
    root = Path(__file__).resolve().parents[1]
    version = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    wheel = root / "dist" / f"ghidra_mcp-{version}-py3-none-any.whl"
    package = root / "dist" / f"ghidra_mcp-{version}.tar.gz"
    archives = sorted((root / "extension/dist").glob("*_GhidraMCP.zip"), key=lambda p: p.stat().st_mtime_ns)
    archive = archives[-1]
    with zipfile.ZipFile(archive) as src:
        jar_path, = [name for name in src.namelist() if name.endswith("/lib/GhidraMCP.jar")]
        jar_hash = hashlib.sha256(src.read(jar_path)).hexdigest()
    if jar_hash != hashlib.sha256((root / "extension/build/libs/GhidraMCP.jar").read_bytes()).hexdigest():
        raise ValueError("Extension archive differs from the built JAR")
    output.mkdir(parents=True, exist_ok=True)
    files = [wheel, package, archive, root / "launcher/ghidra_launcher.py", root / "CAPABILITIES.md",
             root / "bridge_mcp_ghidra.py", root / "README.md"]
    for source in files:
        shutil.copy2(source, output / source.name)
    metadata = {"version": version, "api_build": "agent-workflows-v1", "jar_sha256": jar_hash,
                "files": {file.name: hashlib.sha256((output/file.name).read_bytes()).hexdigest() for file in files}}
    (output / "release.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    print(json.dumps(stage(parser.parse_args().output), indent=2))
