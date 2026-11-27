[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![GitHub release (latest by date)](https://img.shields.io/github/v/release/LaurieWired/GhidraMCP)](https://github.com/LaurieWired/GhidraMCP/releases)
[![GitHub stars](https://img.shields.io/github/stars/LaurieWired/GhidraMCP)](https://github.com/LaurieWired/GhidraMCP/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/LaurieWired/GhidraMCP)](https://github.com/LaurieWired/GhidraMCP/network/members)
[![GitHub contributors](https://img.shields.io/github/contributors/LaurieWired/GhidraMCP)](https://github.com/LaurieWired/GhidraMCP/graphs/contributors)
[![Follow @lauriewired](https://img.shields.io/twitter/follow/lauriewired?style=social)](https://twitter.com/lauriewired)

![ghidra_MCP_logo](https://github.com/user-attachments/assets/4986d702-be3f-4697-acce-aea55cd79ad3)


# ghidraMCP
ghidraMCP is an Model Context Protocol server for allowing LLMs to autonomously reverse engineer applications. It exposes numerous tools from core Ghidra functionality to MCP clients.

https://github.com/user-attachments/assets/36080514-f227-44bd-af84-78e29ee1d7f9


# Features
MCP Server + Ghidra Plugin

- Decompile and analyze binaries in Ghidra
- Automatically rename methods and data
- List methods, classes, imports, and exports

# Installation

## Prerequisites
- Install [Ghidra](https://ghidra-sre.org) 12.1.4
- Install [uv](https://docs.astral.sh/uv/) (or Python 3.10+ with `pip install git+https://github.com/LaurieWired/GhidraMCP`, then use `ghidra-mcp` as the command below)

## Ghidra
First, download the latest [release](https://github.com/LaurieWired/GhidraMCP/releases) from this repository. This contains the Ghidra plugin and Python MCP client. Then, you can directly import the plugin into Ghidra.

1. Run Ghidra
2. Select `File` -> `Install Extensions`
3. Click the `+` button
4. Select the `ghidra_12.1.4_PUBLIC_<date>_GhidraMCP.zip` from the downloaded release
5. Restart Ghidra
6. Make sure the GhidraMCPPlugin is enabled in `File` -> `Configure` -> `Developer`
7. *Optional*: Configure the port in Ghidra with `Edit` -> `Tool Options` -> `GhidraMCP HTTP Server`

Video Installation Guide:


https://github.com/user-attachments/assets/75f0c176-6da1-48dc-ad96-c182eb4648c3



## MCP Clients

Theoretically, any MCP client should work with ghidraMCP. Most clients accept a JSON config like the following:

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/LaurieWired/GhidraMCP",
        "ghidra-mcp",
        "--ghidra-server",
        "http://127.0.0.1:8080/"
      ]
    }
  }
}
```

The server IP and port are configurable and should be set to point to the target Ghidra instance. If not set, both will default to localhost:8080.

For clients that connect to a URL instead of launching a command, first run the MCP server yourself:

```
uvx --from git+https://github.com/LaurieWired/GhidraMCP ghidra-mcp --transport streamable-http --mcp-host 127.0.0.1 --mcp-port 8081 --ghidra-server http://127.0.0.1:8080/
```

Then add `http://127.0.0.1:8081/mcp` as a remote server in your client.

## Example 1: VS Code
Run `MCP: Add Server` from the Command Palette, or add the following to `.vscode/mcp.json` in your workspace:

```json
{
  "servers": {
    "ghidra": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/LaurieWired/GhidraMCP",
        "ghidra-mcp",
        "--ghidra-server",
        "http://127.0.0.1:8080/"
      ]
    }
  }
}
```

## Example 2: Claude Code
Run the following command:

```
claude mcp add ghidra -- uvx --from git+https://github.com/LaurieWired/GhidraMCP ghidra-mcp --ghidra-server http://127.0.0.1:8080/
```

## Headless (no Ghidra GUI)
`ghidra-mcp` can also import and analyze a binary itself using [PyGhidra](https://pypi.org/project/pyghidra/), with no Ghidra GUI running. This needs Python 3.10–3.13, the GhidraMCP extension installed in Ghidra (or `--extension-jar /path/to/GhidraMCP.jar`), and `GHIDRA_INSTALL_DIR` set to your Ghidra 12.1.4 directory:

```
uvx --python 3.13 --from "ghidra-mcp[headless] @ git+https://github.com/LaurieWired/GhidraMCP" ghidra-mcp --headless --binary /path/to/target
```

Use the same command and arguments in any of the client configs above. Add `--project DIR` to keep the Ghidra project (and save changes) between runs. On macOS, build Ghidra's decompiler once with `support/gradle/gradlew buildNatives` from the Ghidra directory.

# Analysis, review and multiple programs

Use `get_function_analysis` for bounded listing facts and optional pseudocode, `get_function_cfg`
for listing blocks and edges, and `find_bytes` for an inclusive memory range or named block.
`find_bytes` accepts hexadecimal bytes and an optional same-length bit mask. A zero mask bit
ignores the corresponding pattern bit. `get_stack_frame` can include decompiler-inferred slots.
`get_function_calls` accepts optional `depth` and `node_limit` for broader traversal.
`get_pcode` exposes raw and high views. Pass a high operation ID and `"output"` or the
zero-based input index as a string to `trace_value` or `infer_struct_fields`.

Set `GHIDRA_MCP_WRITE_POLICY` before starting Ghidra or its headless launcher. `direct` is the
default. `review` requires a batch from `preview_edits` and an explicit `apply_edits` call.
`read_only` blocks program edits. A program change after the preview requires a fresh preview.
Browse program types with `list_data_types` and `get_data_type`. Batches accept existing edit
operation names as well as `define_struct`, `define_enum`, and `apply_data_type`. A struct
definition takes a name, size in bytes, and fields with name, offset, width, and type. An enum
definition takes a name, storage size, and members with names and decimal or hexadecimal value
strings. Definitions can specify a category and explicit replacement. You can apply a newly
defined type in the same batch using its full path.

Findings live in SQLite under Ghidra's user settings directory. Set `GHIDRA_MCP_FINDINGS_DB`
to share a specific database between GUI and headless processes. Findings tools work on
the sidecar and can be used in read-only program sessions. Searches accept a literal full-text
phrase, exact program address, or review status. `export_findings` returns paginated JSON Lines.

`list_programs` shows live IDs, identities, and the default target. Pass `program_id` on a
program-scoped call to hold it to that target. CodeBrowser can address multiple open tabs.
With the local launcher, pass `keep_open=true` to `open_binary` to keep the prior worker
available. Poll or close an individual worker with its `program_id`. IDs expire on close.
Omitting the ID keeps the existing active-program behavior.

`compare_functions` takes an explicit reference and target program and function address.
Edges whose endpoints cannot be aligned are reported as undetermined.
`import_function_matches` accepts a normalized matcher export. It checks both executable hashes
and exact function entry points, returns stale or ambiguous rows, and preserves confidence and
evidence. Use a valid pair to call `preview_annotation_transfer` with the selected names,
types, or entry comments. Apply the preview using the target program ID.

An export has `format` set to `ghidramcp.function-matches.v1`, `reference_sha256` and
`target_sha256` strings, and a `matches` array. Each match has `reference_address` and
`target_address` strings. Optional `confidence` is between zero and one. Additional fields
such as `evidence` or `provenance` travel with the match. A batch can contain up to 250 pairs.
A future LK harness can emit this format directly.

# Agent handoffs and project evidence

Use `get_session_capabilities` to inspect the selected target. Pass `detailed=true` to list tools by availability. `CAPABILITIES.md` is the generated direct-policy launcher reference.

Save a finding first. Call `create_handoff` with its ID, the explicit program ID, an observation, an open question and the next check. Save the returned JSON with the project or pass it to your task harness as a checkpoint artifact. Close the managed program and confirm the save. In a fresh client, call `resume_handoff` with the manifest. If it returns a loading handle, poll that ID and call resume again. Use the returned ID for subsequent reads. A changed hash, map, byte window, annotation or finding is reported separately from the recorded brief. A GUI recipient may supply the ID of an existing tab.

An optional `artifacts` array on `create_finding` links local evidence. Each entry has a unique logical `name`, `kind`, `basis`, lowercase `sha256` and a `locator`. Supported locators are `file.v1`, `map-symbol.v1` with an exact whitespace-delimited `symbol`, `lines.v1` with inclusive one-based `start` and `end`, and `pcap-frame.v1` with a one-based `frame` in classic pcap. Other locator types round-trip as unresolved. Pass a name-to-path mapping via `artifact_paths` to resume or `verify_finding_artifacts`. Finding review status and the stated basis of the observation are independent.

The launcher accepts an optional `import_profile` on `open_binary`. Set `loader` to `raw`, `pe` or `elf`. Raw inputs require a Ghidra language ID. Optional fields include `compiler`, `image_base`, `original_path` and descriptive `transformation` metadata. Each named range has `name`, `kind` (`code` or `data`), `offset`, `length` and `address`. Use integers or 0x-prefixed strings. Raw ranges define the mapping. PE and ELF ranges must match existing file-backed blocks. Managed projects and findings for custom profiles have distinct identities. From a profiled program, `search_findings(legacy=true)` lists the unprofiled findings for the same binary/language/compiler. Inspect a file's native or CLR format before importing it with `inspect_binary`.

Start a function inventory for a block or explicit entries with `start_function_inventory`. External functions are excluded, thunks are optional, and code-only selection defaults on. Pass the returned inventory ID and next cursor to `continue_function_inventory`. Reissuing a committed cursor returns the same page. `get_function_inventory` reads saved results after a target closes. Review counts are distinct selected functions at creation time. `include_code=true` additionally writes content-addressed pseudocode. The result includes the artifact root. Set `GHIDRA_MCP_INVENTORY_DIR` to share inventory state between clients. Its default is beside an explicitly configured findings database or in the user's `.ghidramcp/inventories` directory.

Generate and check the client reference with `python tools/generate_capabilities.py CAPABILITIES.md` and its `--check` option. After building the extension and running `uv build`, stage the launcher, extension, wheel, source archive and reference together with `python tools/package_release.py dist/release`.

# Building from Source
1. Set `GHIDRA_INSTALL_DIR` to your Ghidra 12.1.4 directory
2. Build the extension with Gradle (Java 21) by running:

`cd extension && $GHIDRA_INSTALL_DIR/support/gradle/gradlew buildExtension`

The generated zip file in `extension/dist/` includes the built Ghidra plugin and its resources. These files are required for Ghidra to recognize the new extension.

- lib/GhidraMCP.jar
- extension.properties
- Module.manifest

Run the MCP server from a checkout with `uv run ghidra-mcp`. Run unit tests with
`uv run --frozen pytest -m "not ghidra"`. For integration tests, set `GHIDRA_INSTALL_DIR`
and `JAVA_HOME`, build the extension, then run
`uv run --frozen --extra headless pytest -v --require-ghidra`. The option fails if an
integration prerequisite is missing or a selected test is skipped.
Use `--ghidra-gui` to include CodeBrowser on a desktop or under `xvfb-run -a` on Linux.
The two-build ELF pair and its match export are generated deterministically in a temporary
directory. To inspect the inputs, run `python tests/fixtures/two_builds.py OUTPUT_DIRECTORY`.
