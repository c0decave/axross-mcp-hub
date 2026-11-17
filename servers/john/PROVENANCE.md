# john - provenance and audit

| | |
|---|---|
| MCP server | this repository, `src/server.py` (MIT, `LICENSES/axross-mcp-hub-MIT.txt`) |
| Tool | John the Ripper jumbo, https://github.com/openwall/john, branch bleeding-jumbo, commit `5184bc0b8c105f8c5978b112e723d65b2de3e63e` (2026-10-11), fetched by commit and verified |
| Tool licence | GPL-2.0-or-later with relaxed terms for many components (`LICENSES/john-LICENSE.txt`, `LICENSES/john-COPYING-GPL-2.0.txt`); the bundled unRAR code is under its own licence, which forbids using it to re-create the RAR compression algorithm (`LICENSES/john-unrar-notice.txt`, from `src/unrar.h`) |
| Build | `./configure --disable-native-tests --disable-opencl` (portable, no `-march=native`, CPU only), in a build stage of the same Debian base |
| Python packages | `mcp==1.30.0` and its dependencies, hash-locked in `requirements.txt` (the *2john Python helpers use the same venv) |
| Base image | `docker.io/library/debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad` |

## Why an own server and John instead of hashcat

The hashcat MCP servers (FuzzingLabs `password-cracking/hashcat-mcp`, MorDavid/hashcat-mcp)
need hashcat with an OpenCL or CUDA runtime. axross's container has no GPU device, and on a
CPU hashcat needs an OpenCL runtime such as POCL, which compiles kernels at run time into
shared objects and loads them - with `HOME` and the only writable place on the `noexec`
/tmp that is not expected to work (not tested). John the Ripper's CPU formats need none of
that. No John the Ripper MCP server was found in the sources searched (MCP registry
results, the R00T-Kim awesome list, Docker's mcp namespace, FuzzingLabs mcp-security-hub).

## Audit

**Tools:** `crack` (wordlist + rules, single, incremental), `extract_hash` (zip2john,
rar2john, pdf2john.py, office2john.py, ssh2john.py, keepass2john), `list_formats`.

**Command execution:** argument lists, no shell, every run with a timeout. `crack` writes
the hashes into a file in a private temporary folder (never onto a command line) and runs
`john --session=<tmp>/session --max-run-time=N --no-log --pot=<tmp>/john.pot [--format=F]
<mode> <hashfile>`, then `john --show` with the same pot file. The temporary folder - pot
file included - is removed after each call, so nothing cracked is kept. The environment is
reduced to `PATH` and `HOME=/tmp`; ANSI colour codes are stripped from the answer.

**Arguments:** `hashes` 1-10,000 single lines of at most 16 KiB; `format` must match
`^[A-Za-z0-9_-]{1,40}$` (so `dynamic=md5($p)` expressions and options are refused);
`mode` one of three; a wordlist must resolve to a file under `/work` (default: the bundled
`password.lst`); `max_seconds` 1-1800; `kind` one of six helpers; `filepath` under `/work`.

**Resources:** `OMP_NUM_THREADS=4`; axross's 512 MiB and 128-process limits apply.

**Network:** none.

## Tools only (2026-11-17)

`src/server.py` (now 238 lines) calls `tools_only(mcp)` before `mcp.run("stdio")`: it removes FastMCP's handlers of
`resources/list`, `resources/read`, `resources/templates/list`, `prompts/list` and `prompts/get`, so the
`initialize` answer announces the `tools` capability only (FastMCP derives the capabilities from the registered
handlers, and this server publishes no resource and no prompt). Agents act on an announced capability: Claude Code,
OpenCode and Pi offer the model resource tools, Hermes four more tools per server, and local models took them for the
way to the server's tools (sandbox-ai research round 1). A client that asks anyway gets "Method not found" (-32601).
Nothing else changed: the tools, their arguments and answers are the reviewed ones. The change (12 lines, no import at
module level, no I/O) was reviewed in full and recorded with `scripts/sign_catalog.py --record-review`. Tested:
`tests/test_tools_only.py` starts the server as its image does (`python -I -u server.py`) and checks the
capabilities, `tools/list` against `tools.json` and the refused resource and prompt lists.
