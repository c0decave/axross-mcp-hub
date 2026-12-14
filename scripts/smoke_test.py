#!/usr/bin/env python3
"""Start a hub image exactly the way axross starts a catalog server and talk MCP to it.

The container gets axross's run line (core/mcp_install.py, ``RUN_FLAGS`` and
``run_command``): ``--rm -i --init --pull=never --log-driver=none --cap-drop=ALL
--security-opt=no-new-privileges --read-only --tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m,notmpcopyup
--pids-limit=128 --memory=512m``, the environment through a pipe (``--env-file=/dev/fd/N``),
``--network=none``, the full network, or axross's allowlist network (pasta bound to the
host's loopback, its only way out axross's CONNECT proxy, ``core.mcp_egress``; that needs
``--axross DIR`` to run the very proxy axross runs), and folders as
``--volume=HOST:TARGET:ro|rw`` with ``--user=0:0``. The spec's ``env`` (and, for the
allowlist, the proxy variables axross sets) go through the pipe as axross sends them.

Then: ``initialize``, ``notifications/initialized``, ``tools/list`` and every call of
the spec (``servers/<name>/smoke.json``), each checked for an expected text. With
``--tools-file servers/<name>/tools.json`` the offered tools must be exactly the recorded
ones, so a changed tool list fails.

    scripts/smoke_test.py --image IMAGE --spec servers/yara/smoke.json --var FIXTURES=/abs/dir

``${NAME}`` in the spec is replaced by ``--var NAME=VALUE``. Exit status 0 when every
check passed. Standard library only.

``sandbox_ai_argv`` starts a server the way sandbox-ai does instead, with a sandbox-ai checkout's
own code: its ``mcp.image_command`` for the image (Podman), or its ``mcp_rootfs`` for the image's
rootfs archive (checked against its SHA-256, unpacked, run with bwrap).
``scripts/axross_smoke.py --runner sandbox-ai-podman|sandbox-ai-bwrap`` runs the hub's smoke spec
with it and writes the reports ``scripts/sign_catalog.py`` signs by.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import selectors
import subprocess
import sys
import time

#: Mirrors axross core/mcp_install.py RUN_FLAGS (checked against it when axross is at hand).
RUN_FLAGS = (
    "--rm", "-i", "--init", "--pull=never", "--log-driver=none",
    "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
    "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m,notmpcopyup", "--pids-limit=128", "--memory=512m",
)
#: Mirrors axross core/mcp_install.py ALLOWLIST_NETWORK (the token is the proxy's port).
ALLOWLIST_NETWORK = ("--network=pasta:--no-map-gw,--no-udp,--no-icmp,--ipv4-only,"
                     "-o,127.0.0.1,-T,AXROSS_EGRESS_PORT")
PROTOCOL_VERSION = "2025-06-18"


def run_command(name: str, image: str, *, network: str = "none", mounts=(), args=(),
                program: str = "podman", env_fd: int | str = "AXROSS_ENV_FD",
                run_id: str = "AXROSS_RUN_ID", egress_port: int | str = "AXROSS_EGRESS_PORT") -> list[str]:
    """The ``podman run`` line axross builds for a container server."""
    flags = RUN_FLAGS
    if os.path.basename(program) == "docker":
        # notmpcopyup is podman's: docker refuses it ("invalid tmpfs option"),
        # and its tmpfs never copies the image's /tmp up anyway - same /tmp.
        flags = tuple(f.replace(",notmpcopyup", "") for f in RUN_FLAGS)
    argv = [program, "run", *flags, f"--name=axross-mcp-{name}-{run_id}",
            f"--label=io.axross.mcp={name}", f"--env-file=/dev/fd/{env_fd}"]
    if network == "none":
        argv.append("--network=none")
    elif network == "allowlist":
        argv.append(ALLOWLIST_NETWORK.replace("AXROSS_EGRESS_PORT", str(egress_port)))
    elif network != "full":
        raise ValueError("network: none, allowlist or full")
    if mounts:
        argv.append("--user=0:0")
        for host, target, writable in mounts:
            argv.append(f"--volume={host}:{target}:{'rw' if writable else 'ro'}")
    return [*argv, image, *args]


def env_file(env: dict, proxy_port: int | None) -> bytes:
    """The ``NAME=value`` lines axross writes to the pipe (core/mcp_client.py _env_file)."""
    values = dict(env)
    if proxy_port is not None:
        proxy = f"http://127.0.0.1:{proxy_port}"
        for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            values[name] = proxy
        values["NO_PROXY"] = values["no_proxy"] = ""
    for name, value in values.items():
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$", name) or any(c in value for c in "\n\r\x00"):
            raise ValueError(f"env: {name!r} is not a single-line variable")
    return "".join(f"{k}={v}\n" for k, v in values.items()).encode()


def start_proxy(hosts: list[str], axross_dir: str):
    """axross's own CONNECT proxy for *hosts* (core.mcp_egress.EgressProxy)."""
    sys.path.insert(0, axross_dir)
    from core.mcp_egress import EgressProxy  # axross

    proxy = EgressProxy(hosts)
    proxy.start()
    return proxy


def substitute(value, variables: dict[str, str]):
    if isinstance(value, str):
        def one(match):
            key = match.group(1)
            if key not in variables:
                raise KeyError(f"the spec uses ${{{key}}}: pass --var {key}=VALUE")
            return variables[key]
        return re.sub(r"\$\{([A-Z0-9_]+)\}", one, value)
    if isinstance(value, list):
        return [substitute(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: substitute(v, variables) for k, v in value.items()}
    return value


def load_module(path, name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def image_command(mcp, definition, name="smoke"):
    """What sandbox-ai runs for a connection of DEFINITION: mcp.connection_command of its network plan - the podman
    run line, for a server with network behind mcp_egress.py's guard, which gives it its DNS (127.0.0.1) and its way
    out (the bare run line has neither); for an older checkout its run line from the plan (mcp.server_network, since
    0.1.94) or from the definition itself."""
    if hasattr(mcp, "server_network"):
        plan = mcp.server_network(name, definition)
        if hasattr(mcp, "connection_command"):
            return mcp.connection_command(plan)
        return mcp.image_command(plan)
    return mcp.image_command(definition)


def sandbox_ai_argv(runner: str, checkout: str, image: str, network: str, mounts, env: dict,
                    rootfs: str | None = None, meta: dict | None = None,
                    allow_private: list | None = None) -> tuple[list[str], dict, dict]:
    """(argv, environment, facts) of a server started as sandbox-ai starts it: the image with sandbox-ai's own
    run line (``mcp.image_command``, *runner* sandbox-ai-podman), or the rootfs archive *rootfs* with its
    ``rootfs-<name>.json`` *meta* checked, unpacked and run with bwrap (``mcp_rootfs``, sandbox-ai-bwrap).
    sandbox-ai has no allowlist for image servers: an allowlist entry gets the full network."""
    import tempfile
    state = tempfile.mkdtemp(prefix="smoke-sandbox-ai-")
    if runner != "sandbox-ai-podman":
        # the rootfs store of the bwrap runner lives below XDG_DATA_HOME: a fresh one per smoke run. Never for
        # Podman: rootless podman keeps its images below XDG_DATA_HOME too, and a fresh one would not hold the
        # image the workflow has just pulled ("image not known").
        os.environ.setdefault("XDG_DATA_HOME", os.path.join(state, "data"))
    if network in ("full", "allowlist"):
        # sandbox-ai (0.2.81 on) keeps a server of the network egress-all to its session unless your defaults say
        # internet (mcp_egress_default); a smoke run has no session: a defaults file of its own says internet
        # (read when the network plan is made, its path in the plan, so it stays for the run).
        config_home = os.path.join(state, "config")
        os.makedirs(os.path.join(config_home, "sandbox-ai"))
        with open(os.path.join(config_home, "sandbox-ai", "defaults.json"), "w", encoding="utf-8") as handle:
            json.dump({"mcp_egress_default": "internet"}, handle)
        os.environ["XDG_CONFIG_HOME"] = config_home
    mcp = load_module(os.path.join(checkout, "sandbox", "mcp.py"), "sandbox_ai_mcp_for_smoke")
    definition = {"network": "full" if network in ("full", "allowlist") else "none", "env": sorted(env),
                  "mounts": [{"target": target, "host": host, "mode": "rw" if writable else "ro"}
                             for host, target, writable in mounts]}
    if allow_private and definition["network"] != "none":
        # The smoke's local target (an address of this machine): opened as a pentester opens it
        # (mcp add --allow-private ADDRESS/32) - sandbox-ai's egress guard keeps a server out of your network.
        definition["allow_private"] = list(allow_private)
    environment = {**os.environ, **env}
    if runner == "sandbox-ai-podman":
        definition = mcp.validated_image({**definition, "image": image}, "smoke")
        return image_command(mcp, definition), environment, {"image": image}
    if runner != "sandbox-ai-bwrap":
        raise ValueError(f"runner: sandbox-ai-podman or sandbox-ai-bwrap, not {runner}")
    rootfs_module = mcp.rootfs_module()
    meta = meta or {}
    tree = rootfs_module.install(os.path.abspath(rootfs), meta["sha256"])
    definition = mcp.validated_image({**definition, "rootfs": {
        "path": str(tree), "sha256": meta["sha256"], "entrypoint": meta["entrypoint"],
        "user": meta.get("user", 65534), "workdir": meta.get("workdir", "/tmp"), "env": meta.get("env", {})}},
        "smoke")
    checked = os.path.join(state, "definition.json")
    # As sandbox-ai's mcp start writes it: with the egress rules of the server's network plan, which mcp_rootfs loads
    # into each connection's namespace (a sandbox-ai with egress rules refuses a server with network without them).
    if hasattr(mcp, "server_network"):
        definition = {**definition, "egress": mcp.server_network("smoke", definition).get("egress")}
    with open(checked, "w", encoding="utf-8") as handle:
        json.dump(definition, handle)
    return rootfs_module.bwrap_command(checked, definition), environment, {"rootfs_sha256": meta["sha256"]}


def escape_annotation(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotation(report: dict) -> str:
    """A GitHub Actions error annotation for a failed smoke run: the exception, the failed checks and the end of
    stderr, so the reason can be read from the check run without the job log."""
    lines = [f"runner {report.get('runner')}, image {report.get('image')}"]
    if report.get("exception"):
        lines.append(f"exception: {report['exception']}")
    for check in report.get("checks", []):
        if not check.get("ok"):
            lines.append(f"failed: {check.get('check')} expected {check.get('expect', check.get('missing'))!r}, "
                         f"got {str(check.get('text', ''))[:300]!r}")
    tail = str(report.get("stderr_tail") or "").strip()
    if tail:
        lines.append("stderr: " + tail[-1500:])
    return (f"::error title=smoke {report.get('name')} ({report.get('runner')})::"
            f"{escape_annotation(chr(10).join(lines))}")


class Session:
    def __init__(self, argv: list[str], env_fd: int | None, env: dict | None = None) -> None:
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE,
                                     pass_fds=(env_fd,) if env_fd is not None else (), env=env)
        self.sel = selectors.DefaultSelector()
        self.sel.register(self.proc.stdout, selectors.EVENT_READ)
        self.buf = b""
        self.next_id = 1

    def send(self, message: dict) -> None:
        self.proc.stdin.write(json.dumps(message).encode() + b"\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict, timeout: float) -> dict:
        ident = self.next_id
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": ident, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while True:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                if not line.strip():
                    continue
                try:
                    message = json.loads(line)
                except ValueError:
                    raise RuntimeError(f"not JSON-RPC on stdout: {line[:200]!r}") from None
                if message.get("id") == ident and ("result" in message or "error" in message):
                    return message
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"{method}: no answer within {timeout:g} s")
            if not self.sel.select(left):
                continue
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                raise RuntimeError(f"{method}: the server closed stdout (exit {self.proc.poll()})")
            self.buf += chunk

    def close(self) -> str:
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        return self.proc.stderr.read().decode("utf-8", "replace")


def result_text(message: dict) -> str:
    if "error" in message:
        return "JSON-RPC error: " + json.dumps(message["error"])
    content = message.get("result", {}).get("content") or []
    return "\n".join(c.get("text", "") for c in content if isinstance(c, dict))


def check_tools_file(report: dict, names: list[str], path: str) -> bool:
    """Whether tools/list offered exactly the tools of *path* (``{"tools": [...]}``)."""
    with open(path, encoding="utf-8") as handle:
        recorded = json.load(handle)["tools"]
    added = sorted(set(names) - set(recorded))
    gone = sorted(set(recorded) - set(names))
    report["checks"].append({"check": "tools.json", "ok": not added and not gone,
                             "not_recorded": added, "missing": gone})
    return not added and not gone


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--image", required=True, help="image reference or ID")
    parser.add_argument("--spec", required=True, help="servers/<name>/smoke.json")
    parser.add_argument("--var", action="append", default=[], help="NAME=VALUE for ${NAME}")
    parser.add_argument("--engine", default="podman", help="podman (default) or docker")
    parser.add_argument("--list-only", action="store_true",
                        help="initialize and tools/list only (no calls, no folders)")
    parser.add_argument("--print-argv", action="store_true")
    parser.add_argument("--axross", help="an axross checkout: its egress proxy for allowlist specs")
    parser.add_argument("--max-text", type=int, default=1500, help="result text shown per call")
    parser.add_argument("--tools-file", help="servers/<name>/tools.json: tools/list must offer "
                        "exactly these tools (a changed tool list fails)")
    opts = parser.parse_args(argv)

    variables = dict(v.split("=", 1) for v in opts.var)
    with open(opts.spec, encoding="utf-8") as handle:
        spec = json.load(handle)
    name = spec["name"]
    network = spec.get("network", "none")
    mounts = [] if opts.list_only else [
        (substitute(m["host"], variables), m["target"], bool(m.get("writable")))
        for m in spec.get("mounts", [])
    ]
    if opts.list_only and network == "allowlist":
        network = "none"  # tools/list needs no network (and CI has no axross proxy)
    proxy = None
    if network == "allowlist":
        if not opts.axross:
            parser.error("an allowlist spec needs --axross DIR (axross's egress proxy)")
        proxy = start_proxy(spec.get("hosts", []), opts.axross)
    read_fd, write_fd = os.pipe()
    os.write(write_fd, env_file(substitute(spec.get("env", {}), variables),
                                proxy.port if proxy else None))
    os.close(write_fd)
    argv = run_command(f"smoke-{name}", opts.image, network=network, mounts=mounts,
                       args=spec.get("args", []), program=opts.engine, env_fd=read_fd,
                       run_id=secrets.token_hex(4), egress_port=proxy.port if proxy else "")
    if opts.print_argv:
        print("argv:", json.dumps(argv))
    session = Session(argv, read_fd)
    os.close(read_fd)
    report = {"name": name, "image": opts.image, "network": network, "checks": []}
    ok = True
    try:
        init = session.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "axross-mcp-hub-smoke", "version": "1"}},
            spec.get("start_timeout", 60))
        info = init.get("result", {}).get("serverInfo", {})
        report["server"] = info
        report["protocolVersion"] = init.get("result", {}).get("protocolVersion")
        session.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = session.request("tools/list", {}, 60).get("result", {}).get("tools", [])
        names = [t.get("name") for t in tools]
        report["tools"] = names
        missing = [t for t in spec.get("expect_tools", []) if t not in names]
        report["checks"].append({"check": "tools/list", "ok": not missing, "missing": missing})
        ok &= not missing
        if opts.tools_file:
            ok &= check_tools_file(report, names, opts.tools_file)
        for call in [] if opts.list_only else spec.get("calls", []):
            arguments = substitute(call.get("arguments", {}), variables)
            started = time.monotonic()
            answer = session.request("tools/call", {"name": call["tool"], "arguments": arguments},
                                     call.get("timeout", 120))
            text = result_text(answer)
            expect = substitute(call.get("expect", ""), variables)
            passed = expect in text and "error" not in answer
            if call.get("expect_error"):
                passed = expect in text
            report["checks"].append({
                "check": f"tools/call {call['tool']}", "arguments": arguments, "ok": passed,
                "expect": expect, "seconds": round(time.monotonic() - started, 2),
                "text": text[: opts.max_text]})
            ok &= passed
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        ok = False
        report["exception"] = f"{type(exc).__name__}: {exc}"
    finally:
        report["stderr_tail"] = session.close()[-3000:]
        if proxy is not None:
            proxy.close()
    report["ok"] = bool(ok)
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
