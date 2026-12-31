# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the native MCP client against the optional node listener."""

import argparse
import json
from pathlib import Path
import select
import shutil
import signal
import subprocess
import tempfile

from lifecycle import ROOT, once, rejected, require, running
from listeners import layout


def query(binary, directory):
    """Drive the stdio relay using newline-delimited JSON-RPC."""
    with subprocess.Popen([binary, "mcp", directory], cwd=binary.parent, env={"PATH": ""},
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as child:
        def send(message):
            """Send a single bounded request to the client."""
            data = (json.dumps({"jsonrpc": "2.0", **message}) + "\n").encode()
            require(child.stdin.write(data) == len(data), "short request")

        def reply(number):
            """Require a complete reply with the expected request id."""
            require(select.select([child.stdout], [], [], 5)[0], "no MCP reply")
            message = json.loads(child.stdout.readline())
            require(message["id"] == number, message)
            return message["result"]

        # Close the relay even on a protocol assertion failure.
        try:
            send({"id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                             "clientInfo": {"name": "node", "version": "1"}}})
            require(reply(1)["protocolVersion"] == "2025-11-25", "protocol")
            send({"method": "notifications/initialized"})
            send({"id": 2, "method": "tools/call",
                  "params": {"name": "chain_heads", "arguments": {}}})
            result = reply(2)
            heads = result["structuredContent"]
            require(heads == json.loads(result["content"][0]["text"]), result)
            require(heads["best"] == heads["finalized"] and heads["best"]["slot"] == 0, heads)
            child.stdin.close()
            require(child.wait(timeout=5) == 0, "client shutdown")
            return heads
        # A failed client cannot keep the owner alive during teardown.
        finally:
            # Successful EOF has already closed the process.
            if child.poll() is None:
                child.kill()


def check(runtime, binary, config):
    """Check opt-in policy, private directory enforcement and clean reopen."""
    data = runtime / "d"
    data.mkdir(mode=0o700)
    path = data / "mcp.sock"
    run = [binary, "run", data, config]
    once([binary, "init", data, config, "--mcp"], 2)
    require(not list(data.iterdir()), "invalid arguments created an archive")
    once([binary, "init", data, config], 0)
    once(run + ["--mcp", "--mcp"], 2)
    with running(run, signal.SIGTERM):
        require(not path.exists(), "unexpected socket")
    data.chmod(0o755)
    rejected(run + ["--mcp"])
    data.chmod(0o700)
    path.write_bytes(b"occupied")
    rejected(run + ["--mcp"])
    path.rename(runtime / "preserved")
    with running(run + ["--mcp"], signal.SIGINT):
        require(path.is_socket(), path)
        expected = query(binary, data)
    require(not path.exists(), "socket survived SIGINT")
    overlay = runtime / "public.rxl"
    overlay.write_bytes(layout()[1])
    with running(run + ["--loopback", overlay, "--mcp"], signal.SIGTERM):
        require(query(binary, data) == expected, "changed heads after restart")
    require(not path.exists(), "socket survived SIGTERM")
    print("native MCP startup, private directory, relay and restart passed")


def main():
    """Copy only the executable and public configuration into the runtime."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    parser.add_argument("--runtime-parent", type=Path, default=ROOT / "build",
                        help="short absolute parent for the temporary Unix socket directory")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=options.runtime_parent.resolve(), prefix="") as directory:
        runtime = Path(directory)
        require(len(bytes(runtime / "d")) <= 94, "use --runtime-parent with a shorter directory")
        binary = runtime / "ragnarox"
        config = runtime / "0.rxn"
        shutil.copy(options.binary, binary)
        shutil.copyfile(options.configs / config.name, config)
        check(runtime, binary, config)


# Keep imports free of child processes.
if __name__ == "__main__":
    main()
