# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise real pathname sockets and native bidirectional relay backpressure."""

import argparse
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def verify(source):
    """Run one copied executable without the toolchain or checkout on PATH."""
    with tempfile.TemporaryDirectory(prefix="m", dir=ROOT / "build") as tmp:
        base = Path(tmp)
        binary = Path(shutil.copy2(source, base / "relay"))
        env = {"PATH": ""}
        path = base / "mcp.sock"

        def probe(directory, expected):
            """Probe listener creation without leaving live descriptors."""
            result = subprocess.run([binary, "probe", directory], env=env, cwd=base, timeout=5)
            assert result.returncode == expected, (directory, result.returncode)

        probe(base, 0)
        probe(".", 1)
        probe(str(base) + "/", 1)
        probe(base / ("x" * 108), 1)
        directory = base / "public"
        directory.mkdir()
        directory.chmod(0o755)
        probe(directory, 1)
        link = base / "link"
        link.symlink_to(base)
        probe(link, 1)
        path.symlink_to(binary)
        probe(base, 1)
        assert path.is_symlink()
        path.unlink()
        path.write_text("untouched")
        probe(base, 1)
        assert path.read_text() == "untouched"
        path.unlink()
        with socket.socket(socket.AF_UNIX) as server:
            server.settimeout(4)
            server.bind(str(path))
            path.chmod(0o600)
            server.listen()
            probe(base, 1)
            peer, _ = server.accept()
            peer.close()
            assert path.is_socket()
            # A missing stdin or stdout must fail before even connecting.
            for closed in ((0,), (1,), (0, 1)):
                def close_standard(fds=closed):
                    """Close only the child descriptors after pipe setup."""
                    # Preserve the other pipe in each single-descriptor case.
                    for fd in fds:
                        os.close(fd)

                with subprocess.Popen([binary, "mcp", base], cwd=base, env=env,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, preexec_fn=close_standard) as child:
                    try:
                        # Keep parent stdin open so a broken relay cannot exit via EOF.
                        assert child.wait(timeout=2) == 1
                        assert child.stdout.read() == b"" and child.stderr.read() == b""
                        assert not select.select([server], [], [], 0)[0]
                    finally:
                        # Bound a regression that polls a reused descriptor forever.
                        if child.poll() is None:
                            child.kill()

            with subprocess.Popen([binary, "mcp", base], cwd=base, env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    conn, _ = server.accept()
                    with conn:
                        conn.settimeout(4)
                        request = os.urandom(8193)
                        proc.stdin.write(request)
                        proc.stdin.flush()
                        received = bytearray()
                        # A single read can end on either side of a chunk boundary.
                        while len(received) < len(request):
                            part = conn.recv(503)
                            assert part
                            received.extend(part)
                        assert bytes(received) == request
                        reply = os.urandom(81921)
                        conn.setblocking(False)
                        sent = 0
                        # Drain stdout with a timeout while leaving stdin open.
                        result = bytearray()
                        while len(result) < len(reply):
                            targets = [conn] if sent < len(reply) else []
                            ready, writable, _ = select.select([proc.stdout], targets, [], 4)
                            assert ready or writable
                            # Fragment the reply across writes and EOF boundaries.
                            if writable:
                                sent += conn.send(reply[sent:sent + 3071])
                                # Deliver EOF with the final pending output chunk.
                                if sent == len(reply):
                                    conn.shutdown(socket.SHUT_WR)
                            # Avoid a blocking read while the relay is still polling.
                            if not ready:
                                continue
                            part = proc.stdout.read1(509)
                            assert part
                            result.extend(part)
                        assert bytes(result) == reply
                        assert proc.wait(timeout=5) == 0
                        assert proc.stderr.read() == b""
                finally:
                    # Reap the relay even on an assertion failure.
                    if proc.poll() is None:
                        proc.terminate()
        # A stale private socket can be reclaimed after the server exits.
        probe(base, 0)
        assert not path.exists()
        print(source.name, "owner checks, stale recovery and native relay passed")


# Compile the native fixture separately at each requested optimization level.
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    verify(parser.parse_args().binary)
