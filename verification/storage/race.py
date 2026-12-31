# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise proposal acquisition and restart across separate processes."""

import ctypes as c
import os
import select
import subprocess
import sys


def compete(image, path):
    """Race fresh processes and exit each immediately after its attempt."""
    args = [sys.executable, "-B", __file__, image._name, os.fsdecode(path)]
    children = []
    # Wait until every child has loaded the same native bridge.
    try:
        # A missing readiness signal indicates a broken test process.
        for _ in range(4):
            child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            children.append(child)
            # Refuse to race until the worker has its own live database handle.
            ready, _, _ = select.select([child.stdout], [], [], 30)
            # Bound readiness independently of the transaction timeout.
            if not ready or child.stdout.readline() != b"ready\n":
                raise ValueError("reservation worker failed to start")
        # Release every worker before collecting any result.
        for child in children:
            child.stdin.close()
        results = [child.wait(timeout=30) for child in children]
    # Avoid leaving children blocked when setup or an assertion fails.
    finally:
        # Clean up only the workers started by this test.
        for child in children:
            child.kill()
            child.wait()
            child.stdin.close()
            child.stdout.close()
    # Every contender must observe the same durable decision. An error
    # could conceal a failed read or commit even if another worker won.
    if sorted(results) != [11, 12, 12, 12]:
        raise ValueError(f"expected one acquisition and three pending results, got {results}")
    check = subprocess.run(args, input=b"", stdout=subprocess.PIPE, timeout=30)
    # A previous process may have signed even though no reply was recorded.
    if check.returncode != 12 or check.stdout != b"ready\n":
        raise ValueError("pending reservation lost on process restart")
    print("reservation race", results, "reopen", check.returncode)


# Simulate loss of the host immediately after the native call.
if __name__ == "__main__":
    image = c.CDLL(sys.argv[1])
    image.rx_worker_size.restype = c.c_uint64
    worker = (c.c_uint64 * ((image.rx_worker_size() + 7) // 8))()
    image.rx_worker_open.argtypes = [c.c_void_p, c.c_char_p, c.c_uint64]
    image.rx_worker_open.restype = c.c_bool
    fn = image.rx_attempt
    fn.argtypes = [c.c_void_p]
    fn.restype = c.c_uint8
    filename = os.fsencode(sys.argv[2])
    # Setup failure has a distinct exit code from every reservation outcome.
    if not image.rx_worker_open(worker, filename, len(filename) + 1):
        raise ValueError("worker failed to open the store")
    print("ready", flush=True)
    sys.stdin.buffer.read()
    status = fn(worker)
    os._exit(255 if status == 255 else status + 10)
