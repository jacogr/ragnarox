# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Drive signed CE 141 through two real endpoints and the xllc frame parser."""

import argparse
import ctypes as c
from pathlib import Path
import tempfile

from adapter import HERE, ROOT, Endpoint, build_library, fixtures, library, require, view
from inbox import assurance


def check(image, live, sender, receiver, body, full, valid):
    """Use a fresh link for each admission or rejection."""
    a = Endpoint(image, sender, [receiver])
    b = Endpoint(image, receiver, [sender])
    # Pass only the destination key and unframed bytes to the fixture.
    try:
        require(live(c.byref(a.owner), c.byref(b.owner), c.byref(view(receiver[0])),
                     c.byref(view(body)), full, valid), f"CE 141 full={full} valid={valid}")
    # Release both endpoints even if an intermediate protocol check fails.
    finally:
        b.shutdown()
        a.shutdown()


def main():
    """Link the same peer and application code at each optimization level."""
    parser = argparse.ArgumentParser()
    parser.add_argument("adapter", type=Path)
    parser.add_argument("identities", type=Path)
    options = parser.parse_args()
    receiver, tiny, large = fixtures(options.identities, [0, 5, 1022])
    imports = ["-I", "fixture=verification/network"]
    # The assurance receiver validates signatures against a local roster.
    for name in ("network", "assurance", "types", "codecs", "stf"):
        imports.extend(["-I", f"rx-{name}={name}"])
    # Both bridges operate on the same transport library.
    for level in ("-O0", "-O3"):
        # Keep distinct output paths so the loader cannot reuse an earlier image.
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            out = Path(directory)
            (out / "live").mkdir()
            image = library(out, options.adapter, level)
            driver = build_library(out / "live", HERE / "live.xlls", imports, level=level,
                                   libraries=(options.adapter.resolve(),))
            live = driver.rx_live
            live.argtypes = [c.c_void_p]*4 + [c.c_bool]*2
            live.restype = c.c_bool
            # A different authenticated signer must not relay another validator's vote.
            for full, sender, relay in ((False, tiny, large), (True, large, tiny)):
                body = assurance(full)
                check(image, live, sender, receiver, body, full, True)
                check(image, live, sender, receiver, body[:-1] + bytes([body[-1] ^ 1]), full, False)
                check(image, live, relay, receiver, body, full, False)
            print(level, "CE 141 loopback passed", flush=True)


# Imports must not bind sockets or start a transport.
if __name__ == "__main__":
    main()
