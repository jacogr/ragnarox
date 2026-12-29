#!/usr/bin/env python3
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline JAM codec comparisons with pinned binary and JSON examples."""

import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "verification/trie"))
from verify import build_library

REVISION = "3044cc34256adc5fad4699935d04c24a41e7e5cd"
KINDS = {
    "block": 0, "header_0": 1, "header_1": 1, "refine_context": 2,
    "work_item": 3, "work_package": 4, "work_result_0": 5, "work_result_1": 5,
    "work_report": 6, "many_dependencies-1": 7, "tickets_extrinsic": 8,
    "preimages_extrinsic": 9, "assurances_extrinsic": 10, "guarantees_extrinsic": 11,
    "disputes_extrinsic": 12, "extrinsic": 13,
}
PINS = {
    "codec/full/assurances_extrinsic.bin": "967758acbcaef78cae7a52437d81331c7f86f2f08a6d23f7162d9f00a2de1be2",
    "codec/full/block.bin": "5225ab0e62196ce5dff7f5267859a481a437681f0e55618c6d1455fbdc89ff93",
    "codec/full/disputes_extrinsic.bin": "406e8d9bb8e42a02858f1766950aae43b65b2c239bbd01db9563091843dd331c",
    "codec/full/extrinsic.bin": "fad3ebf1a14952242671f1d6aa9d499b383e601d18dec897126e1e77cefc2d1c",
    "codec/full/guarantees_extrinsic.bin": "0c24ebf222cf30c5cfcb2dc760523a24a0ade17c856372cb07fab3e5ae2a953d",
    "codec/full/header_0.bin": "561f0f46ab42deadf2195a63e86c92807a04913379be31e76f0b7da8ede77353",
    "codec/full/header_1.bin": "161b1a4d59b7a4f0c74e54f59a7cd232aaa78608b68bb03a86ed48584d138be2",
    "codec/full/preimages_extrinsic.bin": "874f3bed57dab9927170d5344b8489ad0662d5ee0c22a58ca25a362415cc8c90",
    "codec/full/refine_context.bin": "06d8a7039739a432611c38f36b4650a13cce0a62bd551ba5f71fba9d36d5e0e5",
    "codec/full/tickets_extrinsic.bin": "29050e72326273a7963cb15834e5eb14d2c6e756382d7234df4afc52cb5a4548",
    "codec/full/work_item.bin": "06b6df1e56735adf9bd0b3a2f7ac84e7ad2e9034e05c78a555ec9ea6f0665a7a",
    "codec/full/work_package.bin": "7b812b2d1412ea3b97b61c478e6a0988a9dd198043e0c53a022f56a175f11cd6",
    "codec/full/work_report.bin": "a10253cf6a7c1f4114ec18e9c8971f2f594f024ccb07bd223d80b9865392b2da",
    "codec/full/work_report.json": "75aa79ea6a253c870f1e3b76a42a9ae80c8ebe4b0a4f38af517d517235de6da6",
    "codec/full/work_result_0.bin": "ef9d7dcab1894c799b7c4609982f4f2b4be99980edc9abec783c6d53e7126a4f",
    "codec/full/work_result_1.bin": "9bab12a66031736bad3bde9abde8a4a62f7b199ef2a9ce93b58eba77cab2b09d",
    "codec/tiny/assurances_extrinsic.bin": "e070f8e2d079e40ce455e286e8d10806615d47c2c2e1c0d9ed242079243baefc",
    "codec/tiny/block.bin": "311d8e3fb9cf68e6198103f766f1e7515d11fb48bc1824d9659e5f16f32e9382",
    "codec/tiny/disputes_extrinsic.bin": "422f368200305e021f413bd7c5491587b9d6e1e7e056af6fb85385c816006eb6",
    "codec/tiny/extrinsic.bin": "a486dc58d90de5d74387310987a89ddbc3a77756c5b81a02203ad0266de6b4a2",
    "codec/tiny/guarantees_extrinsic.bin": "ffb38521c3bff123a9b79bf0ac55172863e861fa5460d45bcb5207521fc27d49",
    "codec/tiny/header_0.bin": "fee952b0759785337b1aa0aeae46ae2f3087737c07e88072114d28c43fa1164d",
    "codec/tiny/header_1.bin": "42001be6bb98c6dde3b8352f39f6ba1122f33d71b7fda4594633343f0b4537b9",
    "codec/tiny/preimages_extrinsic.bin": "874f3bed57dab9927170d5344b8489ad0662d5ee0c22a58ca25a362415cc8c90",
    "codec/tiny/refine_context.bin": "06d8a7039739a432611c38f36b4650a13cce0a62bd551ba5f71fba9d36d5e0e5",
    "codec/tiny/tickets_extrinsic.bin": "69d59e7ec8933d92a202d7a439b05f5f69ae3c0a4bf00bc08bf68dcaa256bde3",
    "codec/tiny/work_item.bin": "06b6df1e56735adf9bd0b3a2f7ac84e7ad2e9034e05c78a555ec9ea6f0665a7a",
    "codec/tiny/work_package.bin": "7b812b2d1412ea3b97b61c478e6a0988a9dd198043e0c53a022f56a175f11cd6",
    "codec/tiny/work_report.bin": "664a85227c6b02292e83b4575d2271fedb96880daad4b95bcd02eef1a28e5d66",
    "codec/tiny/work_report.json": "96cbe2ab221e97973eb5effcbec28ea2ea02c74a510bfff1cfbc097a1faba47f",
    "codec/tiny/work_result_0.bin": "ef9d7dcab1894c799b7c4609982f4f2b4be99980edc9abec783c6d53e7126a4f",
    "codec/tiny/work_result_1.bin": "9bab12a66031736bad3bde9abde8a4a62f7b199ef2a9ce93b58eba77cab2b09d",
    "stf/reports/full/many_dependencies-1.bin": "c18e4d6df7f9e30feb8e697d1a4016df6adde28f7f6f9230c1b001283197d57e",
    "stf/reports/full/many_dependencies-1.json": "31834975af4e43cc5640c1600c7c4a94b80c13880d7670342847691c39acbef8",
    "stf/reports/tiny/many_dependencies-1.bin": "81d186b6bc790346e764674e1a54f01812c138ebc3d19c8a14555c90f40c3d0c",
    "stf/reports/tiny/many_dependencies-1.json": "3905888771de2269c0efd73ab858607354182eccad47c1b31e95661692816e9f",
}


def compile_bridge(out):
    """Use the repository compiler and keep native buffers owned by the host."""
    lib = build_library(out, HERE / "bridge.xlls", ["-I", "rx-types=types", "-I", "rx-codecs=codecs"])
    ptr, size = c.c_void_p, c.c_uint64
    lib.rx_roundtrip.argtypes = [c.c_int32, c.c_bool, ptr, size, ptr, ptr]
    lib.rx_roundtrip.restype = c.c_bool
    lib.rx_header.argtypes = [ptr, size, ptr]
    lib.rx_header.restype = size
    return lib


def roundtrip(lib, label, kind, full, data):
    """Require exact input consumption, output length and byte identity."""
    out = c.create_string_buffer(len(data))
    scratch = c.create_string_buffer(len(data))
    # Never accept a partially initialized output.
    if not lib.rx_roundtrip(kind, full, data, len(data), out, scratch):
        raise ValueError(f"{label}: native codec rejected the example")
    # Compare against original bytes even when parsing and writing agree.
    if out.raw != data:
        raise ValueError(f"{label}: re-encoding changed the supplied bytes")


def pinned(root, name):
    """Check original bytes before passing any external data to the adapter."""
    data = (root / name).read_bytes()
    # Do not silently use examples from another version.
    if hashlib.sha256(data).hexdigest() != PINS[name]:
        raise ValueError(f"{name}: expected the unchanged file at {REVISION}")
    return data


def report_bytes(label, data, source, stf):
    """Check one lookup count, ordered pairs and the following digest boundary."""
    report = source
    # The first guarantee supplies a nonempty lookup and a known end marker.
    if stf:
        guarantee = source["input"]["guarantees"][0]
        report = guarantee["report"]
        # The next field must start immediately after this report.
        if data[792:796] != guarantee["slot"].to_bytes(4, "little"):
            raise ValueError(f"{label}: wrong guarantee slot boundary")
        data = data[1:792]
    pairs = report["segment_root_lookup"]
    results = report["results"]
    offset = 436 if stf else 313
    expected = bytes([len(pairs)])
    # Keep upstream order and encode the pair count only once.
    for pair in pairs:
        expected += bytes.fromhex(pair["work_package_hash"][2:] + pair["segment_tree_root"][2:])
    expected += bytes([len(results)]) + results[0]["service_id"].to_bytes(4, "little")
    # A second count would displace the digest even for an empty lookup.
    if data[offset:offset + len(expected)] != expected:
        raise ValueError(f"{label}: lookup or digest boundary mismatch")
    return data


def verify(lib, root):
    """Run each standalone type and the first report of both STF examples."""
    # Use each directory's actual profile even for byte-identical examples.
    for profile in ("tiny", "full"):
        # Pin the complete source before extracting the checked report.
        for name, kind in KINDS.items():
            base = "stf/reports" if kind == 7 else "codec"
            path = f"{base}/{profile}/{name}"
            data = pinned(root, path + ".bin")
            # Exercise both empty and four-pair lookups against independent JSON.
            if kind in (6, 7):
                data = report_bytes(path, data, json.loads(pinned(root, path + ".json")), kind == 7)
            roundtrip(lib, path, kind, profile == "full", data)
        print(f"{profile}: {len(KINDS)} exact round trips, 2 lookup boundaries")


def main():
    """Compile in disposable local storage and use only supplied files."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        verify(compile_bridge(Path(tmp)), args.root)


# Permit host-side checks to reuse the adapter without running the CLI.
if __name__ == "__main__":
    main()
