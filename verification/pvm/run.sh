#!/bin/sh
# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu
out="$PWD/build/verification/pvm"
export CARGO_TARGET_DIR="$out/target" CARGO_HOME="$out/cargo-home"
mkdir -p "$out"
"${XLLC:-build/xllc}" build verification/pvm/bridge.xlls \
    -I rx-pvm=pvm -I rx-codecs=codecs -I lib=vendor/xllc-lib/lib \
    --emit=obj -O2 -o "$out/bridge.o"
export PVM_BRIDGE="$out/bridge.o"
cargo run --locked --release --manifest-path verification/pvm/reference/Cargo.toml
