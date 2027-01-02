# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

XLLC ?= build/xllc
# Set PVM_FUSION=1 to enable prepared instruction fusion.
export PVM_FUSION ?= 0

.PHONY: check setup verify-pvm bench-pvm
check: check-debug check-release

.PHONY: check-debug check-release check-bridges
check-debug: check-bridges
	XLLC="$(XLLC)" tools/native-xllc test tests -O0

check-bridges: setup
	# Check each STF bridge in its own import scope without fetching vectors.
	for bridge in verification/stf/*.xlls; do \
		XLLC="$(XLLC)" tools/native-xllc check "$$bridge" || exit 1; \
	done
	# Verify the shared native node namespace without linking the transport.
	XLLC="$(XLLC)" tools/native-xllc check verification/node/combined.xlls
	# Compile the opt-in driver without running the wall-clock scenarios.
	XLLC="$(XLLC)" tools/native-xllc check node/main.xlls -Dnode_public_tiny
	# Check unsigned native startup independently of the signed driver.
	XLLC="$(XLLC)" tools/native-xllc check node/main.xlls -Dnode_native_plain

check-release: check-bridges
	XLLC="$(XLLC)" tools/native-xllc test tests -O3

# Run the independent interpreter comparison separately from PR checks.
verify-pvm: setup
	XLLC="$(XLLC)" sh verification/pvm/run.sh

bench-pvm: setup
	XLLC="$(XLLC)" python3 verification/pvm/bench.py

setup:
	git submodule update --init
	test -f vendor/graypaper/text/serialization.tex
ifeq ($(XLLC),build/xllc)
	sh tools/nightly.sh
endif
	$(XLLC) --version
	# Check configuration guards and imports before compiling any native code.
	XLLC="$(XLLC)" tools/native-xllc check verification/pvm/baseline.xlls
	XLLC="$(XLLC)" tools/native-xllc check verification/crypto/bridge.xlls

.PHONY: storage-sqlite
storage-sqlite:
	python3 -B tools/storage_sqlite.py

.PHONY: network-transport verify-network-transport
network-transport:
	bash network/transport/build.sh

verify-network-transport: setup network-transport
	XLLC="$(XLLC)" python3 -B verification/network/adapter.py build/network/librx_transport.so verification/network/identities.py
	XLLC="$(XLLC)" python3 -B verification/network/cross.py build/network/librx_transport.so verification/network/identities.py

# Build the opt-in public Tiny node separately from routine checks.
.PHONY: node
node: setup storage-sqlite
	XLLC="$(XLLC)" tools/native-xllc build node/main.xlls -O3 --emit=obj -o build/node.o
	bash network/transport/build.sh node

# Keep the unsigned native archive build separate during migration.
.PHONY: node-native-plain
node-native-plain: setup
	XLLC="$(XLLC)" tools/native-xllc build node/main.xlls -Dnode_native_plain -O3 --emit=obj -o build/node-native-plain.o
	bash network/transport/build.sh node-native-plain

# Link only public Tiny fixture identities into this explicitly selected build.
.PHONY: node-public-tiny
node-public-tiny: node-signers
	XLLC="$(XLLC)" tools/native-xllc build node/main.xlls -Dnode_public_tiny -O3 --emit=obj -o build/node-public-tiny.o
	bash network/transport/build.sh node public-tiny

# Share the pinned static archive with the opt-in verifier.
.PHONY: node-signers verify-node-signers
node-signers: setup storage-sqlite
	cargo build --locked --release --manifest-path verification/node/signer/Cargo.toml --target-dir build/node-public

verify-node-signers: node-signers
	cargo build --locked --release --example public --manifest-path lib/crypto/bls/Cargo.toml --target-dir build/bls
	# Exercise the exact linked signing providers at both optimization levels.
	for level in 0 3; do \
		XLLC="$(XLLC)" tools/native-xllc build verification/node/sign.xlls -O$$level --emit=obj -o build/sign.o && \
		bash network/transport/build.sh sign public-tiny && \
		python3 -B verification/node/sign.py || exit 1; \
	done
