# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

XLLC ?= build/xllc
IMPORTS = -I lib=vendor/xllc-lib/lib -I vendor/xllc-bindings/bindings/libc
ifneq ($(wildcard codecs),)
IMPORTS += -I rx-codecs=codecs
endif
ifneq ($(wildcard pvm),)
IMPORTS += -I rx-pvm=pvm
endif

.PHONY: check setup verify-pvm bench-pvm bench-pvm-gas
check: setup
	XLLC="$(XLLC)" tools/native-xllc test tests $(IMPORTS) -O0
	XLLC="$(XLLC)" tools/native-xllc test tests $(IMPORTS) -O3

# Run the independent interpreter comparison separately from PR checks.
verify-pvm: setup
	XLLC="$(XLLC)" sh verification/pvm/run.sh

bench-pvm: setup
	XLLC="$(XLLC)" python3 verification/pvm/bench.py --mode bounded

bench-pvm-gas: setup
	XLLC="$(XLLC)" python3 verification/pvm/bench.py --mode gas-only

setup:
	git submodule update --init
	test -f vendor/graypaper/text/serialization.tex
ifeq ($(XLLC),build/xllc)
	sh tools/nightly.sh
endif
	$(XLLC) --version
