# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

XLLC ?= build/xllc
# Set PVM_FUSION=0 to compile the single-instruction control.
export PVM_FUSION ?= 1
# Set PVM_TAIL=0 to dispatch through the shared loop.
export PVM_TAIL ?= 1
IMPORTS = -I lib=vendor/xllc-lib/lib -I vendor/xllc-bindings/bindings/libc
ifneq ($(wildcard codecs),)
IMPORTS += -I rx-codecs=codecs
endif
ifneq ($(wildcard pvm),)
IMPORTS += -I rx-pvm=pvm
endif

.PHONY: check setup verify-pvm bench-pvm
check: setup
	XLLC="$(XLLC)" tools/native-xllc test tests $(IMPORTS) -O0
	XLLC="$(XLLC)" tools/native-xllc test tests $(IMPORTS) -O3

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
	XLLC="$(XLLC)" tools/native-xllc check verification/pvm/baseline.xlls $(IMPORTS)
