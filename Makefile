# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

XLLC ?= build/xllc
IMPORTS = -I lib=vendor/xllc-lib/lib -I vendor/xllc-bindings-libc/bindings
ifneq ($(wildcard codecs),)
IMPORTS += -I rx-codecs=codecs
endif
ifneq ($(wildcard pvm),)
IMPORTS += -I rx-pvm=pvm
endif

.PHONY: check setup
check: setup
	$(XLLC) test tests $(IMPORTS) -O0
	$(XLLC) test tests $(IMPORTS) -O2

setup:
	git submodule update --init
	test -f vendor/graypaper/text/serialization.tex
ifeq ($(XLLC),build/xllc)
	sh tools/nightly.sh
endif
	$(XLLC) --version
