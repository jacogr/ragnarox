# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Assemble temporary SHA-512 sources against the measured baseline."""

import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = "2a5b04ab67b0c532fc6f6fae614628b761e50eac506487c47aef675f6c19eb1c"


def variant(source, name):
    """Keep the original constants, public entry points and padding in every build."""
    # Reject source drift before using the known boundaries below.
    if hashlib.sha256(source.encode()).hexdigest() != BASE:
        raise ValueError("review SHA-512 source changes before timing")
    # The control uses exactly the unmodified public module.
    if name == "current":
        return source
    # Only the two reviewed compression bodies may be substituted.
    if name not in ("portable", "arm"):
        raise ValueError(name)
    prefix = source[:source.index("; Expand one")]
    prefix = prefix.replace("&import <lib:slice>", "&import <llvm:memory> { @llvm.memcpy.p0.p0.i64 }\n&import <lib:slice>")
    body = (HERE / f"{name}.xlls.in").read_text()
    tail = source[source.index("; Consume complete"):]
    start = tail.index("\t\t\t~block[~used] = %part/data[~i]")
    stop = tail.index("\t\t\t; Compress only complete")
    # Copy at most the free space in the private block and never read beyond a span.
    tail = tail[:start] + """			%room = sub i64 128, ~used
			%remaining = sub i64 %part/len, ~i
			%n = select i1 &(icmp ult i64 %remaining, %room), i64 %remaining, i64 %room
			@llvm.memcpy.p0.p0.i64(&addr(~block[~used]), &addr(%part/data[~i]), %n, false)
			~used = add i64 ~used, %n
			~i = add i64 ~i, %n
""" + tail[stop:]
    # xllc shorthand cannot express the target attribute on the ARM-only callee.
    if name == "arm":
        tail = tail.replace("@sha512.compress(~h, &addr(", "call void @sha512.compress(ptr &addr(~h[0]), ptr &addr(")
    return prefix + body + "\n" + tail
