; Copyright (c) 2026 ragnarox contributors
; SPDX-License-Identifier: MIT OR Apache-2.0

; Diagnostic build only. This caller uses exactly one thread for transport commands.
@meter = private global [35 x i64] zeroinitializer

; Snapshot and clear per-operation polls, pending responses and buffer totals.
define void @rx_meter(ptr(i64) %out) {
	~s: ptr(i64) = @meter
	~i: i64 = 0
	; Export a disjoint copy before resetting each slot.
	&while icmp ult i64 ~i, 35 {
		%out[~i] = ~s[~i]
		~s[~i] = 0
		~i = add i64 ~i, 1
	}
	&ret
}

; Separate accepted transfer bytes from repeated buffer offers during backpressure.
define private void @meter.add(&const %NetCommand ~cmd, &const %NetEvent ~event) {
	~s: ptr(i64) = @meter
	%op = ~cmd/op
	; The fixed table covers every ABI command.
	&if icmp uge i64 %op, 15 { &ret }
	~s[%op] = add i64 ~s[%op], 1
	; A pending event retains the same operation.
	&if icmp eq i64 ~event/status, 1 {
		%i = add i64 15, %op
		~s[%i] = add i64 ~s[%i], 1
	}
	; Count both the offered send extent and actual bytes consumed.
	&if icmp eq i64 %op, 8 {
		~s[30] = add i64 ~s[30], ~cmd/input/len
		; Accepted prefixes exclude any unconsumed suffix.
		&if icmp eq i64 ~event/status, 5 { ~s[31] = add i64 ~s[31], ~event/value }
	}
	; The receive buffer is cleared even on a pending read.
	&if icmp eq i64 %op, 9 {
		~s[32] = add i64 ~s[32], ~cmd/output/len
		; Only Data contributes delivered bytes.
		&if icmp eq i64 ~event/status, 5 { ~s[33] = add i64 ~s[33], ~event/value }
	}
	&ret
}

; Count completed passes without observable application progress.
define void @meter.idle() {
	~s: ptr(i64) = @meter
	~s[34] = add i64 ~s[34], 1
	&ret
}
