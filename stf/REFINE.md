<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Refine

## Historical lookup and segment export

Gray Paper v0.8.1 Appendix B defines these calls in the Refine host
function table. They borrow sparse invocation RAM. Local failures use
the same HostError channel as Accumulate.

Call 7 reads a 32-byte hash at r8. The service in r7 defaults to the
work item service for the all-ones sentinel. The lookup uses the package
lookup time. Missing values return NONE. A hit returns its full length
and copies the requested range using r9 through r11. Gas is 1125 plus
the rounded memory term at rate 264 on the requested length.

Call 8 charges 3521 and copies at most 4104 bytes from r7, taking
the length from r8. Each segment owns its bytes and ends with zero
padding. Initialize Exports with the package-wide offset, zero count
and disjoint caller-owned slots. A successful export returns the
offset plus the previous count. The first inaccessible source byte
causes panic even at the 3072-segment limit. A valid request beyond
the limit returns FULL. A short local array returns Resources.

## Modules and machines

Initialize each invocation with `@inner.init(modules, machines, code)`.
Supply disjoint writable arrays and an empty code arena. Set the
`ram/pages` slice of each machine slot to its own exclusive page pool
before use. Keep the historical service view immutable throughout
execution. The caller can reuse all buffers after the invocation.

Call 9 validates a raw program at PC zero. Mode zero copies guest
bytes into the arena so later writes cannot change the program.
Mode one borrows a clipped historical preimage using the same service
selection as call 7. Gas is 1862 plus the rounded memory term on r9
at rate 264 or 366 respectively. Invalid modes pay only the base.
Malformed programs return HUH without reserving arena space.

Call 10 charges 1862 and checks the requested entry against the
program mask. Each new machine starts with empty RAM and an uncharged
block. The smallest free identifier is chosen independently in each
namespace. The protocol allows 128 module handles and 63 machines.
FULL takes precedence over invalid pointers and handles. Smaller
local buffers may cause Resources if a valid allocation cannot fit.

Call 15 can remove either a module or a machine. Existing machines
keep their program after module removal. Its handle becomes reusable
when the last machine releases it. Copied code space becomes reusable
at the same point. Supply enough space for all live copies plus the
next candidate. Compile reuses gaps and compacts only when the free
space is fragmented. Machines reference handles through compaction.
Do not retain internal program views across calls. Borrowed historical
programs never occupy or move with the code arena.

## Inner memory and execution

Calls 11 and 12 exchange bytes between outer and inner sparse RAM.
The complete outer interval is checked before machine presence and
the inner interval. Outer permission failures panic. Inner failures
return OOB without a partial copy. Empty transfers require no pages.

Call 13 checks the entire page range before applying a change. Mode
zero frees pages, modes one and two clear contents and set read or
write access, and modes three and four preserve bytes and require
previously mapped pages. The sparse pool reuses freed slots,
rebuilding its index when necessary. Size each pool for the peak
number of simultaneously accessible pages. Capacity failure leaves
the page map unchanged.

Call 14 exchanges a little-endian gas word and thirteen register words
through a writable 112-byte record at r8. The base charge is 968.
Reserve the inner gas even for a missing machine. Only a completed
run refunds its remainder. RAM, PC and the block charge flag persist.
HOST advances over the instruction and returns the host index in r8.
FAULT returns the page address and keeps the PC for retry. HALT,
PANIC and OOG leave r8 unchanged. All five are ordinary returns to
the outer guest.

## Invocation

Use `@refine.run(request, services, scratch)` from `rx-stf:refine`
for one work item. This is the off-chain invocation in Appendix B
(refinvocation and refinemutator). Supply the canonical package wire,
profile, core, item index, authorization output in trace, previous
export count in offset and one row per item in both data matrices.
The importer supplies verified 4104-byte segments in manifest order.
The invocation checks extrinsic lengths and BLAKE2b-256 digests.
Keep the service state and input views live and immutable.

The work item's historical code runs at PC zero with its refine gas
limit. Arguments encode core, index and service as general naturals,
then the variable payload and the hash of the entire package.
Provide separate writable argument space (payload length plus 64
bytes suffices), standard pages, output buffer, export slots and the
module, machine and arena storage described above. Keep all scratch
disjoint from inputs and from other active invocations.

The result reports gas used and the work result. Output and exports
borrow the caller buffers until reuse. Only success (0) publishes
segments. Out of gas (1) and panic (2) discard them. Missing code (5)
and code over 4,000,000 bytes (6) consume no gas. Invalid invocation
inputs and local resource refusals stay outside these result tags.
