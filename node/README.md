<!--
Copyright (c) 2026, 2027 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Native Tiny node

The node opens only the public [Tiny report
branch genesis](../network/VALIDATORS.md#signed-report-branch). The
ordinary executable holds an exclusive archive lock and can run two loopback
listeners with authenticated JAMNP-S greetings. It initializes a native genesis archive and
reopens it read-only. The explicit public Tiny signing build can
produce and import signed blocks, replay its archive and participate in
the [six-process local network](PANEL.md).

## Build and exercise

Run from the root with the usual xllc, C and Rust build dependencies.
The offline fixture generator uses Python and Node.js and the existing
public Bandersnatch and BLS examples. No interpreter runs in the node.

```sh
make node
cargo fetch --locked --manifest-path lib/crypto/bandersnatch/Cargo.toml
CARGO_TARGET_DIR="$PWD/build/bls" cargo build --release --locked --manifest-path lib/crypto/bls/Cargo.toml --example public
python3 -B verification/node/public.py build/public-tiny
python3 -B verification/node/lifecycle.py build/ragnarox build/public-tiny
mkdir -m 700 build/node-0
build/ragnarox init "$PWD/build/node-0" build/public-tiny/0.rxn
build/ragnarox run "$PWD/build/node-0" build/public-tiny/0.rxn
```

The lifecycle test copies just the executable and two supplied public
configurations into a fresh runtime directory and clears the child's
environment except for an empty `PATH`. The process needs no checkout,
compiler or helper executable.

Generate each configuration once. Choose one position from 0 through
5 and a separate private, absolute directory for each node. Use only a
local filesystem with directory locks. Keep the directory, its contents
and the configuration under the operator's control. Do not move or
replace files while the node runs. Public test positions are reproducible
by anyone and unsuitable for production.

The ordinary `init` command creates a private `native/` child and writes
the genesis archive under `native/db/`. It exits only after checking
the initial rows and closing the store. A failed initialization may
leave a partial directory. Preserve that directory for inspection and
use a fresh directory for a new fixture. The `run` command requires an
existing complete archive. It prints `ready` after read-only recovery.
Send SIGINT or SIGTERM, wait for exit status zero, then use the same
`run` command to reopen. Both commands hold a nonblocking exclusive
directory lock through archive shutdown. Use an absolute path without
a trailing slash. The filesystem root and final symlinks are refused.

### Existing directories

Use separate data directories for ordinary and public fixture builds.
The ordinary build refuses `node.sqlite` and its journal, WAL and SHM
sidecars. The explicit public and recovery builds use SQLite and refuse
any `native` entry, including a partial directory or dangling symlink.
No command converts an archive or falls back to another format.
Keep existing SQLite directories intact and retain the compatible
executable for them. Initialize a separate directory for a new ordinary
fixture. Never reuse an ordinary directory for signing.

The native instance label and configuration binding check local
consistency. They cannot detect a matching clone or rollback. The
ordinary owner only accepts the two genesis transactions and cannot
authorize signing.

## Identity and recovery

The binary configuration is the four bytes `RXN1`, one unsigned public
position byte and a canonical [RXB1 record](../storage/record.xlls).
The record binds Tiny geometry, the exact genesis header and its
19-entry posterior. The node checks the pinned header hash, recomputed
trie root and state commitment in the header. The position selects the
public validator at that ordered index.

Initialization imports the anchor through the selected `%Store`,
then inserts the 32-byte BLAKE2b-256 digest of the complete configuration
under the four-byte key `RXN1`. A missing marker fails recovery even if
the initial block was committed. Reopening checks this binding, the
custody clock, revision, eligibility, both heads, acceptance index,
link and posterior before exposing readiness. No missing row is rebuilt
from configuration on restart.

## Optional loopback listeners

The ordinary build links the pinned Google QUICHE adapter and its
BoringSSL dependency without SQLite or the public signing archive.
Setup may still fetch the SQLite sources. The build downloads
and verifies Bazel as described in the [transport build guide](../network/transport/README.md).
The separate verification library is unnecessary at runtime.

Supply the same public layout file to all six processes. Each process
selects its two ports from its own bound identity. Omit the option for
offline recovery. The following example reserves ports 31000 through
31011 by convention. Choose a free range on your host.

```sh
python3 -B verification/node/layout.py build/public-tiny/local.rxl 31000
build/ragnarox run "$PWD/build/node-0" build/public-tiny/0.rxn --loopback build/public-tiny/local.rxl
```

The layout contains the four ASCII bytes `RXL1`, twelve distinct LE16
ports in 1024 through 65535, then the exact six framed public identity
records from [identities.py](../verification/network/identities.py).
The first six ports select JAMNP-S listeners in validator order. The
remaining six select separate local evidence listeners in the same
order. Both bind only IPv6 `::1`. The node verifies the complete
2400-byte public identity section against its pinned BLAKE2b-256 digest
before binding. All fixture seeds are public. The layout is a local
address override and never changes the chain's validator metadata.

The optional listener check starts six processes from a disposable
directory with empty PATH. It checks all twelve port bindings, explicit
shutdown and restart, damaged profiles and a busy second socket.

```sh
python3 -B verification/node/listeners.py build/ragnarox build/public-tiny
```

## Authenticated Tiny grid

The standard listener drives the validator manager and persistent UP 0
streams. Before startup the node checks every Ed25519 key in the previous,
current and pending rosters against the pinned fixture identities.
Active positions at genesis must match the signing order. Previous and
pending positions can differ. The node overlays local destinations by
identity only in temporary metadata. The accepted genesis supplies
the handshake snapshot. Incoming greetings are hints. The plain layout
rejects announcements. With an explicit signing clock the owner walks
missing ancestors over CE 128 and verifies every transition locally.

The optional diagnostic build emits one 32-byte peer key after each
authenticated greeting on stdout following the ready line. Keep that
stream drained during the check. The ordinary executable omits this trace.
The test requires all eighteen directed greetings on the Tiny grid.

```sh
make setup
tools/native-xllc build node/main.xlls -O3 -Dnode_trace --emit=obj -o build/node.o
bash network/transport/build.sh node
python3 -B verification/node/grid.py build/ragnarox build/public-tiny
make node
```

## Local MCP queries

Use an absolute, owner-only data directory with mode 0700, no trailing
slash and enough room for `/mcp.sock` (at most 94 directory bytes on
Darwin). The listener is disabled unless `--mcp` follows the optional
loopback arguments. Start the owner after initialization.

```sh
build/ragnarox run "$PWD/build/node-0" build/public-tiny/0.rxn --mcp
```

Configure the MCP client to invoke the same standalone executable with
arguments `mcp` and the absolute directory. This stdio mode connects to
the running owner and never opens the archive. The owner steps the bounded
[query service](../mcp/README.md) with a fresh immutable head snapshot
between commits.
Shutdown closes the service before releasing the archive lock.

```sh
python3 -B verification/node/observer.py build/ragnarox build/public-tiny
```

For long checkout paths, pass `--runtime-parent` with a short existing
directory to the observer check. It creates a private temporary directory
there and keeps the socket path within the Darwin limit.

## Signed import verification

The shared transition workspace in [derive.xlls](../storage/derive.xlls)
uses a parent snapshot and signed wire to derive the next map. The node
checks its trie root and retains the distinction between newly available
and accumulated reports. The audit inputs borrow the verified prior
assignment and transition workspace until the caller copies them.

After building the public examples above, run the signed Tiny import check
outside routine CI. It verifies all three historical roots, rejects a damaged
seal and future slots, and checks the released core and accumulated report digest.

```sh
python3 -B verification/node/validate.py
```

For an exact descending [CE 128 request](https://github.com/zdave-parity/jam-np/blob/0657635db72a8260f3e429fdd87a83ca9461cfe3/simple.md#L238-L265),
the node can return a block on a branch that diverges from the selected
path at or above finality. Every unfinalized block on that branch must
be audited and viable under the ban and equivocation checks. Each page
requires a positive maximum and a fresh check of the revision, both
heads and strict selection. The reply starts at the requested hash
and follows its parents within the ordinary page bounds.

A pending child still requires a unique viable extension of the selected
tip. Both exceptions apply only to the response. Ascending requests,
fork choice and voting keep their existing rules. The receiver verifies
each signed transition before admitting a new block.

## Public Tiny signing build

Only the explicit public fixture target links the test signing archive.
Its keys are deterministic, public and unsuitable for operational use.
Run these commands from the repository root with the usual build dependencies.

```sh
make node-public-tiny
make verify-node-signers
```

The first command writes `build/ragnarox`. Run `make node` to replace it
with the ordinary build. The second runs a separate, opt-in link test
at O0 and O3. It feeds the public genesis validator roster to the linked
providers in a fresh directory with an empty PATH. It checks all six
positions, wrong signing indices, a mismatched Ed25519 key and a trailing
byte. Neither runtime needs a checkout or a signing subprocess.

[The fixture archive](../verification/node/signer/src/lib.rs) uses the
existing pinned Bandersnatch and BLS libraries. It embeds the Tiny SRS,
whose digest the verifier checks before use. QUICHE's linked BoringSSL
supplies TLS and the Ed25519 signing API. JAM Ed25519 verification always
uses xllc-lib's ZIP 215 checks, including on locally generated signatures.
BoringSSL verification has different acceptance rules and cannot override
a consensus rejection. The fixture build initializes these providers before signing.


### Archive compatibility checks

With the public Tiny configurations prepared, preserve each executable
before the next build replaces `build/ragnarox`. The recovery image uses
the [proof-only build](PANEL.md) flags. The checks use disposable
directories and no signing clock.

```sh
make node-public-tiny
cp build/ragnarox build/public-node
python3 -B verification/node/lifecycle.py build/public-node build/public-tiny --sqlite
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_recovery_only --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
cp build/ragnarox build/recovery-node
make node
python3 -B verification/node/plain_lifecycle.py build/ragnarox build/public-tiny --public-images build/public-node build/recovery-node
```

## Signed local operation

The [six-process harness](PANEL.md) appends an LE64 Unix epoch in
seconds to the 2,428-byte RXL1 layout before launching the owners.
Only `make node-public-tiny` accepts this profile for signing. Rebuild it
after the compatibility checks and initialize a separate directory. Use the same
`run DATA_DIR CONFIG --loopback LAYOUT --mcp` command as above.
The timestamp and any extra fixture bytes are committed by their
BLAKE2b-256 digest under `RXD1` in the data directory. Each owner
binds this setting before creating its first voting cursor. On restart
ports can change but the signed profile must match. A trusted local
clock supplies the six-second slot ceiling. Monotonic time drives
peer retries and voting.

The driver supports slots 1 through 11 of the initial Tiny fallback
epoch, 65 admitted records including genesis, 64 KiB per record and
144 state entries per snapshot. No tickets or electorate changes are
scheduled. The owner rebuilds the exact signed archive in acceptance
order and verifies the durable voting journal before signaling
readiness. Incoming ballots and catch-up proofs use the separate
local profile. Only verified signed transitions enter the archive
or an announcement. The local signer reserves before signing and
publishes only after completion. A missing response leaves a pending
reservation. The owner can retransmit a completed active vote from
the journal after verifying its reservation again.

Genesis and every accepted fork consume history space. When either the
chain slice or the 65 retained records fill, the owner skips local
production before either VRF call and before reserving a proposal.
Remote import refuses new blocks. A full archive can still reopen.
With space available, a completed reservation permits revalidation
without another seal and a pending one remains closed.

The optional `-Dnode_history` build moves the same 65 entries, 64 child
slots and their voting and network views into zeroed arrays in the
driver arena. It leaves the slot schedule and record limits unchanged.
The default build keeps inline arrays. The extended owner checks the
full budget and allocates fixed arrays before binding a listener or
opening a signing session. It releases all arrays after both listeners
close, including on partial startup. CE 128 has separate selection
scratch so an off-best request cannot overwrite live ranks or voting
weights.

Each array costs the larger of 4096 bytes and its checked payload plus
96 bytes for the block header, alignment and rounding. The history
ceiling is 10 MiB. CE 128 has an independent 12 KiB ceiling. The driver
itself is separate. History includes credit for all 64 possible report
payloads at 65,835 bytes each (65,739 bytes plus overhead). This reserves
4,213,440 bytes of the budget. Compared with the former retained array,
the worst-case charge increases by 107 bytes per child on Darwin arm64.
The actual charge grows only when the owner allocates a new payload.
A spare counts as one allocation. Empty reports retain metadata only.

The extended owner packs canonical RXB1 records into 65,536-byte chunks.
Genesis uses its pinned bytes. Each eligible admission obtains a physical
spare before signing or import, including after a sibling or a retry.
A record fits entirely in the current tail or starts the spare. The owner
never searches older tails. It copies only the encoded bytes and advances
the tail immediately when the chain accepts the header. A full history
can reopen without obtaining another spare. Any failure after possible
publication ends the session and requires a cold reopen.

Snapshot reads and encoding have separate 65,536-byte buffers. The driver
also keeps separate parent and saved replay buffers of the same size.
Replay compares the entire saved record. Import may reuse the encoding
buffer after the stable copy. Decoding the stable bytes after import
keeps accepted headers and wires valid through later appends.

On Darwin arm64 the driver occupies 16,039,680 bytes. The fixed history
charge is 989,648 bytes plus 131,264 for snapshot and encoding scratch.
Each allocated chunk, including a spare, costs 65,632 budget bytes.
The 64-chunk credit of 4,200,448 bytes and the report credit bring the
maximum history charge to 9,534,800 bytes. Committed record bytes are
the sum of accepted child record lengths, excluding slack and the spare.

The owner handles one call at a time. The author checks the current body
and acquires a spare before VRFs and reservation when a quorum is possible.
Five assurances can split across cores and release nothing. In that case
the spare remains available. A pending or declined attempt leaves no
borrow. An incoming sibling can take the spare between calls, so even a
completed retry checks entry capacity and backing again. Import and replay
use validated availability. Staging failure clears unpublished aliases.
After transfer, report and evidence views live through shutdown. A failure
after possible publication requires a cold reopen. Asynchronous signing
would require separate ownership for each outstanding call.

The offline probe writes three native 64-bit counts for driver size,
maximum history charges and path charges. These conservative
charges do not measure RSS.

On Darwin, link the probe with dead stripping to isolate the simulated
listener failure from the native adapter. Repeat the author probe below
with `-Dnode_history` added to its build command for the same signed inputs.

```sh
for level in 0 3; do
  tools/native-xllc test tests/node/path.xlls -O$level -Dnode_history
  tools/native-xllc build verification/node/history.xlls -O$level -Dnode_public_tiny -Dnode_history --emit=obj -o build/history.o
  clang build/history.o -Wl,-dead_strip -o build/history
  build/history > build/history.counts && od -An -tu8 build/history.counts
done
```

Run the offline author probe after preparing the public Tiny build.
It counts Thin calls, checks the last free entry and compares every
SQLite row after refusal, allocation failure and cold recovery.

```sh
for level in 0 3; do
  tools/native-xllc build verification/node/authoring.xlls -O$level -Dnode_public_tiny -Dnode_epoch_grid -Dnode_continuous -Dnode_continuous_long -Dnode_release_window -Dnode_author_probe --emit=obj -o build/boundary.o
  bash network/transport/build.sh boundary public-tiny
  python3 -B verification/node/authoring.py build/boundary-probe
done
```

To compare retained wires with every archived child, add
`-Dnode_history -Dnode_record_probe` to the author build and pass
`--records` to the Python command. Add `--forks DENSE FORK` for two
stopped slot-61 panels that diverge at slot 43. The probe checks the
header pointers and reports the minimum and maximum lengths, committed
bytes, occupied chunks and spare status at capacity.

For the signed payload comparison, build the same author probe with
`-Dnode_public_tiny -Dnode_author_probe -Dnode_report_probe` only, then
again with `-Dnode_history`. Keep separate binaries. Use a stopped public
Tiny report fixture with owner 3 and the original signed three slots.
Append `--reopen` and paths to matching RXP1, RXA1, RXJ1 or RXD1 archives
to check existing journals. The custody fixture advances only its sealed
clock to 480 seconds, then reopens unchanged. An optional `--fault`
binary can inject a null return on the first report allocation. For the
pinned Darwin arm64 arena, use a private copy of the library under
`build/` with `arena.grow` refusing the 65,768-byte block before realloc.
Pass that library as `-I lib=build/fault-lib` when building the owned probe.
Repeat at both optimization levels.

```sh
python3 -B verification/node/payloads.py "$archive" build/report-inline build/report-owned
```

The default control uses a short chain slice and a fresh public genesis.
For the full fork regression, append
`--forks build/live664/ce241/baselinerun3 build/live664/ce241/candidaterun0`
to the Python command when those stopped fixtures are available. It
imports 50 signed blocks at slots 11–60 and 13 additional signed forks.
Owner 2 can use the last entry at slot 61. On a separate copy an older
fourteenth fork takes that entry before the same author wakes.

The default fixture has empty extrinsics. A separate pending-only
profile appends `RXP1` and two LE16-length-prefixed extrinsic bodies
for slots 2 and 3. It stops proposing after slot 3. The independent
test builds a signed guarantee and five assurances before launch.
The runtime selects its own author and parent, signs the header and
derives the posterior independently. Without audit judgments the
admitted slot 3 must stay outside strict best and finality. The pending-only profile leaves
remote audit retrieval disabled.

```sh
python3 -B verification/node/profile_check.py build/ragnarox build/public-tiny
python3 -B verification/node/pending.py build/ragnarox build/public-tiny build/pending
```

## Direct report retrieval

The explicit public fixture layout `RXA1` uses the two signed bodies
from `RXP1` and enables CE 147. The immutable layout binding prevents
switching profiles on reopen. Only the two credential owners receive
`--bundle FILE` after the loopback file, before any observer flag.
This local input is the original unpadded 265-byte bundle. The request
uses the erasure root of the admitted report. A server needs its own
credential in the historical guarantee and a successful execution of
the supplied work before answering. Clients request from remote
guarantors only, including when they also have a local copy.

The supported case has one immediate accumulation and one work item
with no imports or exports. The driver matches the accepted prior
assignment and availability event to the actual accumulated digest.
It retains the original canonical report before releasing transition
storage. For each response it verifies the source and bundle, checks
the lookup block is an ancestor, reopens its exact state root and runs
the work on its complete service map. An unavailable or altered file
leaves evaluation pending. A successful direct result alone cannot
advance fork choice. No judgments are issued at this step.

The diagnostic image writes a 32-byte authenticated remote peer key
to standard error for every successful direct evaluation. The external
check compares each key to the original guarantee signers and excludes
the local identity. These opt-in runs require distinct fresh paths.

```sh
tools/native-xllc build node/main.xlls -O3 -Dnode_public_tiny -Dnode_trace --emit=obj -o build/node-public-tiny.o
bash network/transport/build.sh node public-tiny
python3 -B verification/node/pending.py build/ragnarox build/public-tiny build/direct --retrieval direct
python3 -B verification/node/pending.py build/ragnarox build/public-tiny build/missing --retrieval missing
python3 -B verification/node/pending.py build/ragnarox build/public-tiny build/mismatch --retrieval mismatch
```

## Tiny finality buffers

The fixed Tiny header fields use 297 bytes including marker flags,
the offender count and seal. An epoch marker adds two 32-byte hashes,
one count byte and six 64-byte pairs, or 449 bytes. The winning ticket
marker adds 12 × 33 bytes. The codec permits 32 offender keys of 32 bytes
each. Reserving both markers together gives a conservative 2166-byte
header bound even though the STF emits them separately.

A stored H row adds 96 bytes for the root, record digest and checksum.
The RXGV1 message adds a 56-byte prefix and the 32-byte posterior root.
With the signature, the largest encoded ballot fits in 2318 bytes. The
node keeps eight disjoint head buffers, space for 24 retained ballots
(two per voter per phase) and eight deferred ballots. The original
512-byte archive link buffers only read or initialize the 393-byte
genesis link. Live snapshot and block paths use 4096-byte link space
or larger. These bounds describe Tiny and do not extend the accepted
slot range or authorize any new headers.

## Restoring retained rounds

The standalone `@retained.restore` helper visits at most one ballot
manifest per call through the ordered lookup on `%Store`.
The live driver does not schedule it yet.
Use a single serialized writer after replay, signer drain and release.
Supply fresh, disjoint decision inputs and scratch as described in
[applying evidence](../finality/APPLY.md). Initialize a zero
`%RoundCursor` for one store and keep it private to the pass.

Both passes use `@manifest.next` to open a read transaction, seek one
key and close the transaction before any decision. A failed seek aborts
the read. A failed finish invalidates both hits and empty results.

The bounds use the exact active set prefix and unsigned byte order.
Round IDs are little-endian, so round 256 precedes round 1. Each seek
starts just beyond the previous round and its children. A partial key
or ranked row encountered in place of a manifest fails the pass. Each
earlier round goes through the normal ballot reader and proof checks.
Current and future manifest visits only advance discovery. A pass
does not validate every child row or grant permission to sign.

* `Visited` consumes one manifest without a decision.
* `Committed` advances the anchor in the same set. Refresh the heads
  and in-memory state before continuing at the next catalog revision.
* `Handoff` ends this pass. Reload the new authority and signing identity
  before starting a fresh pass with a zero cursor.
* `Exhausted` means the authenticated range has no further manifest at
  this revision. A later write can insert an earlier key.
* `Stale` leaves the cursor unchanged. Reload the catalog and start over.
* `none` leaves the failed manifest unconsumed. Resolve any uncertain
  write by reading durable state before retrying.

With a stable set and no unrelated writes, N manifests take N + 1 calls
including exhaustion. The cost of a commit includes journal replay.
Repeated writes can invalidate a pass indefinitely. No signing deadline
or transport backpressure policy follows from this bound.

After `make storage-sqlite`, run `python3 -B verification/node/retained.py`
for both optimization levels. The signed backlog fixture places the
eligible proof last and measures the time through exhaustion separately
from the following signing reservation. Times exclude initial reopen.

## Forward coverage across revisions

For one serialized writer with append-only ballot keys, `@forward.visit`
can cover the manifests present at the start of a pass while later votes
arrive. The live voter uses it in `@vote.recheck`. Keep the stable
revision API above for callers that require a single catalog revision.

Start after replay and signer drain with a zero `%ForwardPass` private
to that store. The first successful call fixes the authority set and
the exclusive round ceiling. Each call needs fresh decision inputs,
performs one bounded key lookup and closes the transaction before a
possible commit. A stale snapshot or replaced set returns `Stale`.
An operation failure returns `none`. Neither consumes the failed key.
Resolve any uncertain write against durable state before retrying.

* `Visited` advances the frontier, including for current and future keys.
* `Committed` requires reloading the heads before the next visit.
* `Handoff` ends the old pass. Reset the cursor and signing identity
  under the new authority before continuing.
* `Covered` ends a pass with the original ceiling. New keys and changed
  ballots behind the frontier may still need evaluation.
* `Extended` ends the pass after the active round advanced. Start a new
  pass to reconsider previously skipped rounds under the new ceiling.

Coverage alone cannot authorize a signature. Recheck affected earlier
rounds under fresh heads before signing, including a decisive vote behind
the frontier on the last turn. A caller must still enforce ordinary
signing, replay and release checks.

Suppose a pass starts with N manifests in the active set, including
future rounds. If each nonterminal turn admits at most one new manifest
and consumes two distinct keys, T such turns imply 2T <= N + T. The
pass ends by turn N + 1 in an unchanged set without failed visits.
This counts successful work only. A terminal turn may admit another
local ballot after the pass ends. Repeated successful catch-ups can
keep extending the ceiling and delay signing across completed passes.
This bound gives neither a signing deadline nor a limit on replay cost.

After `make storage-sqlite`, run `python3 -B verification/node/forward.py`
for signed concurrent admissions, retry, late support and handoff cases.
