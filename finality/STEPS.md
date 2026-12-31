<!--
Copyright (c) 2026 ragnarox contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Local voting steps

[GRANDPA §3.1](https://arxiv.org/pdf/2007.01560#page=7) defines the
deadlines and branch conditions. The [Gray Paper](../vendor/graypaper/text/best_chain.tex)
requires an audited best chain ranked by inclusive ticket count and
votes bound to the signed header plus its posterior state root.

Supply a verified `%ProofContext`, an immutable accepted chain and the
current complete audit snapshot. Recompute the [round views](ROUNDS.md)
from authenticated evidence for this electorate, including the previous
round after late messages. Use the current active round number and the
signer's durable completed steps. An uncertain signature does not
complete a step. Only a verified completed response does.

Call `@step.target` for one phase with elapsed time since round entry and
a positive communication bound T in the same units. Restart the elapsed
timer conservatively after losing the monotonic clock origin. Give the
function disposable selection buffers, a signed primary proposal or a
zero descriptor, and scratch large enough to verify that proposal.

* The first estimate is the set base. Later rounds need a complete safe
  predecessor, including after verified catch-up.
* Locally, primary position is (round − 1) modulo the fixed position
  count. A disabled primary leaves the round without a proposal. Omit
  the optional proposal for an already finalized estimate.
* Prevote after 2T or completion. A verified primary proposal strictly
  above the previous estimate and on the path to the previous GHOST
  restricts selection to its descendants. Otherwise use the estimate.
* Precommit after the local prevote and either 4T or completion. Require
  the current prevote GHOST to descend from the previous estimate.
  The optional earlier precommit shortcut is omitted.
* `@step.next` requires both local steps and a completable round.
  Verified catch-up and changes of authority follow separate paths.

Use strict audits along the entire unfinalized suffix. Reuse the
selection tie array to mark the constrained subtree in a single pass,
stopping at the first authority change on each path. Within it, break
ticket ties by latest slot. Reject a finalized conflict. Recheck all
conditions after any change of inputs. Returned indices are unsigned
decisions. Reserve before signing and verify responses before release.

Run `tools/native-xllc test tests/finality/steps.xlls -O0` and repeat at
`-O3`. The primary fixture uses the independent public test signatures
from `verification/finality/proof.py`.
