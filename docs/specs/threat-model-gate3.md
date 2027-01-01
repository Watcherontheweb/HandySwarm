# Threat model: Gate 3 sync

Status: Gate 3 closing record. This file states what Gate 3's sync protects against and, just as importantly, what it
does not. It is the companion to `gate3-sync.md`. Names and addresses are placeholders (`node-a.example`,
`192.0.2.0/24`). Nothing here is secret.

## 1. Trust boundaries

| Boundary | Inside | Outside |
|---|---|---|
| Node process | the node's own state directory, its key, its log copy | every other node, the GUI, the browser |
| Tailnet | peers authenticated by tailnet peer identity and tagged per `../tailnet-access-policy.md` | anything off the tailnet |
| GUI | the GUI process on its own machine identity | the signing node, the browser's authenticator |
| Browser | the page served to a live session | the node's key, the sheet |

## 2. Statements

**T1 — Clock checks against a compromised node need at least three members with an honest majority.**
A clock confirmation (`clockconf.Confirm`, `clockconf.Floor`, `expiry.Usable`) is only as trustworthy as the honest
majority behind the chains it reads. With two members there is no majority to appeal to, so a compromised member can
supply a chain that makes any clock claim look valid. With three members and an honest majority, a dishonest chain is
contradicted and the confirmation refuses.

**T2 — One dishonest node plus one colluding peer in a quorum of three is a dishonest majority.**
This is the concrete failure case behind T1. Three members, one of them dishonest, and one of the remaining two
colluding with it, is two of three: the quorum is captured. Admission countersignatures, checkpoint coverage and
quorum approvals all inherit this. Gate 3 does not pretend otherwise; the mitigation is a larger quorum set and the
`fold.EvenSizeWarning` on even sets, not a cleverer check at three.

**T3 — The serving node is in the reader's trusted computing base.**
A node serves the entries, the checkpoints and the conversation records it holds. A compromised serving node can
withhold, reorder what it serves first, or serve a stale head. Signature and chain verification stop it from forging,
not from omitting. A reader that only asks one node therefore trusts that node for availability and for freshness of
what it sees, even though it does not trust it for authenticity.

**T4 — A compromised GUI served to a live session can still make the browser sign.**
The GUI is not an authority. But the browser holds a live session credential, and a compromised GUI page served into
that session can ask the authenticator to sign a challenge the page chose. Proof-of-possession and the challenge
binding (`session.UnlockPreimage`, `signing.Store`, `wauthn.VerifyClientData`) bind the signature to a challenge, a
client node and a session; they do not decide what the human meant. The user-present and user-verified flags are
recorded, not enforced as intent. This is why high-risk actions go through the fresh-check path
(`fresh.High`, `fresh.Medium`, `fresh.AboveChat`) and the restore gate (`restore.Gate.HighRiskAllowed`) rather than
through whatever page is open.

**T5 — Sync does not make a node's copy authoritative over another's.** Conflicts are resolved by the fold
(`fold.Resolve`, `fold.ResolveMulti`, `fold.KeepStored`), never by "last write wins" on arrival order. Arrival order
is not a security property.

**T6 — Content confidentiality rests on the epoch keys, not on the node.** Nodes hold wrapped epoch keys only
(`contentcrypto.Wrap`); a node without the session key cannot open a body. A node that also holds the session key
(a compromised client, not a compromised node) can. Gate 3 does not claim forward secrecy beyond what rotation and
cut vectors (`convlog.CutSet`, `convlog.RewrapStore`) give.

**T7 — Nothing in Gate 3 protects the log at rest against a file-level attacker with the state directory.** The
append-only triggers stop the application, not an attacker with the file. Tamper evidence comes from the hash chain,
the checkpoint chains and the witness exports, all of which are only useful if someone compares them.

## 3. Accepted risks (0.2 rulings 4, 6 and 8)

These are accepted, not fixed. Each is recorded so that a later gate can revisit it with a decision rather than a
discovery.

| Ruling | Accepted risk | Why accepted at Gate 3 | What would change it |
|---|---|---|---|
| 4 | A clock check can be captured when the quorum is small (T1, T2). Gate 3 accepts that a three-member household with one captured member has no clock guarantee. | The household template starts small and the quorum set is changeable (`fold.QuorumChangeBody`). Adding members is the mitigation; no check at three members can substitute. | A larger default quorum set, or a confirmation rule that refuses when the honest majority cannot be established from independent chains. |
| 6 | The serving node is trusted for availability and freshness by the reader (T3). A compromised node can serve a stale head and the reader will not necessarily notice. | Detecting omission needs a second, independent source, and Gate 3 has no off-host source (section 4). | The Gate 6 off-host witness: a heads snapshot from an independent sink makes omission observable. |
| 8 | A compromised GUI served into a live session can make the browser sign a challenge it chose (T4). | The GUI is not an authority and cannot commit entries on its own; the damage is bounded to signatures the human's credential produces, and the fresh-check path plus the restore gate cover the high-risk cases. | Binding every signature to a human-visible summary of the entry, and a GUI the node serves rather than one the node talks to. |

## 4. Witness lag

The witness export is due every `witness.DueEvery` (50) entries. Between two exports:

- An entry can be admitted and covered by a quorum checkpoint without any off-host copy existing.
- A total-loss claim (`fold.NeededTotalLossVoids`, `fold.LivenessSource`) is only meaningful against the last snapshot;
  entries after it are unproven, not proven absent.
- A solo install has no witness at all. `restore.Gate.HighRiskAllowed` is false until a witness is seen, so high-risk
  actions are refused on a solo restore, and `restore.Gate.BannerMayHaveLostRevocations` says the revocations may be
  gone rather than implying they survived.
- The off-host sink is a stub interface in Gate 3 (`witness.Sink`, `restore.BackupSource`). The lag above is therefore
  not just a cadence question: there is no off-host copy to lag behind. Real implementation is Gate 6.

## 5. Not protected against (Gate 3 scope)

- A captured quorum (T2) at small member counts.
- Omission or reordering by a serving node (T3).
- A compromised GUI page signing on the user's behalf (T4).
- File-level tampering with the state directory (T7).
- Loss of every node with no peer and no backup: the only path is a fresh log from the sheet's genesis with the typed
  confirmation (`gate3-sync.md` section 8.1).
- Anything from Gate 4 and later: turn runtime, tool dispatch, sandbox, egress, approval cards, standing approvals,
  updater, packaging, off-host backup target.

## 6. Executable checks

Every statement above has a check behind it, and every refusal rule has its own negative test.

| Statement | Check |
|---|---|
| T1 | `TestG3Docs_ClockMajority` (negative at two members) |
| T2 | `TestG3Exit_ClockMajority` in `internal/node/exittest3`: three nodes, shuffled arrival, one dishonest plus one colluding, confirmation refuses |
| T3 | `TestG3Docs_ServingNodeStaleHead` (negative: a stale head is not silently accepted as fresh) |
| T4 | `TestG3Docs_HighRiskNeedsFresh` (negative: a high-risk action without a fresh check is refused) |
| T5 | `netsim.ThreeNode`: three shuffled arrivals plus a rebuild give the same state hash and projection hash |
| T6 | `TestG3Docs_CutSessionCannotSend` (negative) |
| T7 | `TestG3Docs_ArchiveReadOnly` (negative: a write to the read-only archive is refused) |
| Witness lag | `TestG3Docs_FreshLogNeedsConfirmation` (negative on a wrong typed confirmation) |

Stop rule (plan 13): if a review finds a HIGH in this slice's topic in two consecutive delta reviews, the topic stops
being argued in prose and becomes an executable failing-first check that three nodes pass under shuffled arrival and
rebuild, as a new `TestG3Exit_<Topic>` in `internal/node/exittest3`. Only CRITICAL and HIGH findings block; MEDIUM and
LOW become tracked failing-first tests.
