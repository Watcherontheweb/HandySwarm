# Gate 3 sync spec (skeind node-to-node)

Status: Gate 3 closing record. This file describes what Gate 3 built, what it deliberately does not do, and the answer
to every flag this slice had to settle. Sister documents: `threat-model-gate3.md` (what this does not protect against),
`relational-schema.md` (GUI database classes after migration 7), `../tailnet-access-policy.md` (node-to-node port).
Names and addresses below are placeholders (`node-a.example`, `192.0.2.0/24`). Nothing here is secret.

## 1. Scope and authority

- skeind (the node process) is authoritative for identities, memberships, roles, guardian links, workspaces, rooms,
  job state and approval decisions from the Gate 3 cutover. The GUI database rows for those become projections written
  only by the snapshot applier (`relational-schema.md` section 1.1).
- The node log is an append-only hash-chained entry log (`internal/node/authlog`), folded by `internal/node/fold`.
  Every node holds its own copy; there is no server-side "the log".
- Conversation content is a separate per-conversation log (`internal/node/convlog`) with its own epoch keys. The node
  log carries authority; the content log carries bodies.
- Gate 3 has no turn runtime, no tool dispatch, no sandbox, no egress, no updater, no packaging and no off-host backup
  target. Off-host witness and backup are stub interfaces only (section 12).

## 2. Checkpoints

- Each node keeps its own checkpoint chain: `authlog.Writer.Next(nonce)` produces the next checkpoint, `Writer.Resume`
  picks up where a restart left off, `authlog.Log.Checkpoints` / `CheckpointAt` / `Heads` read it back.
- A checkpoint is verified against the previous one and the node's enrolled key: `authlog.Verify(prev, c, nodePub)`.
  A chain that does not verify is tamper evidence, not a retryable error.
- Peer checkpoints arrive through `authlog.Log.StorePeer`, which refuses a checkpoint that does not extend the stored
  chain for that node and reports a duplicate node key as `authlog.NodeKeyFault` wrapping `ErrNodeKeyDuplicate`.
  `PeerChain`, `LatestFrom` and `PeerEvidence` are the read sides used by confirmation and anchoring.
- Checkpoint sequence numbers, not wall-clock times, are the ordering primitive everywhere. No node package reads the
  wall clock outside an injected default constructor; tests inject `netsim.Clocks` (one skewable clock per node) and
  never use the default cadence.

## 3. Confirmation (clock agreement)

- `clockconf.SkewMs` is the tolerated skew. `clockconf.Brackets` turns the per-node checkpoint chains plus the local
  point into brackets; `clockconf.Confirm(quorum, chains, c)` returns the confirmed result for a quorum set;
  `clockconf.Floor` gives the causal floor for a reduction; `clockconf.AdmittedAfterExpiry` decides whether a claimed
  time is still usable after the floor.
- `expiry.Usable`, `expiry.Expired` and `expiry.ExpiredForReduce` consume those results. Nothing in this path sleeps or
  polls a timer: confirmation is a function of the chains and the injected point.
- Consequence, stated plainly (and required by `threat-model-gate3.md` T1/T2): a clock check is only as good as the
  honest majority behind it. With three members, one dishonest node plus one colluding peer is already a dishonest
  majority, so a clock check against a compromised node needs at least three members and an honest majority of them.

## 4. Admission

- `authlog.Admitter` issues tickets (`IssueTicket`), countersigns entries (`Countersign`) and records the admission
  checkpoint (`AdmissionCheckpoint`, `AdmissionCheckpointOf`). Verification is `VerifyAdmission` for the local case and
  `VerifyAdmissionFor` when a specific admitting node and its chain are named; `CheckAdmissionCheckpoint` is the shared
  rule both call.
- The admission window is `authlog.DefaultPolicyK` (16) checkpoints, exposed to the fold as
  `fold.AdmissionWindowK`. `fold.NewAdmissionGuard` / `AdmissionGuard.AuthorizeAt` and
  `fold.RegisterAdmissionCheck` are the fold-side hook; `fold.CoverFrom` supplies the covering heads.
- An entry that is not yet covered by a quorum checkpoint is refused with `fold.ErrNotCovered`; an entry concurrent
  with a change it depends on is refused with `fold.ErrConcurrentRefusal`. Both are refusals, not waits.

## 5. Quorum

- The active member set is read through `fold.ActiveSetAt`; history through `fold.JointSetsBetween` and
  `fold.QuorumEpochs`. `fold.QuorumChangeBody`, `QuorumAckBody` and `QuorumWithdrawBody` are the change kinds;
  `fold.EvenSizeWarning` flags an even set (an even set has no strict majority and is warned about, not refused).
- Majority arithmetic used by the pusher is `authsync.Progress.MajorityOf`.
- Quorum changes are pending changes with the usual objection path (`fold.PeerApproveBody`, `fold.ObjectionBody`), and
  a rank change completes through `fold.CompleteRankChange`.

## 6. Sync

- Transport is `internal/node/authsync` over the node-to-node tailnet port (`../tailnet-access-policy.md`). The wire
  surface is `Heads`, `SignerEntries`, `Entry`, `Checkpoints` on the client and `authsync.Server` on the node.
- Pull: `authsync.Puller.Pull` walks heads, fetches missing parents and stores them. `ErrParentMissing` means a parent
  is not stored yet; the puller does not paper over it.
- Push: `authsync.Pusher.Push` and `PushRevocation` send to the member set and report `PushResult.Pushed`;
  `Pusher.Progress` reports how many members hold the entry; `Pusher.Notice` sends a heads notice.
- A heads notice only triggers a pull. It never carries an entry and never authorises anything on its own.
- Copy policy: `authsync.CopyCap` with `CopyCapLimit` (2 duplicate copies) and `CopyCapDropLimit` (3), plus
  `DefaultBudget` (64) for `ErrBudget`. `authsync.SetCopyPolicy` installs the policy; `CopyPolicyInstalled` reports it.
- Conversation sync is `internal/node/convsync` under the prefix `/sync/v1/conv/`, with `DefaultMaxBody` (1 MiB),
  `DefaultMaxBatch` (64), a per-peer `Budget`, `ChainVerifier` for the per-conversation chain and `Entitled` /
  `EntitledTo` for the entitlement check. Refusals are the fixed body `convsync.Refusal`.
- Peer identity is the tailnet peer identity only (`internal/node/embedded` whois, `internal/node/peer`), rate limited
  by `peer.Bucket` with a `peer.FailureDelay` backoff.

## 7. Anchoring

- `fold.NewAnchorIndex` plus `fold.Anchor` pick the covering checkpoint for a duplicate group from the per-node anchor
  chains, the quorum epochs and the recorded faults. `fold.NeededFaultRecords` and `fold.NeededReanchors` are the
  follow-up entries a resolution can require.
- `witness.Due(log, last)` decides when another export is due (`witness.DueEvery` = 50 entries). `witness.Build`
  produces the export, `witness.Verify(prev, next)` checks the chain of exports, `witness.Write` / `witness.Open`
  move it to and from a `witness.Sink`, and `witness.FileName` names it `authlog-export-<20 digits>.skw`.
- `witness.Snapshot` (`heads_snapshot`) is the signed heads snapshot used for liveness and for the total-loss path
  (`fold.LivenessSource`, `fold.ChallengeNonce`, `fold.Live`).

## 8. Recovery

- `restore.FromPeer`, `restore.FromExport` and `restore.FromBackup` rebuild a state from a peer, an export file or a
  backup source; `restore.Reverify` re-runs the fold over the entries. `restore.FreshLog` starts a new log from the
  sheet's genesis and requires the typed confirmation `restore.TypedConfirmation`
  ("history and revocations not in any copy are lost").
- `restore.Gate` decides what a restored node may do: `CheckpointsAllowed`, `Witness`, `HighRiskAllowed`,
  `OwnerRechecked`, `BannerMayHaveLostRevocations`; `restore.GatedWriter` refuses a checkpoint the gate does not allow.
  `restore.ReenrolOlderBackup` re-enrols a node key from a backup older than the current one.
- Peer recovery uses a 256-bit code (`peerrecover.NewCode`, `CodeKey`, `CodePub`, `CodeHash`, `ReadBack`); a shorter
  code is refused with `ErrShortCode`.
- Join: `joincmd` parses the genesis code (`skein-join:1:` prefix, 32 genesis bytes), verifies the genesis and the
  signatures, and enrols the node. Onboarding of a device uses `onboard` (`skein-onboard:1:` prefix) with
  `FoldGate.Usable` as the fold-side check and `onboard.Redacted` for anything that must not be logged.
- Sheet recovery is `signing.RecoverSheet` plus `recovery` (page ceremony, token store, node adapter). A sheet entry is
  refused until it is covered by a quorum checkpoint (`fold.ErrSheetUnverified`) and a revoked or superseded generation
  is refused with `fold.ErrGenerationRevoked`.

### 8.1 Doc note (ruled, item 5)

A solo total-loss restore needs the Gate 6 backup. Until that exists, a solo install with no reachable peer can only
start a fresh log from the sheet's genesis, and only with the typed confirmation above (`restore.FreshLog`,
`restore.TypedConfirmation`; slices G3-25 and G3-27). There is no other solo recovery path in Gate 3, and the node
says so with the banner `restore.Gate.BannerMayHaveLostRevocations` rather than implying the history survived.

## 9. Multi-user

- The mode switch is `fold.ModeSwitchBody` with `fold.Multi`, `fold.Template`, `fold.Household` and
  `fold.TemplateAllows`; a switch completes only through `fold.CompleteModeSwitch`.
- Pending co-owners act on nobody until the sheet-retiring entry (`fold.RankPendingCoowner`, `fold.ErrPendingCoowner`),
  and after it every top admin needs two active credentials on distinct personal devices (`fold.ErrRetireCredentials`).
- Removing the last peer or the last sheet is refused: `fold.NeitherSheetNorPeer`, `fold.WouldLeaveWithoutPeer`,
  `fold.SoleApproveBody`. A node replacement needs independent quorum cover
  (`fold.ErrNoIndependentCover`, `fold.ReplaceSource`).
- A revoked signer or admitting node voids the entry (`fold.ErrVoided`, `fold.ErrRetiredSigner`), and
  `fold.RevokeCompleted` applies the completion.

## 10. Content logs

- `convlog.Book` creates and rotates epochs (`Create`, `Rotate`, `ApplyEpoch`, `ApplyRotation`), records joins
  (`Join`, `Joins`, `JoinOf`) and accepts entries only against the authority head and the epoch
  (`AcceptEntry`, `UnwrapEpochKey`).
- Entitlement cuts are `convlog.CutSet` / `CutRegistry` with `CutVector`, `OnRevocation`, `Refuse`, `Applied` and
  `StateHash`. A session that is cut cannot send (`Projection.CanSend`).
- Bodies are sealed with `contentcrypto.Seal` / `Open` against a commitment, padded with `PadBody` / `UnpadBody` and
  `PadSlots`; epoch keys are wrapped per recipient with `contentcrypto.Wrap` / `Unwrap`, and `DummyWrap` exists so a
  non-recipient's traffic is indistinguishable in shape.
- Rewrap is `convlog.RewrapStore` (`Rewrap`, `PeerRecover`, `SheetRecover`, `CanRead`); guardian rewrap is
  `guardian.GuardianRewrap` with `Covers`.
- Reading is `convread.Reader.Read` / `Post` with a `KeyRing` / `RingSet` that can be zeroed per session.
- Fault handling is `convlog.Projection` with `FaultNotice`, `Quarantine`, `FalseFault` and `Dropped`.

## 11. Formats

| Format | Where | Notes |
|---|---|---|
| Witness export | `witness.Export`, `witness.FormatVersion` (0x01) | Chained exports of the entry log, encrypted to the active recipient (`witness.ActiveRecipient`), named `authlog-export-<20 digits>.skw`. |
| Heads snapshot | `witness.Snapshot` (`heads_snapshot`) | Signed by the node key; used for liveness and total-loss voids. |
| Sheet wrap | `sheet.WrapTo` / `sheet.Unwrap` | Stand-in format for sheet wraps (the age library is not available offline). Not a claim of a final format. |
| Epoch key wrap | `contentcrypto.Wrap` / `Unwrap` | Per-recipient wrap of the conversation epoch key. |
| Join code | `joincmd.GenesisText` (`skein-join:1:`) | 32 genesis bytes, printed as a code and a QR payload. |
| Onboard code | `onboard` (`skein-onboard:1:`) | Device onboarding; anything sensitive is `onboard.Redacted`. |
| Peer recovery code | `peerrecover` | 256 bits; shorter is `ErrShortCode`. |

## 12. Flags in this slice, with their landed answer

| Flag | Landed answer |
|---|---|
| Set B move | Done. Set B rows move to the node log as authority kinds and are imported into the GUI projection through the snapshot applier (`fold.ImportSetBBody`, `fold.ImportSetBTableList`, `fold.SetBKindList`, `api.ProjectionSetB`). The GUI is no longer the authority for them. |
| GUI cutover | Done. skeind is authoritative for identities, memberships, roles, guardian links, workspaces, rooms, jobs and approvals; GUI rows are projections written only by the snapshot applier (`relational-schema.md` section 1.1 after migration 7). |
| Process wiring | Exactly one ticker exists, in `cmd/skein-node/sync_serve.go`. It drives pull, push and the witness-due check. The heads notice it sends only triggers a pull on the receiving node; it carries no entry and authorises nothing. |
| Join | `joincmd` genesis code plus `node.enrol` through the admitter; the node key is enrolled, pinned (`nodelink.Pins`) and re-enrolable (`authlog.Reenrol`, `fold.NodeReenrolBody`, `fold.ErrNeedsSheet`). |
| Exit sweep | Section 14 below, plus the executable checks named there. |
| Docs | This file, `threat-model-gate3.md`, `../tailnet-access-policy.md` (node-to-node port) and `relational-schema.md` (table classes after migration 7). |

## 13. Stub interfaces and archive notes (recorded)

- The off-host witness sink and the backup source are **stub interfaces**: `witness.Sink` and `restore.BackupSource`.
  Gate 3 has no production off-host or directory sink; the real implementation is Gate 6. Nothing in Gate 3 writes an
  export or a backup anywhere off the node's own state directory.
- The single ticker (`cmd/skein-node/sync_serve.go`) also sends a heads notice. That notice only triggers a pull.
- Pre-Gate-3 messages are a **read-only archive**: no migration, no rewrite, no re-encryption. The GUI reads them from
  the archive tables and cannot write them (`relational-schema.md` class `archive`).
- Exactly one ticker exists in the tree. A second ticker would double-send notices and double-count the witness-due
  check; the wiring test asserts one.

## 14. Exit checklist

Every item is a claim with a named test behind it. Refusal rules each have their own negative test.

| # | Exit item | Check |
|---|---|---|
| E1 | Checkpoint chains verify and a broken chain is refused | `TestG3Docs_CheckpointChainRefused` (negative), `TestG3Checkpoints_*` |
| E2 | Admission needs a covering quorum checkpoint | `TestG3Docs_AdmissionUncoveredRefused` (negative, `fold.ErrNotCovered`) |
| E3 | Clock confirmation needs an honest majority | `TestG3Docs_ClockMajority` (negative at two members), `TestG3Exit_ClockMajority` |
| E4 | Duplicate copies are capped and dropped | `TestG3Docs_CopyCap` (negative at the drop limit) |
| E5 | A heads notice triggers a pull and nothing else | `TestG3Docs_HeadsNoticeOnlyPulls` (negative: no entry stored from a notice) |
| E6 | Exactly one ticker | `TestG3Docs_SingleTicker` (negative: a second ticker fails the wiring check) |
| E7 | Solo total-loss without a peer starts a fresh log only with the typed confirmation | `TestG3Docs_FreshLogNeedsConfirmation` (negative on a wrong confirmation) |
| E8 | Cut sessions cannot send | `TestG3Docs_CutSessionCannotSend` (negative) |
| E9 | Pre-Gate-3 messages are read-only | `TestG3Docs_ArchiveReadOnly` (negative: a write to the archive is refused) |
| E10 | No secret, code, key or plaintext in logs, errors or tests | privacy and secret scan over the owned paths |
| E11 | No sleeps, timers or wall-clock reads in the written packages | source grep in the doc-lint test |
| E12 | Three shuffled arrivals plus a rebuild give the same state and projection hash | `netsim.ThreeNode` fold rule |

### 14.1 Every Gate 3 exit test

The 42 tests named `TestG3Exit_*` in `internal/node/exittest3`, each listed once:

- `TestG3Exit_BadSliceRefused`
- `TestG3Exit_ClockConfirmation`
- `TestG3Exit_Docs`
- `TestG3Exit_EmptyListRefused`
- `TestG3Exit_ExitSweep`
- `TestG3Exit_ExpiredGrantFloor`
- `TestG3Exit_ExpiredGrantFloorThreeNode`
- `TestG3Exit_FalseTotalLossVoided`
- `TestG3Exit_GUICutover`
- `TestG3Exit_GuardianWraps`
- `TestG3Exit_Join`
- `TestG3Exit_LateFaultAnnotation`
- `TestG3Exit_ListComplete`
- `TestG3Exit_MalformedRowRefused`
- `TestG3Exit_MissingTestRefused`
- `TestG3Exit_NoClockReads`
- `TestG3Exit_NoOrphanSkips`
- `TestG3Exit_NoSecrets`
- `TestG3Exit_OneOfThreeAsleep`
- `TestG3Exit_OpenSliceSkipAllowed`
- `TestG3Exit_OrphanSkipRefused`
- `TestG3Exit_PartitionsConverge`
- `TestG3Exit_Privacy`
- `TestG3Exit_ProcessWiring`
- `TestG3Exit_PuppetChain`
- `TestG3Exit_RestoredSoloWaitsForWitness`
- `TestG3Exit_RevokedSessionHistory`
- `TestG3Exit_RowWithoutTestRefused`
- `TestG3Exit_SetBMove`
- `TestG3Exit_SoleAgain`
- `TestG3Exit_StopRuleHighTwiceBecomesCheck`
- `TestG3Exit_StopRuleMediumLowBecomeTracked`
- `TestG3Exit_StopRuleMissingRefused`
- `TestG3Exit_StopRuleNoProseAfterStop`
- `TestG3Exit_StopRuleOnlyCriticalAndHighBlock`
- `TestG3Exit_StopRuleRebuildSameHash`
- `TestG3Exit_StopRuleSixPresent`
- `TestG3Exit_StopRuleTestsAreListed`
- `TestG3Exit_StopRuleThreeNodesShuffledArrival`
- `TestG3Exit_TSVMatchesList`
- `TestG3Exit_ThreeCoownersConcurrentRecovery`
- `TestG3Exit_WithheldHeads`

## 15. Authenticator matrix (PRF rows added, left empty for hand recording)

`wauthn.AuthenticatorMatrix` returns the rows below. The PRF and large-blob columns are **empty on purpose**: they are
filled in by hand on the physical authenticator, never from a fixture, and an empty cell means "not recorded", not
"unsupported". No cell in this table may ever hold a credential id, a seed, a key or a token.

| Authenticator (placeholder) | Registration | Assertion | User presence | User verified | Backup eligible | Backed up | PRF (empty) | Large blob (empty) |
|---|---|---|---|---|---|---|---|---|
| (hand record) | | | | | | | | |
| (hand record) | | | | | | | | |
| (hand record) | | | | | | | | |

Rules for this table:

- One row per physical authenticator the household actually owns. Placeholder names only.
- The PRF column records whether the extension is present and whether the household relies on it; it never records the
  PRF output or any derived value.
- A row with an empty PRF cell is treated as "PRF not relied on" by every check in this gate. Nothing in Gate 3 reads
  the PRF extension.
