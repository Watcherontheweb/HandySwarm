# SkeinWorks M6: audit journal spec (skeind hash chain)

> **Superseded.** This spec is superseded by the authority log spec (a later gate). It is kept for history and for the Gate 1F shim behaviour. Gate 1F changes recorded below: `*.secret_burned` is no longer raised by wrong codes, and `recovery.canceled` no longer exists.

Status: Gate 1 spec; the journal writer lands with skeind authority (Gate 3); the interface is fixed now so the GUI store can implement the cache and outbox (`relational-schema.md` section 7). Event names match `conversational-job-spec.md`.

## 1. Model

- One journal per skeind installation, identified by `journal_id` (128-bit random, 32 lowercase hex), created at genesis.
- Single writer: one goroutine in skeind owns the open segment file descriptor. Every other component (skeind subsystems, the GUI via `POST /v2/audit`) submits events to it over a channel and gets back `{journal_id, seq, entry_hash}` only after the entry is durable. No other process opens journal files for writing; the GUI never writes the journal.
- The GUI's `audit_log` table is a cache; the journal is the authority.

## 2. Storage and durability

- Directory `/var/lib/skeinworks/skeind/journal/<journal_id>/`, 0700, files 0600, owner = skeind service user.
- Segments `seg-<8-digit index>.ndjson` (index from 00000001), UTF-8, one entry per line, `\n` terminated, max line 16 KiB.
- Rotation when a segment reaches 64 MiB or 100,000 entries, or at the first entry after 00:00 UTC. Rotation writes `journal.checkpoint` then `journal.segment_close` as the last two entries of the old segment, fsyncs, opens the next file with `O_CREAT|O_EXCL|O_APPEND`, writes `journal.segment_open` (whose `prev_hash` is the close entry's hash), fsyncs the file and the directory.
- Durability: append, then `fdatasync` before acknowledging. Group commit: up to 64 entries or 10 ms per fsync. An entry is acknowledged only after its fsync.
- Ordering with skeind's database: the journal entry for a state change is made durable first, then the database transaction commits. If the commit fails, the writer appends `journal.aborted` `{ref_seq}`. skeind stores `journal_applied_seq` in its database; at start, entries after it without a matching database effect get a `journal.aborted` entry (reconciliation, never deletion).
- Torn tail at start (last line without `\n` or unparseable): the bytes are moved to `seg-<n>.torn-<unix>`, the segment is truncated to the last complete line, and `journal.recovered_tail` `{bytes, sha256}` is appended. Any other defect stops skeind (fail closed) until the owner runs the verifier.
- Optional `chattr +a` on segments is a packaging-gate host step (needs root); not assumed.

## 3. Entry format and hashing

Entry (JSON object; all fields present, `null` where not applicable):

| Field | Type | Rule |
|---|---|---|
| `v` | int | format version, `1` |
| `journal_id` | string | 32 hex |
| `seq` | uint64 | genesis 0, then +1 with no gaps across segments |
| `ts` | string | skeind clock, RFC 3339 UTC with milliseconds; non-decreasing (a backwards clock step is clamped to the previous `ts` and flagged `clock_clamped:true` in `detail`) |
| `prev_hash` | string | `entry_hash` of seq-1; genesis: 64 zeros |
| `type` | string | section 4 |
| `source` | string | `skeind` or `gui` |
| `actor` | object | `{kind, id}`, kind one of `human`, `agent`, `host`, `system`; `host` = a host command, id = command name |
| `subject` | object or null | `{kind, id}` (user, agent, workspace, role, job, turn, invocation, approval, secret, session, segment) |
| `workspace_id` | string or null | |
| `outcome` | string | `allowed`, `blocked`, `held`, `info` |
| `refs` | object | `{job_id, turn_id, invocation_id, approval_id, ticket_id, fence, idempotency_key, gui_audit_id, identity_rev}`, each string/int or null |
| `detail` | object | per-type schema, max 8 KiB canonical |
| `entry_hash` | string | 64 lowercase hex |

`entry_hash = hex(SHA-256("skein-journal-v1\n" || JCS(entry without the entry_hash member)))`, where JCS is RFC 8785 canonical JSON. The line on disk is `JCS(entry)` (so the stored bytes are canonical and re-hashing needs no re-serialisation choices).

Content rules: no secrets, tokens, secret hashes, passphrases, WebAuthn material or message bodies. Message text, prompts, tool arguments and results are recorded as `{sha256, bytes}`; canonical tool arguments are recorded in full only for held or high-risk calls (needed to prove what was approved), with path and URL values and no file contents. Adult-to-adult DM jobs record existence and metadata only, matching the GUI's DM privacy rule.

Genesis (seq 0), written by `skeind journal init` (host command): `type=journal.genesis`, `actor={kind:host,id:"journal init"}`, `detail={journal_pub_ed25519, ticket_pub_ed25519, created_by_version, hash:"sha256", canon:"rfc8785"}`.

Checkpoint (`journal.checkpoint`): every 1,000 entries, every hour with activity, at rotation, at clean shutdown, and immediately after any event marked **force-anchor** in section 4. `detail={head_seq, head_hash, segment, sig}` where `head_seq/head_hash` refer to the entry just before the checkpoint and `sig = base64url(Ed25519(journal key, "skein-journal-checkpoint-v1\n" || journal_id || "\n" || decimal(head_seq) || "\n" || head_hash))`. Journal key `/var/lib/skeinworks/skeind/keys/journal-ed25519` (0600), separate from the ticket key. Key rotation: `journal.key_rotated` `{new_pub, sig_by_old}` then `{sig_by_new}` in the next checkpoint.

## 4. Event taxonomy

GUI-sourced types keep the exact strings the shim writes today to `audit_log.action`; `source=gui`. skeind refuses GUI submissions of skeind-only families (`ticket, lease, turn, tool, policy, approval, egress, sandbox, identity, journal`). **FA** = force-anchor.

| Family | Types | Source |
|---|---|---|
| auth | `auth.login`, `auth.login_failed` (username hashed), `auth.logout`, `auth.session_revoked`, `auth.passkey_enrolled`, `auth.passkey_revoked` | gui |
| accounts | `account.bootstrap` FA, `member.enroll`, `invite.create`, `member.role_add`, `member.role_remove` | gui |
| roles | `role.create`, `role.update`, `role.move`, `template.apply` | gui |
| bootstrap | `bootstrap.secret_issued`, `bootstrap.secret_failed`, `bootstrap.secret_burned` (expiry/prune only; never raised by wrong codes), `bootstrap.secret_used` FA | gui (host command) |
| recovery | `recovery.secret_issued` FA (detail: not_before, sessions_revoked count), `recovery.secret_failed`, `recovery.secret_burned` (expiry/prune only; never raised by wrong codes), `recovery.secret_used` FA | gui (host command) |
| store | `store.migrated`, `backup.created`, `backup.restore_test` | gui |
| identity | `identity.import` FA, `identity.proposal`, `identity.commit` (FA when high-privilege), `identity.reject` | skeind |
| tickets | `ticket.issued`, `ticket.rejected` | skeind |
| jobs (GUI view) | `job.dispatch`, `job.hold`, `job.resume`, `job.reject`, `job.cancel`, `job.recover`, `job.tool_blocked` (tripwire), `approval.decide` (GUI record of a decision request) | gui |
| turns | `turn.opened`, `turn.suspended`, `turn.resumed`, `turn.ended` (detail: status, error) | skeind |
| leases | `lease.expired`, `lease.stale_write` (acquire/renew are not journaled; too noisy) | skeind |
| tools | `tool.proposed`, `tool.held`, `tool.blocked`, `tool.executed` | skeind |
| policy | `policy.taint_set`, `agent.paused`, `agent.unpaused` | skeind |
| approvals | `approval.created`, `approval.card_opened`, `approval.challenge_issued`, `approval.decided`, `approval.expired` | skeind |
| isolation | `egress.request`, `egress.denied`, `sandbox.unavailable`, `sandbox.violation` FA | skeind |
| journal | `journal.genesis`, `journal.checkpoint`, `journal.segment_open`, `journal.segment_close`, `journal.aborted`, `journal.recovered_tail`, `journal.key_rotated` FA, `journal.anchor_written`, `journal.anchor_failed`, `journal.truncation_acknowledged` FA | skeind |

Gate 1F change: wrong codes no longer burn a host secret, so `*.secret_burned` is only raised when a secret expires or is pruned. `recovery.canceled` no longer exists (recovery has no cancel window).

Required `detail` keys per type are defined as JSON Schemas embedded in skeind (`internal/journal/schema/<type>.json`); unknown types or missing keys are rejected at submission and flagged by the verifier. Mapping to the GUI cache: `audit_log.action = type`, `actor_id = actor.id`, `target = subject.id`, `outcome` `held`/`info` cached as `allowed` (the cache enum is `allowed|blocked`; the journal is authoritative for the finer value).

## 5. Verifier CLI

Binary `skein-journal` (pure Go, read-only, opens files `O_RDONLY`, never needs skeind running; `skeind journal verify` is an alias).

```
skein-journal verify  --dir DIR [--journal-id ID] [--from-seq N] [--to-seq N] [--pubkey FILE]
                      [--anchor FILE]... [--gui-db FILE] [--max-anchor-age DUR] [--strict] [--json]
skein-journal head    --dir DIR [--json]
skein-journal anchor  write --dir DIR --out FILE
skein-journal anchor  check --dir DIR --anchor FILE...
skein-journal show    --dir DIR --seq N [--json]
```

`anchor write` exports the latest checkpoint as an anchor file; the `short` line is for paper and reading aloud. Defaults: `--pubkey` = key in the genesis entry (supply an off-box copy to resist a rewritten genesis); `--max-anchor-age 168h`.

Checks (all run; the result is the highest-priority failure):

| Id | Check |
|---|---|
| V1 | every line parses, is canonical JCS (re-serialisation equals the bytes), has all fields, `v=1`, matching `journal_id` |
| V2 | `seq` starts at 0 (or `--from-seq`), +1 with no gap or duplicate, across segment boundaries |
| V3 | recomputed `entry_hash` equals stored; `prev_hash` equals previous `entry_hash`; genesis `prev_hash` = 64 zeros |
| V4 | `ts` non-decreasing |
| V5 | `type` known; `detail` valid against its schema; `source` allowed for the type |
| V6 | segment structure: open/close pairs, file index order, no extra files except `*.torn-*` (reported) |
| V7 | every checkpoint signature verifies with the journal key in effect (key rotations followed) |
| V8 | each `--anchor`: entry at anchor `seq` exists with the same hash and journal id; local head `seq` >= anchor `seq` |
| V9 | `--strict`: newest anchor not older than `--max-anchor-age`; no `journal.anchor_failed` after the newest anchor without a later success |
| V10 | `--gui-db`: every `audit_journal_refs` row matches the journal entry hash and `gui_audit_id`; GUI cache rows without refs are reported as pending (not a failure) |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | all checks passed |
| 1 | chain broken: V2 or V3 (tamper, deletion, reordering) |
| 2 | usage error |
| 3 | I/O error (missing directory, unreadable file) |
| 4 | format or schema invalid: V1, V5, V6 |
| 5 | anchor mismatch or truncation below an anchor: V8 |
| 6 | checkpoint signature invalid: V7 |
| 7 | anchor stale or missing under `--strict`: V9 |
| 8 | GUI cache mismatch: V10 |
| 9 | timestamp regression: V4 |

Priority when several fail: 1, 5, 6, 4, 8, 9, 7.

Output: text summary by default; `--json` prints one object `{"ok":bool, "exit":n, "journal_id":"...", "head":{"seq":n,"hash":"..."}, "entries":n, "segments":n, "checks":{"V1":"pass|fail|skip",...}, "failures":[{"check":"V3","seq":n,"segment":"seg-00000004.ndjson","line":n,"message":"..."}], "anchors":[{"file":"...","seq":n,"match":bool,"age_s":n}], "pending_gui_refs":n}`. `head --json` prints `{journal_id, seq, entry_hash, ts}`.

## 6. Off-box chain-head anchor

Anchor file (text, printable, ≤ 1 KiB):

```
skein-journal-anchor v1
journal_id: <32 hex>
seq: <decimal head_seq of the checkpoint>
entry_hash: <64 hex>
checkpoint_seq: <decimal seq of the checkpoint entry>
ts: <RFC 3339 UTC>
journal_key: <SHA-256 hex of the journal public key>
sig: <checkpoint sig, base64url>
short: <first 20 hex of entry_hash in groups of 4>
```

Cadence and triggers: daily at a random minute; immediately after every force-anchor event's checkpoint; at clean shutdown; and on demand (`anchor write`, or "Export chain head" in the owner UI).

Destinations (configured by the owner; at least one off-box is required for a "healthy" state):
1. Local spool `/var/lib/skeinworks/skeind/anchors/<journal_id>/<seq>.anchor` (always; not off-box).
2. `file` sink: a path on removable media or a different machine's share; write temp + fsync + rename, never overwrite an older anchor.
3. `peer` sink: HTTPS POST over the tailnet with mutual TLS to another SkeinWorks host's anchor receiver, which stores anchors append-only per `journal_id` and rejects an anchor whose `seq` is lower than one it holds with a different chain (reported to both owners' UIs).
4. Paper: the UI shows the `short` code and a printable page; weekly reminder until the owner confirms.

Tamper semantics (what an anchor proves):
- Entry at the anchored `seq` with a different hash -> history rewritten (verifier exit 5).
- Local head below the anchored `seq` -> truncation, deleted journal, or whole-system rollback to an older backup (exit 5).
- A rewritten genesis with a new key is caught by `--pubkey` from an off-box copy and by the anchor's `journal_key` fingerprint.
- Anchors cannot detect tampering after the newest anchor; the force-anchor list bounds that window for security-significant events.

Failure handling: an anchor push never blocks the journal or any request. Each failure is retried with exponential back-off (30 s doubling to 1 h); `journal.anchor_failed` `{sink, error_class}` at most once per sink per hour; `journal.anchor_written` `{sink, seq}` on success. After 24 h without a successful off-box anchor, `/v2/health.anchor_age_s` exceeds the threshold and the owner UI shows a banner; after `--max-anchor-age` the monthly self-check fails (verifier exit 7 under `--strict`).

Legitimate truncation (restore of skeind state from a backup older than the newest anchor): skeind refuses to start on an anchor mismatch until the owner runs the host command `skeind journal accept-truncation --to-seq N --anchor FILE`, which appends `journal.truncation_acknowledged` `{anchored_seq, anchored_hash, restored_head_seq}` (FA). The verifier treats a gap covered by that entry as exit 0 only without `--strict`, and always reports it.

## 7. OPEN

- Peer anchor receiver needs a second always-on host; until then only file and paper sinks exist.
- Whether the SkeinWorks core's existing audit-chain package (not used by the shim) can be reused for the writer; it must match this format exactly or be replaced.
