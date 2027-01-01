# SkeinWorks M6: standing approvals page and check-in reminder spec

Status: Gate 5 spec (feature contract; nothing is coded before review). Requested by the owner: "a place in the GUI to check all approved or approved modified", plus a dismissible "smart reminder" to check in on them. It depends on the four-option approval card (remaining-gates plan v4, section 6.4), grants as authority-log entries (4.1, 6.4), the node-owned projection (4.4) and the signing origin (3.2, 3.4). Table, entry and event names follow `relational-schema.md`, `conversational-job-spec.md` and the authority-log terms of plan v4.

## 1. Principles

- P1. The page is a *view*. Every number and row comes from skein-node's projection over its socket; the GUI keeps no copy and writes nothing about grants.
- P2. Every change to a grant (revoke, narrow, shorten, set an expiry, renew) is a signed authority-log entry built by skein-node and signed with a passkey on the signing origin (plan 3.4). The GUI can only ask for a signing request and receive a request id. Neither the page nor the popup can approve, renew or widen anything.
- P3. Power can go down from many places and up from only one. Any entry that strictly reduces what a grant allows is a *power-reducing entry* (section 5.4). Anything that adds scope, time or uses is a new approval on the card (plan 6.4), never an edit.
- P4. Relatedness and risk ordering are plain code in the shared policy library with exported test vectors (plan 0.4 rule: one Go policy library). No model scores, ranks or summarises grants.
- P5. The reminder is a dismissible notice. It never blocks work, never holds a turn, never approves, extends or revokes anything, and carries no text derived from agent or message content.
- P6. Reminder preferences and state are per-user GUI data, not authority data (section 7).

## 2. What the page lists

### 2.1 Standing grants (live and recent)

A *standing grant* is any grant entry of kind `time` (Approve for X time), `modified` (Approve modified) or `always` (Approve always), plus the lineage of entries that narrowed, shortened or renewed it. The default view shows grants in state `live` or `suspended`; the state filter adds `expired`, `revoked`, `voided` and `superseded` for 30 days.

States (computed by the fold, never by the GUI):

| State | Meaning |
|---|---|
| live | in force; checks pass on the next call |
| suspended | an `always` rule that is currently not applicable (tainted context or dirty workspace, plan 6.4 option 3) or a grant whose freshness requirement is unmet on the viewing node; it is still live and not voided |
| expired | past `expires_at` by the grant's admission checkpoint time (plan 4.3) |
| revoked | a `grant.revoke` entry is folded; `revoke_ack` shows how many quorum members have acknowledged it (plan 4.7) |
| voided | a `time` or `modified` grant hit a void rule (taint, network or sending attempt, out-of-limit call, dirty workspace, task end); `void_reason` is shown |
| superseded | replaced by a narrower or renewed entry in its lineage |

### 2.2 One-shot approvals (history view)

A second tab, "Recent approvals", lists *approve once* entries (and denials and expiries) for 30 days, newest first. Rows show tool, canonical-argument summary, approver, agent, conversation, acting_for, outcome (approved, denied, expired, used, void) and the invocation id. The log keeps everything; the 30-day window is a view limit (open question 9). No actions except "open the related standing grant" when one covered the call.

### 2.3 Row contents (standing grants)

| Field | Source and rule |
|---|---|
| what was approved | for `time` and `always`: tool plus argument pattern in the literal-token form of plan 6.4 (placeholders typed: path under root, enum, exact remote); never raw command text. Interpreters and wrappers cannot be matched by these kinds and so never appear |
| scope diff (`modified`) | field-by-field diff from the *proposal the grant answered* (`origin_proposal_hash`) to the signed scope, computed by skein-node. Per field: unchanged, narrowed, widened (red). Network FQDNs, recipients, folders, tools, duration and maximum calls are separate fields. A grant with several read-back steps (plan 6.4 option 4, clarifying questions) shows the *cumulative* diff against the original proposal and the number of widening steps |
| drafted flag | `drafted` true if a drafting suggestion filled any field; fields the approver changed after the suggestion are marked |
| approver | principal display name and the credential label that signed; `guardian` chip when the approver is a guardian of acting_for |
| agent, agent profile | agent display name; `agent_changed` flag when the agent's profile hash differs from the one recorded at approval (SHOULD; needs the profile hash on the grant, review v4 D9) |
| conversation, task | conversation title only if the viewer is entitled to that conversation (plan 4.9); otherwise "private conversation". Task id and the task's end condition |
| acting_for | the minor principal, if any, with the guardian(s) of record [household] |
| approved at, expires | admission checkpoint time; `expires_at` or "no expiry" (red for `always` with no expiry) |
| uses | `use_count`, `last_used_at`, `calls_remaining` if capped; counts come from usage roll-ups (section 4.4) and carry an "as of" time |
| refusals | `blocked_count` by reason (taint, out of limit, freshness, void): a high count signals an agent testing its limits |
| taint | grant-level: `taint_voidable` yes or no; last-use: tainted or clean; `last_blocked_by_taint_at` |
| risk flags | from the fixed list in section 3.3 |
| minor and guardian context [household] | `held_for_minor` chip, the minor, every guardian, and who is notified |

All agent-influenced strings (arguments, paths, FQDNs, recipient names) are shown as plain text, escaped, truncated to 200 characters with "show all", and checked for bidirectional controls, confusables and mixed scripts; FQDNs are shown in punycode beside the Unicode form with a warning when they differ. Nothing in a row is rendered as markup or as a link.

## 3. Views, filters, sorting and actions

### 3.1 Filters (all combinable, URL-addressable as query parameters on the GUI route)

| Filter | Values |
|---|---|
| option type | time, modified, always (once is the other tab) |
| agent | any agent the viewer may see |
| person | approver or acting_for |
| state | live (default), suspended, expired, revoked, voided, superseded |
| risk | any flag in 3.3; "has any high flag" |
| unused for N days | integer, default 30 (open question 3) |
| expiry | no expiry; expires within N days |
| minor [household] | held for or by a minor |

### 3.2 Sorting

Risky-first (default), expiring soonest, least recently used, most used, newest, oldest, agent name. Ties break by `grant_id` so the order is stable across nodes.

### 3.3 Risk flags and the risky-first order

Flags are computed by the node from the signed fields; weights are constants in the policy library and exported as vectors:

| Flag | Weight | Rule |
|---|---|---|
| NET | 8 | any network FQDN in scope |
| SEND | 8 | sending or posting enabled |
| OUTSIDE_ROOT | 6 | any write path outside the workspace root |
| EXEC | 4 | process execution in scope |
| WILDCARD | 3 | pattern contains a typed placeholder wider than one exact value |
| NO_EXPIRY | 4 | `always` without an expiry |
| LONG | 2 | lifetime over 24 hours |
| MINOR | 5 | held for or by a minor |
| STALE | 2 | not reviewed (section 7.3) within the old-grant threshold |
| WIDENED | 3 | `modified` with any widened field versus the proposal |
| AGENT_CHANGED | 3 | agent profile hash differs |
| BLOCKED_SPIKE | 2 | three or more refusals in the last hour |

Risk score is the sum; risky-first sorts by score, then by the flags NET, SEND, OUTSIDE_ROOT, EXEC in that order, then by `grant_id`.

### 3.4 Actions

| Action | Effect | Signed entry | Who may do it |
|---|---|---|---|
| Revoke | grant stops covering calls; in-flight invocations under it are cancelled on every executing node that holds the revocation (runner cancel, plan 5 and 6.3); the revoking node enforces at once | `grant.revoke` (batch of up to 50 ids, one assertion) | see 3.5 |
| Narrow | replace with a strict subset of tools, patterns, FQDNs, recipients, folders, calls or duration | `grant.reduce` (supersedes the old id) | see 3.5 |
| Shorten or set an expiry | add an expiry to a rule without one, or move an existing expiry earlier | `grant.reduce` | see 3.5 |
| Renew | re-approve the *same* scope for another period, with the full read-back | `grant.issue` with `renews`, a normal card approval (plan 6.4) | the approver or a guardian; never a minor |
| Mark reviewed | records that the viewer looked; resets age triggers for that viewer only; does not extend the grant | none (GUI preference row, section 7.3) | any viewer |

There is no "extend", no "widen" and no "approve" action. To grant more, the agent raises a new proposal and the card opens as usual.

### 3.5 Who sees and who acts

| Role | Sees | May revoke, narrow, shorten | May renew |
|---|---|---|---|
| solo owner | every grant on every agent | yes, with any of the owner's passkeys | yes |
| adult (household) | grants they approved, grants on agents they own, grants on their own requests | yes, on those | yes, on those |
| server owner (household) | every grant (conversation names redacted unless entitled) | yes | yes |
| guardian [household] | every grant whose acting_for is one of their minors, plus their own | yes, including grants another guardian or an adult approved | yes, on their own minors' |
| minor [household] | grants whose acting_for is the minor: the grant, its scope, the approver, use and taint | revoke, narrow and shorten *their own* grants only, as power-reducing entries (5.4) | no |
| agent, coordinator, shared or unregistered device | nothing | no | no |

A minor never sees siblings' grants or any grant of an adult-only conversation they are not in. Conversation names follow plan 4.9 entitlement. When a minor revokes or narrows a grant, every guardian of that minor gets a content-free push and a banner (the same channel as plan 4.8).

Revocation always wins over a concurrent use, narrow or renew (plan 4.5 rule 2). Concurrent narrow and shorten entries on one grant both apply and the more restrictive result stands.

## 4. Data source and authority

### 4.1 Rules

- The page reads from skein-node's projection over the GUI-to-node Unix socket (plan 3.1, 4.4; `SO_PEERCRED` checks the GUI uid). The GUI has no file access to the projection and no SQL on grant tables; the Gate 1F trigger guard remains defence in depth.
- Each request carries the signed-in principal from the GUI session. skein-node applies the visibility table of 3.5 itself; the GUI never filters authority data, so a compromised GUI cannot widen what a viewer sees beyond what the node returns for that principal. (A compromised GUI can still *hide* rows from the viewer; the node-served check in 4.5 covers that.)
- Every response carries `as_of`: `{checkpoint_seq, node_time_ms, projection_hash, quorum_fresh}`. When the node holds no quorum checkpoint newer than 5 minutes, `quorum_fresh` is false and the page shows "this copy may not show a recent revocation".
- Reads are HTTP/1.1 JSON, cursor pagination (`limit` default 50, max 100), strong ETag = projection hash plus the cursor; `If-None-Match` returns 304.

### 4.2 Node endpoints (socket; Gate 5)

| Method and path | Purpose |
|---|---|
| `GET /v1/grants` | standing grants for the caller; query: `kind`, `state`, `agent_id`, `principal_id`, `risk`, `unused_days`, `expires_within_days`, `minor`, `sort`, `cursor`, `limit` |
| `GET /v1/grants/{grant_id}` | one grant with `lineage` (every entry that issued, reduced, renewed or revoked it) and the last 20 usage records the node holds |
| `GET /v1/approvals/history` | one-shot approvals, denials and expiries; query: `outcome`, `agent_id`, `principal_id`, `days` (max 30), `cursor` |
| `GET /v1/grants/summary` | counts for the badge: live, expiring soon, unreviewed-for-viewer, minor-related |
| `GET /v1/grants/reminders` | reminder candidates (section 6.3); thresholds are query parameters clamped by the node |
| `POST /v1/grants/signing-requests` | body `{action, grant_ids[], params}` where `action` is `revoke`, `reduce` or `renew`; the node validates that the caller may act and that the change is power-reducing (renew is validated as same-scope); returns `{request_id}` |
| `GET /v1/signing-requests/{request_id}` | `{status: pending, signed, canceled, expired}` plus the resulting entry hash; never the confirmation code or the challenge |

The GUI exposes the same reads under `/api/grants`, `/api/approvals/history` and `/api/grants/summary` as pass-throughs (new routes; the frozen wire contract is untouched, plan 1.7 note). There is no GUI write endpoint for grants.

### 4.3 Response shape

`GET /v1/grants`:

```json
{
  "as_of": {"checkpoint_seq": 18231, "node_time_ms": 1797000000000, "projection_hash": "…64 hex…", "quorum_fresh": true},
  "next_cursor": "opaque or null",
  "grants": [{
    "grant_id": "g_…",
    "lineage_id": "gl_…",
    "kind": "always",
    "state": "live",
    "void_reason": null,
    "revoke_ack": null,
    "approved_by": {"principal_id": "p_…", "display_name": "…", "credential_label": "…", "is_guardian": false},
    "approved_at_ms": 1796000000000,
    "expires_at_ms": null,
    "agent": {"agent_id": "p_…", "display_name": "…", "profile_hash": "…", "agent_changed": false},
    "conversation": {"id": "c_…", "title": "…", "redacted": false},
    "task_id": null,
    "acting_for": {"minor_id": null, "guardian_ids": []},
    "scope": {
      "tool": "git.push",
      "pattern": [{"t": "lit", "v": "push"}, {"t": "remote", "v": "origin"}],
      "root": "workspace root",
      "network_fqdns": [], "send_recipients": [], "folders": [], "max_calls": null
    },
    "diff": null,
    "drafted": false,
    "usage": {"use_count": 41, "last_used_at_ms": 1796900000000, "calls_remaining": null, "as_of_ms": 1796950000000},
    "refusals": {"taint": 2, "out_of_limit": 0, "freshness": 0, "void": 0},
    "taint": {"voidable": true, "last_use_tainted": false, "last_blocked_by_taint_at_ms": 1796800000000},
    "risk": {"score": 8, "flags": ["NET", "NO_EXPIRY"]},
    "reviewed_by_viewer_at_ms": null,
    "allowed_actions": ["revoke", "reduce", "renew"]
  }]
}
```

For `modified` grants `diff` is `{origin_proposal_hash, widening_steps, fields: [{field, change: "unchanged"|"narrowed"|"widened", from, to}]}`. `allowed_actions` is computed by the node for this caller, so the GUI renders buttons from it and never decides authority. `reviewed_by_viewer_at_ms` is joined from GUI preference data by the GUI (section 7.3) after the node response; the node never sees it.

### 4.4 Usage counts

Executing nodes keep every call record locally (the node's tool-execution audit, plan 3.3 node records). Replicating one entry per call would swell the authority log (plan 4.1 keeps it small), so each node emits at most one `grant.usage_rollup` node-record entry per hour, signed by its node key, only when something changed:

`{node_id, window_start_ms, window_end_ms, items: [{grant_id, calls, last_used_ms, blocked: {taint, out_of_limit, freshness, void}, tainted_calls}]}`

Counts are therefore eventually consistent, and the page labels them "as of". The node serving the page adds its own un-rolled-up local records, so a grant used on the viewed node shows exact counts. A node never accepts a roll-up from a node whose tier cannot run the grant's tools (plan 3.7); roll-ups are display data and never feed authorization.

### 4.5 Revocation path (the only mutation)

1. The person presses Revoke (single row or a selection). The GUI calls `POST /api/grants/signing-requests`, which passes through to the node.
2. The node checks the caller may revoke each id (3.5) and builds a `grant.revoke` entry with a typed challenge prefix (plan 3.4); the GUI receives only `request_id` and performs a top-level navigation to the signing origin.
3. The signing page (node-served, no GUI script) renders a plain summary: "Revoke N standing approvals", each row's tool or pattern, agent, expiry and risk flags, recomputes the hash in page code and shows the confirmation code. The person signs with a passkey. Deny and Cancel need no passkey.
4. The node countersigns the challenge record with the client's tier (plan 3.4), an admitting trusted node admits the entry (plan 4.3), and the entry is pushed to every quorum member. The page shows "revoking, k of n acknowledged" until a majority acknowledge (plan 4.7), then "revoked".
5. Executing nodes stop covering calls under the grant as soon as they hold the entry. Because high-risk calls need a majority checkpoint within 2 minutes (plan 4.7), a completed revocation cannot be missed by a high-risk call.

The same flow serves `reduce` and `renew`; their summaries show the before and after as a diff, with additions in red on a renew that changes nothing but its dates.

Node-served check: the signing origin also serves a read-only page `/review`, rendered by skein-node without GUI script, listing the same rows in condensed form (agent, tool or pattern, expiry, flags, state). The GUI page links "Check on the signing page" next to the badge. It is the answer to a compromised GUI hiding or reordering rows. It carries no actions except "Revoke selected", which starts the flow above (SHOULD, open question 11).

## 5. Entry kinds, constraints and plan amendments

### 5.1 Entry kinds (authority log, projection tables in the node-owned database)

| Kind | Author | Notes |
|---|---|---|
| `grant.issue` | approver (card, plan 6.4) | fields of section 2.3; `kind`, `expires_at`, `scope`, `origin_proposal_hash`, `renews` |
| `grant.reduce` | grant approver, owner, guardian, or the minor it covers | `{grant_id, new_scope, new_expires_at}`, verifier-checked power-reducing (5.4) |
| `grant.revoke` | as above | `{grant_ids[]}`, always power-reducing |
| `grant.usage_rollup` | node key | node record, display only (4.4) |

Projection tables (written only by the fold applier, plan 4.4): `grants` (current state per grant), `grant_lineage` (entry hashes in order), `grant_usage` (rolled-up counters per node and grant), `approval_history` (one-shot outcomes). Timestamps are INTEGER Unix milliseconds. The GUI database gains no grant tables.

### 5.2 Invariants

- A grant's `expires_at` can only move earlier by `grant.reduce`. Setting an expiry on a rule that had none is a move earlier.
- `max_calls` can only decrease; the pattern, FQDN, recipient and folder sets can only shrink; flags NET and SEND can only turn off.
- A `grant.issue` with `renews` must reproduce the old scope field for field; any difference is rejected and must go through the card as a new approval.
- A revoked or superseded grant is final (a fold rule, mirrored by a storage trigger like `trg_approvals_decision_final` in `relational-schema.md`).
- Revocation entries are not visibility-delayed (plan 3.4 delays power increases, not reductions).

### 5.3 Void rules are not UI

The node, not the page, voids grants: taint, network or sending attempt, out-of-limit call, dirty workspace and task end (plan 6.4 option 2 and 4). The page only reports `void_reason`. There is no "un-void".

### 5.4 Power-reducing entries and the plan amendments this spec needs

A `grant.reduce` or `grant.revoke` is *power-reducing* when the verifier proves, field by field with a pure function in the policy library, that the new scope is a subset of the old and the new expiry is no later. Two plan v4 rules block a minor and a probationary credential from using it, so this spec asks for two narrow carve-outs:

- A1 (plan 3.4 and 4.8). Verifiers reject grant entries from a minor-used device. Carve-out: a power-reducing entry on a grant whose acting_for is that minor *may* be signed by the minor's own credential from a minor-used device. Never anything else, and never `grant.issue`. The countersigned client tier is still recorded and shown to guardians.
- A2 (plan 3.4 probation). A probationary credential may sign power-reducing grant entries (it cannot increase anything, so the worst case is a nuisance revoke that the approver can re-approve).

Without A1 a minor cannot revoke what a guardian approved for them, which the owner asked to allow.

## 6. The check-in reminder

### 6.1 Behaviour

One small non-modal card in a screen corner of the GUI, with three controls: "Review now", "Remind me later" (snooze menu) and "Dismiss". It appears at GUI load and between turns, never mid-stream and never while an approval card or signing request is open. It is never shown on the signing origin. It does not take focus, has no backdrop and no key trap, uses `role="status"` with polite announcement, and fits a phone width. It never auto-approves, auto-revokes or auto-dismisses a pending item; leaving it alone costs nothing and blocks nothing. An unattended card simply stays or fades into the nav badge after 30 seconds without being counted as dismissed.

Text is built only from fixed templates and integer counts, for example "3 standing approvals need a look: 1 expires in 2 days, 2 unused for 30+ days". No tool name, argument, path, agent output or message text ever appears in the popup.

### 6.2 Triggers (smart, not a fixed nag)

All thresholds are user preferences clamped to the bounds shown. A trigger fires only when at least one *live standing grant* meets it; nothing standing means silence.

| Trigger | Default | Fires when | Bounds |
|---|---|---|---|
| T1 periodic | every 14 days (7 for minor-related) | any live `always` grant, or any `modified` grant with more than 24 hours left, not marked reviewed by this viewer within the cadence | 3 to 90 days; minor-related 3 to 30 |
| T2 expiring | 20 percent of lifetime, at most 3 days, at least 1 hour | a grant is within the window of `expires_at`; grants with a lifetime under 1 hour are skipped | 1 hour to 14 days |
| T3 old | 30 days | an `always` or `modified` grant approved or renewed more than N days ago and not reviewed by this viewer since | 7 to 180 days |
| T4 unused | 30 days (`always`), 7 days (`modified`) | no recorded use for N days; text suggests revoking | 3 to 365 days |
| T5 heavy use | 20 calls in an hour and at least 5 times the grant's trailing 7-day hourly mean (minimum mean 1); or `calls_remaining` hit 0; or 3 or more refusals in an hour | usage differs sharply from its own history; computed from roll-ups and local records, so detection lags by at most one roll-up hour on nodes that did not execute | calls 5 to 500; ratio 2 to 20 |
| T6 minor | immediately at next load, then weekly while any live `always` or high-flag `modified` grant exists for the minor | a guardian or the minor sees a grant held by or for the minor that they have not yet seen on the page, or the weekly re-check | weekly floor of 30 days for the re-check; cannot be turned off for the first-seen case |

Thresholds are clamped by skein-node (the candidate endpoint, 6.3), not only by the GUI, so a compromised GUI cannot set a threshold that hides a grant from the check, though it can still decline to show a popup (the nav badge and the node-served page remain).

### 6.3 Candidate endpoint

`GET /v1/grants/reminders?periodic_days=&expiry_hours=&old_days=&unused_days=&heavy_calls=&heavy_ratio=` returns a deterministic list computed by the policy library:

```json
{
  "as_of": {"checkpoint_seq": 18231, "node_time_ms": 1797000000000},
  "candidates": [{
    "trigger_key": "T4:g_…",
    "trigger": "T4",
    "grant_ids": ["g_…"],
    "facts": {"unused_days": 41},
    "minor_related": false,
    "since_ms": 1795000000000
  }]
}
```

`trigger_key` identifies one instance (for example `T2:g_…:exp_1797259200000`), so a new expiry or a new grant produces a new key and is not suppressed by an older dismissal. The GUI applies preferences, snoozes, quiet hours and the rate limit (6.4), groups the survivors into one card and renders the template.

### 6.4 Dismiss, snooze, rate limit and quiet hours

- Dismiss: records `dismissed_at` for each `trigger_key` in the card; the same key does not reappear for 7 days (T2 reappears at half the remaining time, once). Dismissing never changes a grant.
- Snooze: 1 day, 7 days or 30 days, per card or "all reminders". Snoozed items are not lost; they return grouped.
- Rate limit per user: at most 1 card per 24 hours and 3 per 7 days, shown once per device session. T6 first-seen items and T2 expiry within 1 hour bypass the 24-hour limit but still obey quiet hours and the one-card rule.
- Quiet hours: default 22:00 to 07:00 in the browser's time zone; the card is deferred, not dropped. The nav badge is always updated.
- The nav badge (count of items needing review) is not a popup, cannot be snoozed away and clears per item as it is reviewed or resolved. It is the fallback when popups are off.
- Turning popups off entirely is allowed for any role. The badge and the page remain, and the monthly review card required by plan 4.8 and 6.4 appears as a page banner, not a popup.

### 6.5 Spoofing resistance

The popup and the page are GUI chrome and can be forged by a compromised GUI or an injected script. Therefore:

- The popup can navigate to the page and change its own preference rows; that is all. Every action that changes a grant happens only on the signing origin (4.5).
- "Review now" is a same-origin client route with a fixed filter (for example `/approvals/standing?filter=unused`); it contains no free text and never an external URL.
- The page's own banner "Check on the signing page" opens the node-served `/review` list (4.5); a person who doubts the GUI compares counts there.
- The popup never asks the person to enter a passkey, passphrase or code, and never shows a confirmation code (plan 3.4: the code appears only on node-served pages).
- Tool, argument and agent text are never rendered in the popup (6.1), so an injected agent cannot place a message in it.

## 7. Reminder state (GUI database, per-user preference data)

### 7.1 Tables (new GUI migration at Gate 5; additive, never edits an earlier migration)

```sql
CREATE TABLE approval_reminder_prefs (
  user_id        TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
  popups_enabled INTEGER NOT NULL DEFAULT 1 CHECK (popups_enabled IN (0,1)),
  periodic_days  INTEGER NOT NULL DEFAULT 14 CHECK (periodic_days BETWEEN 3 AND 90),
  expiry_hours   INTEGER NOT NULL DEFAULT 72 CHECK (expiry_hours BETWEEN 1 AND 336),
  old_days       INTEGER NOT NULL DEFAULT 30 CHECK (old_days BETWEEN 7 AND 180),
  unused_days    INTEGER NOT NULL DEFAULT 30 CHECK (unused_days BETWEEN 3 AND 365),
  heavy_calls    INTEGER NOT NULL DEFAULT 20 CHECK (heavy_calls BETWEEN 5 AND 500),
  heavy_ratio    INTEGER NOT NULL DEFAULT 5 CHECK (heavy_ratio BETWEEN 2 AND 20),
  quiet_start_min INTEGER NOT NULL DEFAULT 1320 CHECK (quiet_start_min BETWEEN 0 AND 1439),
  quiet_end_min   INTEGER NOT NULL DEFAULT 420  CHECK (quiet_end_min BETWEEN 0 AND 1439),
  snoozed_until  INTEGER,
  updated_at     INTEGER NOT NULL
);
CREATE TABLE approval_reminder_state (
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
  trigger_key  TEXT NOT NULL CHECK (length(trigger_key) BETWEEN 1 AND 160),
  last_shown_at INTEGER,
  dismissed_at INTEGER,
  snoozed_until INTEGER,
  PRIMARY KEY (user_id, trigger_key)
) WITHOUT ROWID;
CREATE TABLE approval_review_marks (
  user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
  grant_id    TEXT NOT NULL,
  reviewed_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, grant_id)
) WITHOUT ROWID;
```

### 7.2 Rules

- These rows are local to the GUI database on the node the person signs in through; they are never replicated, never signed, never read by any authorization decision, and are deleted with the account. Preference changes are ordinary authenticated GUI writes with the CSRF and Origin checks of the existing API. They are rate-limited and audited as preference changes (not as authority).
- Preferences sync per device only through the node the person uses; a person signing in on a second node gets defaults until set (open question 10).
- State rows older than 90 days are pruned at start; rows whose `grant_id` no longer exists are pruned.

### 7.3 Reviewed marks

"Mark reviewed" upserts `approval_review_marks`. A grant counts as reviewed for this viewer when `reviewed_at` is later than its approval or last reduce. The mark never reaches the node and never changes a grant, so it cannot be used to extend or approve anything. STALE and the T1 and T3 triggers read it.

## 8. Failure and edge behaviour

- Node unreachable: the page shows the last response with a "node offline" banner and disables every action; popups are suppressed (stale data would mislead) and the badge shows a dash.
- Stale copy (no quorum checkpoint for 5 minutes): rows stay visible, `quorum_fresh` is false, and the banner states a recent revocation may be missing.
- Revoke while the agent is mid-call: the in-flight invocation under that grant is cancelled on the executing node once it holds the entry; any partial workspace write is covered by the snapshot rule of plan 6.2.
- Grant for an agent whose host node is down: listed as `live`, usage "as of" last roll-up.
- Revocation signed but not acknowledged by a majority: "revoking, k of n"; the revoking node already enforces it.
- Minor with no registered credential on a minor-used device: revoke is unavailable; the page offers "ask a guardian" and the guardian-side flow is unchanged.
- Deleted or redacted conversation: the row shows "private conversation" and keeps its grant data.
- Large lists (over 500 live grants): server-side filtering only; the page never loads more than one page.

## 9. Gate placement

Recommendation: **Gate 5, as step 6.4a, immediately after the four-option card (6.4) is working and before the Gate 5 exit tests.** Prerequisites: signing origin and power-reducing verification (Gate 2 and Gate 3), the authority log and projection (Gate 3), the card, grants and runner-side void rules (Gate 5).

Ship rule: **the card options "Approve always" and "Approve modified" stay disabled until this page's read path and revoke flow pass their exit tests.** The owner cannot be left with standing grants and nowhere to see or end them.

Smaller placements:

| Piece | Where |
|---|---|
| entry kinds `grant.issue`, `grant.reduce`, `grant.revoke`, `grant.usage_rollup` and the power-reducing verifier (including A1 and A2) | Gate 3, with the fold rules (4.4, 4.5), so no later fold change is needed |
| projection tables of 5.1 | Gate 3 projection schema, empty until Gate 5 |
| read endpoints, signing requests, node-served `/review` | Gate 5 step 6.4a |
| GUI page, nav badge | Gate 5 step 6.4a |
| reminder candidates, popup, GUI reminder tables | Gate 5 step 6.4b, after the page |
| minor and guardian views, T6 | Gate 5 step 6.5 [household] |

### Exit tests

1. Page reads: a modified GUI build cannot add, change or drop a row the node returns, and a GUI with no file access to the projection still renders every view (compare with a node-served `/review` count).
2. Visibility matrix: every role in 3.5 sees exactly its rows against a fixed fixture; a minor sees no sibling or adult-only-conversation grant; conversation titles are redacted for non-entitled viewers.
3. Diff: a `modified` grant with three clarifying-question widenings shows the cumulative diff against the original proposal, with each widened field marked.
4. Revoke: a single and a batch revoke require a passkey on the signing origin, the signing page shows the summary and code, a revoke started from the GUI origin never verifies (plan 3.3 origin pin), and a revoke completed on a majority is never missed by a high-risk call within 2 minutes.
5. In-flight cancel: an invocation running under a grant stops once the executing node holds the revocation.
6. Power-reducing verifier: `reduce` with any widened field, later expiry, higher `max_calls` or new FQDN is rejected on every node; `renew` with any scope difference is rejected; a minor's reduce from a minor-used device verifies, and the same minor's `grant.issue` does not; a probationary credential's reduce verifies and its issue does not.
7. Concurrency: revoke concurrent with use, narrow concurrent with renew, and two concurrent narrows all fold identically on three nodes.
8. Usage: roll-ups are at most one per node per hour; counts on the page equal the sum of local records on the executing node and show "as of" elsewhere; a rolled-up count never authorizes a call.
9. Risk order: the Go test vectors for flags, weights and sort order are exported and the TypeScript page passes them in vitest; CI fails if they are stale.
10. Reminders: each trigger fires on its fixture and stays silent when nothing standing exists; one card groups multiple triggers; dismissal suppresses only the same `trigger_key` for 7 days; snooze, daily and weekly caps and quiet hours defer rather than drop; a clamped threshold sent by a modified GUI is clamped by the node.
11. Never blocks: with the popup open, a turn stream, an approval card and a signing request all continue; the popup does not appear while a card or signing page is open, does not take focus, and never appears on the signing origin.
12. Spoofing: no popup string contains tool, argument, path, agent output or message text (fuzz the fixtures with injection strings); the popup's only navigation targets are fixed same-origin routes; no control in the popup changes a grant.
13. Minor behaviour: a minor revokes and narrows their own grant, cannot renew or widen, and every guardian receives the push and banner; a guardian turning popups off still sees the badge and the monthly review banner; T6 first-seen cannot be turned off.

## 10. Open questions for the owner (each with a proposed default)

1. **Default cadence** for the periodic check-in. Default: every 14 days (7 days for anything held by or for a minor), and silent when nothing standing exists.
2. **"Always" age threshold (T3).** Default: 30 days since approved, renewed or last reviewed. Related to the open question on rule expiry in plan 8: default 90 days for adults and 7 days for a minor's rules, renewed on the page by a normal card approval.
3. **Unused threshold (T4).** Default: 30 days for "Always", 7 days for "Approve modified".
4. **"Unusually heavy use" (T5).** Default: 20 calls in an hour and at least 5 times the grant's own recent hourly average, or 3 refusals in an hour.
5. **Quiet hours.** Default: 22:00 to 07:00.
6. **Popup rate limit.** Default: one card per day and three per week, grouped.
7. **Minors' own reminders.** Default: yes, weekly, about their own grants only, and they can turn the popup off.
8. **May a guardian switch popups off entirely?** Default: yes, but the nav badge and a monthly review banner stay, and first-seen minor-grant notices cannot be turned off.
9. **How long to show one-shot approvals.** Default: 30 days in the view (the log keeps everything).
10. **Are reminder preferences shared across nodes?** Default: no (per node, deferred); revisit only if people use several nodes daily.
11. **Node-served read-only list on the signing origin.** Default: yes, as the anti-spoofing check (4.5).
12. **Power-reducing carve-outs (A1, A2).** Default: yes, a minor may revoke or narrow their own grants from a minor-used device and a probationary credential may reduce grants. Without them the owner's "minors can revoke their own" cannot be built under plan 3.4.
13. **Batch revoke size.** Default: up to 50 grants per passkey tap.
