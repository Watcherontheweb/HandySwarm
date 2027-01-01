# SkeinWorks M6: conversational job spec (Gate 2 contract, GUI <-> skeind)

Status: Gate 2 spec (contract only; no listener is coded before review). Implemented at Gate 3 (authority, signer, leases, workers) and Gate 4 (call-time enforcement, taint, bubblewrap, 30 s approval delay). Table and event names match `relational-schema.md` and `audit-journal-spec.md`.

## 1. Principles

- P1. skeind is the sole ticket signer and the authoritative owner of identities, memberships, role ceilings, agent-owner links and guardian links. The GUI proposes; skeind decides. The GUI's own guardrail check (`internal/guardrails`) is a tripwire, never the boundary.
- P2. Policy is evaluated at tool-call time inside skeind, default deny. Keyword tool planning (`workers.Plan`) is a UX hint only.
- P3. Only tool calls skeind itself executed exist. Worker or model reports of tool activity are ignored.
- P4. Every state write and tool execution carries a lease fencing token; stale tokens are refused.
- P5. Model output is untrusted; plain code decides control flow and fails closed.
- P6. The model host never executes tools. Tools run in bubblewrap with an empty network namespace; network reaches only skeind's egress proxy over a Unix socket. No gVisor on the GPU host.

## 2. Transport

| Case | Transport | Peer authentication |
|---|---|---|
| GUI and skeind on one host | HTTP/1.1 over UDS `/run/skeinworks/skeind.sock` (0660, group `skein-gui`) | `SO_PEERCRED` uid must equal the configured GUI service uid; no bearer token |
| skeind on another host | HTTP/1.1 over TLS 1.3 on the tailnet, mutual TLS, both certs pinned by SHA-256 at pairing | client cert = GUI identity |

Never plain TCP HTTP between hosts. No redirects, no proxy env, timeouts as in `workers/skeind.go` (dial 5 s, headers 15 s, idle 2 min). Streams are NDJSON (`application/x-ndjson`), one event per line, max line 64 KiB. Flow control is socket backpressure: skeind keeps at most 256 unsent events per stream; on overflow it closes the stream (interactive turn: reattach window, section 5.3). All bodies are JSON; errors are `{"code":"...","message":"...","retry_after_ms":n?}` (section 11).

v2 endpoints (v1 `/v1/jobs` stays for the fake skeind until Gate 3 parity):

| Method and path | Purpose |
|---|---|
| `POST /v2/turns` | open an interactive turn; response is the turn's NDJSON stream |
| `GET /v2/turns/{turn_id}/events?after={seq}` | reattach to a turn stream |
| `POST /v2/turns/{turn_id}/cancel` | cancel (idempotent) |
| `POST /v2/jobs` | submit a background job -> 202 `{job_id, ticket}` |
| `GET /v2/jobs/{job_id}/events?after={seq}` | job NDJSON stream (resumable) |
| `POST /v2/jobs/{job_id}/cancel` | cancel (idempotent) |
| `GET /v2/subscribe?after={rev}` | status feed for the GUI mirror (job, turn, approval, identity revisions) |
| `GET /v2/identity/snapshot`, `POST /v2/identity/proposals` | identity authority (section 3) |
| `POST /v2/approvals/{approval_id}/open` | guardian opened the card (section 9) |
| `POST /v2/approvals/{approval_id}/challenge` | WebAuthn challenge, 425 before `not_before` |
| `POST /v2/approvals/{approval_id}/decide` | assertion (approve) or deny |
| `POST /v2/audit` | append a GUI audit event to the journal |
| `GET /v2/health` | `{ok, workers, queue, sandbox, egress, journal, anchor_age_s}` |

GUI-originated calls that act for a person carry `X-Skein-Actor: <user_id>` and `X-Skein-Session: <session id_hash>`. skeind treats them as claims: it checks the actor exists, is human, and (for high-privilege actions) proves presence by a WebAuthn assertion skeind verifies itself.

## 3. Identity authority (skeind-owned state)

skeind database `/var/lib/skeinworks/skeind/skeind.db` (same connection rules as the GUI database: WAL, `busy_timeout(5000)`, `foreign_keys(1)`, `synchronous(FULL)`, one write connection with `SetMaxOpenConns(1)`, `query_only` read pool). Identity tables (skeind side; same ids and permission bit numbers as the GUI):

```sql
CREATE TABLE principals (id TEXT PRIMARY KEY, account_type TEXT NOT NULL CHECK (account_type IN ('human','agent')),
  is_minor INTEGER NOT NULL CHECK (is_minor IN (0,1)), disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0,1)),
  rev INTEGER NOT NULL);                                        -- immutable account_type trigger, as in the GUI
CREATE TABLE agent_owners (agent_id TEXT PRIMARY KEY REFERENCES principals(id), owner_id TEXT NOT NULL REFERENCES principals(id), rev INTEGER NOT NULL);
CREATE TABLE guardian_links (minor_id TEXT PRIMARY KEY REFERENCES principals(id), guardian_id TEXT NOT NULL REFERENCES principals(id), rev INTEGER NOT NULL);
CREATE TABLE memberships (workspace_id TEXT NOT NULL, principal_id TEXT NOT NULL REFERENCES principals(id),
  is_workspace_owner INTEGER NOT NULL CHECK (is_workspace_owner IN (0,1)), rev INTEGER NOT NULL, PRIMARY KEY (workspace_id, principal_id));
CREATE TABLE member_role_bits (workspace_id TEXT NOT NULL, principal_id TEXT NOT NULL, bits INTEGER NOT NULL, top_position INTEGER NOT NULL,
  rev INTEGER NOT NULL, PRIMARY KEY (workspace_id, principal_id));   -- folded role bits (perms.GuildPerms semantics)
CREATE TABLE role_ceilings (workspace_id TEXT NOT NULL, agent_id TEXT NOT NULL REFERENCES principals(id), ceiling_bits INTEGER NOT NULL,
  rev INTEGER NOT NULL, PRIMARY KEY (workspace_id, agent_id));
CREATE TABLE tool_registry (tool TEXT PRIMARY KEY, class TEXT NOT NULL CHECK (class IN ('read','net','fs_write','exec','send','spend')),
  need_bits INTEGER NOT NULL, arg_schema TEXT NOT NULL CHECK (json_valid(arg_schema)), risk TEXT NOT NULL CHECK (risk IN ('low','high')));
CREATE TABLE identity_rev (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), rev INTEGER NOT NULL);
```

Rules:
- Same triggers as the GUI for: immutable `account_type`; guardian is an adult human; agent owner is a human; agents carry no credentials (skeind holds none). `risk='high'` iff class in `net, fs_write, exec, spend`.
- Mutation flow: GUI `POST /v2/identity/proposals` `{proposal_id, actor_id, base_rev, ops:[...]}` -> skeind re-runs the guardrail rules (shared Go policy library, one test suite, exported test vectors for the TypeScript engine) against its own tables -> commits, bumps `identity_rev`, journals `identity.commit` (or `identity.reject` with reason) -> feed event -> GUI mirror applier writes `users`, `members`, `member_roles`, `role_permissions`. `base_rev` mismatch -> 409 `identity_rev_conflict`.
- High-privilege ops need a WebAuthn assertion from the actor, verified by skeind, challenge = SHA-256 of the canonical proposal: guardian link set or cleared, agent owner change, role ceiling raise, grant of ADMINISTRATOR / MANAGE_ROLES / APPROVE_CHILD_REQUESTS, workspace or server ownership transfer, `is_minor` change.
- Cutover (Gate 3): host command `skeind identity import --from-gui-db <path>` copies the GUI rows once, validates with the same rules, journals `identity.import`; from then on the GUI writes those tables only via the mirror applier. Before cutover the GUI database is authoritative (Gates 1 to 2).

## 4. Tickets (skeind signs, nobody else)

A ticket authorises one job or turn. Ed25519, key `/var/lib/skeinworks/skeind/keys/ticket-ed25519` (0600, skeind user); public key given to the GUI at pairing and pinned. The GUI never holds a signing key and never mints a ticket.

Ticket body (canonical JSON per RFC 8785, signature over `"skein-ticket-v1\n" || JCS(body)`, transported as `{body, sig}` base64url):

| Field | Type | Notes |
|---|---|---|
| `ticket_id` | string, 128-bit random hex | unique |
| `kind` | `turn` or `job` | |
| `job_id`, `turn_id` | string | `turn_id` empty for background jobs until the first turn |
| `workspace_id`, `channel_id` | string | DM: `workspace_id` empty, policy = most restrictive across shared workspaces |
| `acting_id` | agent id | |
| `owner_id` | agent's owner | from `agent_owners` |
| `requester_id` | human | |
| `acting_for_minor`, `minor_id`, `guardian_id` | bool, string, string | resolved from `guardian_links` (requester or agent owner is a minor) |
| `effective_bits` | uint64 | see formula |
| `tools` | `[{tool, class, need_bits, risk}]` | registry tools whose `need_bits ⊆ agent_role_bits` |
| `model`, `slot_class` | string | `owner_adult`, `minor_unpriv`, `coordinator` |
| `context_budget` | `{window, prompt_max, output_reservation}` | `prompt_max + output_reservation <= window` |
| `identity_rev`, `policy_rev` | int | revisions used for the decision |
| `iat`, `exp` | unix s | `exp - iat <= 600` |

`effective_bits = agent_role_bits & ceiling_bits & owner_bits & requester_bits & ~perms.HumanOnly`, where each `*_bits` comes from skeind's `member_role_bits` (workspace owner = all bits; ADMINISTRATOR folds to all, then the agent ceiling and `~HumanOnly` still apply). A tool needing bits in `agent_role_bits` but not in `effective_bits` is **held** at call time (section 7), not dropped. Issue requires: requester human, both parties members, DIRECT_AGENTS for someone else's agent, QUEUE_JOBS for `kind=job` - same rules as `guardrails.CheckAgentJob`. Rejections return 403 `policy_denied` with the guardrail reason text (shown verbatim by the UI) and journal `ticket.rejected`. A ticket whose `identity_rev` is older than a revoking change (membership removed, guardian changed, agent disabled) is invalid at the next call-time check.

The GUI verifies ticket signatures and checks every streamed event against the ticket (tool in `tools`, ids match). A mismatch cancels the job and raises `job.tool_blocked` - tripwire only.

## 5. Interactive turns versus background jobs

| | Interactive Turn Stream | Background Task Runner |
|---|---|---|
| Trigger | mention, DM to an agent, agent chat | explicit job (`POST /api/jobs`), existing gated coding jobs |
| Call | `POST /v2/turns`, stream in the response | `POST /v2/jobs` 202, then `GET .../events` |
| Latency | slot acquired immediately or queued with position events | queued by priority |
| Stream loss | reattach within 10 s by `after=seq`, else cancel | job continues; resume any time |
| Lease TTL / renew | 30 s / every 10 s | 120 s / every 40 s |
| Max length | 15 min wall, idle 2 min | 2 h (configurable) |

### 5.1 TurnRequest (`POST /v2/turns`)

`{idempotency_key, job_id, turn_id, conversation_ref:{channel_id, message_id, prior_turn_id?}, workspace_id?, acting_id, requester_id, prompt, prompt_sha256, attachments:[{kind, ref, sha256}], requested_tools_hint:[name]}`. `owner_id`, `acting_for_minor`, `slot_class`, `context_budget` and the allowed tool set are computed by skeind and returned in the ticket, never accepted from the GUI. `idempotency_key` = GUI job id + ":" + turn ordinal; a repeat returns the existing turn (at-least-once dispatch, exactly-once execution per fence). `JobRequest` for background jobs carries the same fields plus `project`, `title`.

### 5.2 Event envelope

`{"v":2, "seq":n, "ts":"RFC3339 UTC", "type":"...", "job_id":"...", "turn_id":"...", "fence":n, ...}`, `seq` strictly increasing per job from 1. Types (superset of v1 `started, tool_start, tool_end, chunk, progress, done, failed, canceled`):

| Type | Extra fields |
|---|---|
| `accepted` | `ticket` |
| `queued` | `position` |
| `started` | `worker` (generic label), `slot_class` |
| `chunk` | `text` |
| `progress` | `phase, progress, tokens_in, tokens_out` |
| `tool_proposed` | `invocation_id, tool, args_canonical, proposal_hash` |
| `tool_held` | `invocation_id, approval_id, approver_id, risk, reason` |
| `tool_start` / `tool_end` | `tool:{id=invocation_id, name, args, status ok/error, result, duration_ms}` |
| `tool_blocked` | `invocation_id, reason` |
| `suspended` / `resumed` | `reason` (`awaiting_approval`), new `fence` on resume |
| `taint` | `labels:[...]` |
| `done` / `failed` / `canceled` | terminal; `error` code on `failed` (`lease_expired`, `sandbox_unavailable`, ...) |

Exactly one terminal event per job. Turn state machine: `queued -> running -> (suspended <-> running)* -> done | failed | canceled`. Job statuses map to the GUI enum: `suspended` -> `awaiting_approval`.

### 5.3 Cancel

GUI cancel (requester, agent owner or workspace owner - checked by skeind) -> skeind marks the turn canceling, aborts the llama.cpp generation immediately (closes the completion stream / slot cancel), kills the tool sandbox process group (SIGTERM, 2 s, SIGKILL), releases the slot lease, emits `canceled`. A result arriving later carries a stale fence and is discarded.

## 6. Leases and fencing tokens

```sql
CREATE TABLE fence_counter (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), value INTEGER NOT NULL);
CREATE TABLE leases (
  resource    TEXT PRIMARY KEY,            -- 'turn:<id>' | 'job:<id>' | 'invocation:<id>' | 'slot:<model>:<n>'
  holder      TEXT NOT NULL,               -- runner instance id (random per process start)
  fence       INTEGER NOT NULL CHECK (fence >= 1),
  acquired_at INTEGER NOT NULL, renewed_at INTEGER NOT NULL, expires_at INTEGER NOT NULL CHECK (expires_at > renewed_at)
);
```

- Acquire: in one write transaction, `UPDATE fence_counter SET value=value+1 RETURNING value`, insert or replace the lease only if absent or `expires_at < now`. The fence is global and strictly increasing across restarts.
- Renew: `UPDATE leases SET renewed_at=?, expires_at=? WHERE resource=? AND holder=? AND fence=? AND expires_at >= ?`; zero rows changed = lease lost: the runner stops at once (abort generation, kill sandbox).
- Every state write is fenced: `UPDATE turns SET ... WHERE id=? AND fence=?` must change exactly one row, else ROLLBACK and journal `lease.stale_write`.
- Tool execution checks the fence when the sandbox starts and again in the transaction that records the result; side-effecting tools receive idempotency key `<invocation_id>:<fence>`.
- Expiry (worker host asleep, process died): the lease sweeper (every 5 s) marks the turn/job `failed` with `lease_expired`, journals `lease.expired`, emits the terminal event. No automatic re-run of a turn that executed a non-read tool; read-only turns may be re-queued once with a new fence.
- GUI restart: "running" jobs are reconciled from `GET /v2/subscribe` against skeind's lease table, not set to failed.
- skeind restart: all leases held by the previous runner instance are expired at start (new holder id), with the same handling.

## 7. Call-time enforcement and the taint rule

When the model emits a tool call, skeind pauses sampling and runs, in order (first failing step decides):

1. Parse; unknown tool or malformed JSON -> `tool_blocked` (fed back to the model as a tool error).
2. Canonicalize arguments (RFC 8785); validate against `tool_registry.arg_schema` plus the argument policy: paths `realpath`-confined to the workspace root (no symlink escape), URLs `https` only and not resolving to loopback, private (RFC 1918), CGNAT `100.64.0.0/10` (tailnet), link-local, multicast, ULA (the unique-local range) or the router/host addresses; recipients limited to known accounts.
3. Create the invocation (`invocation_id`, `proposal_hash = SHA-256(JCS{invocation_id, tool, args_canonical, turn_id, turn_hash, acting_id, requester_id, minor_id, fence})`, `expires_at = now+900`); journal `tool.proposed`.
4. Ticket still valid (signature, `exp`, `identity_rev` not revoked) and the tool is in `ticket.tools`; else `tool_blocked`.
5. Permission: `need_bits ⊆ effective_bits` -> allowed; `need_bits ⊆ agent_role_bits` but not effective -> **hold** (approver = guardian when `acting_for_minor`, else the requester); otherwise blocked. Default deny.
6. Taint: if the turn is tainted and the tool class is `fs_write, exec, send, spend` or `net` with a method other than GET, a fresh hold is required even if step 5 allowed it.
7. Caps: per minor at most 3 pending approvals and 10 per day (owner-tunable); over cap -> blocked with an explicit cooldown message, never queued.
8. Allowed -> execute in the sandbox (section 8) under the invocation lease; journal `tool.executed` with result hash, size, exit status.

Taint: a turn becomes tainted (sticky, never cleared inside the turn) when any of these enter its context: output of a `net` tool or the egress proxy, a message or file authored by another human, content of a fetched or attached document, output of another agent. Labels: `untrusted_web`, `foreign_human`, `foreign_agent`, `untrusted_file`. Taint propagates to every turn or job the tainted turn spawns and to a resumed turn. Journal `policy.taint_set` once per label per turn. Delimiting untrusted text in the prompt is hygiene only.

Auto-pause: 3 blocked or held tainted act calls in one turn, or 5 per agent in one hour -> the agent is paused (`agent.paused`), the turn is canceled, the owner (and the guardian for a minor's turn) is notified; only the agent owner or workspace owner unpauses (`agent.unpaused`). This stops a prompt-injection loop from exhausting a minor's approval cap.

## 8. Execution isolation

Tools run as the dedicated unprivileged user `skein-tool` under bubblewrap using unprivileged user namespaces (bwrap must NOT be setuid; skeind's unit has `NoNewPrivileges=yes`). No gVisor on the GPU/model host; the model host never runs tools.

Canonical invocation (argv built by skeind, never from model text):

```
bwrap --unshare-all --unshare-net --die-with-parent --new-session --clearenv \
  --uid 65534 --gid 65534 --cap-drop ALL --seccomp <fd> \
  --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
  --proc /proc --dev /dev --tmpfs /tmp \
  --ro-bind /var/lib/skeinworks/skeind/tools /tools \
  --bind <workspace_root> /work \
  --ro-bind /run/skeinworks/egress/<invocation_id>.sock /run/egress.sock \
  --chdir /work /tools/<tool> <args-file>
```

`--bind` becomes `--ro-bind` unless the tool class is `fs_write` or `exec`; the egress socket bind is present for `net` tools only. Plus a transient systemd scope per invocation: `MemoryMax=1G`, `CPUQuota=200%`, `TasksMax=64`, wall limit 120 s (exec tools 600 s), output cap 1 MiB. `--unshare-net` leaves only a down loopback; the only path out is the per-invocation UDS.

Egress proxy (inside skeind, one listener socket per net invocation, removed afterwards): HTTP forward proxy over UDS; the proxy resolves DNS itself and connects only if every resolved address passes the step-2 range checks (rechecked on redirect, max 3 redirects, each journaled); host must equal the host in the approved canonical args; ports 443 (80 only if the registry entry allows); response cap 10 MiB, 30 s; per-agent rate 30 requests/min; every request journaled as `egress.request` (method, host, path hash, status, bytes) or `egress.denied`.

Failure modes (all fail closed):

| Condition | Effect |
|---|---|
| Preflight `bwrap --unshare-user --unshare-net -- /bin/true` fails at skeind start (setuid bwrap, AppArmor userns restriction on Ubuntu 23.10+, missing bwrap) | tool execution disabled, `health.sandbox="unavailable"`, tool calls -> `tool_blocked` `sandbox_unavailable`, journal `sandbox.unavailable`; chat without tools still works |
| Egress socket missing or proxy down | net tool fails with `egress_unavailable`; no fallback path |
| Resource limit hit | tool result `error` with the limit name; turn continues |
| Sandbox escape indicator (unexpected child after exit, write outside binds detected by post-run check) | job failed, agent paused, journal `sandbox.violation` |

## 9. High-risk approval: server-side 30 s delay anchored to card open

skeind approval row (authoritative; mirrored into GUI `approvals`):

```sql
CREATE TABLE approvals (id TEXT PRIMARY KEY, invocation_id TEXT NOT NULL UNIQUE, job_id TEXT NOT NULL, turn_id TEXT NOT NULL,
  approver_id TEXT NOT NULL, minor_id TEXT, proposal_hash TEXT NOT NULL CHECK (length(proposal_hash) = 64),
  risk TEXT NOT NULL CHECK (risk IN ('low','high')), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  card_opened_at INTEGER, not_before INTEGER, challenge_hash TEXT, challenge_issued_at INTEGER,
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','canceled')), decided_at INTEGER,
  CHECK ((card_opened_at IS NULL) = (not_before IS NULL)),
  CHECK (challenge_issued_at IS NULL OR challenge_issued_at >= not_before));
-- triggers: card_opened_at, not_before, proposal_hash fixed once set; decision final.
```

Flow:
1. Hold: skeind creates the approval (`created_at`, `expires_at = created_at + 900`), emits `tool_held` and `suspended`, journals `approval.created`. The card shows exact tool, exact canonical arguments, agent identity, the minor's own words (the triggering message text, read from the GUI database by the GUI for display; skeind journals only its SHA-256), and "acting for minor".
2. Release GPU: on suspend skeind ends the llama.cpp generation, persists the turn transcript up to the tool call in its database, and releases the slot lease. No cross-class slot save.
3. Card open: the GUI calls `POST /v2/approvals/{id}/open` only when the assigned approver explicitly opens the card (not on list polling, not on creation). skeind verifies the actor is `approver_id` and sets, once, `card_opened_at = skeind clock` and `not_before = card_opened_at + 30` (high risk) or `= card_opened_at` (low risk). Re-opens return the stored values; the client never supplies a timestamp. Journal `approval.card_opened`.
4. Challenge: `POST .../challenge` before `not_before` -> 425 `too_early` with `retry_after_ms`. After: challenge = SHA-256(JCS{approval_id, proposal_hash, approver_id, nonce(32 bytes), not_before}); stored hash; single use; 120 s TTL. Journal `approval.challenge_issued`.
5. Decide: approve = WebAuthn assertion over that challenge, verified by skeind against the approver's credential (user verification required); deny needs no assertion; "deny all and pause this agent" denies every pending approval of the agent and pauses it. Journal `approval.decided`. Expiry -> `expired` = deny, journal `approval.expired`.
6. Resume: on approve, skeind re-acquires a slot of the ticket's `slot_class` (front of that class's queue), takes a new fence, re-prefills from the stored transcript, verifies the proposal hash still matches the invocation, executes the tool, appends the result, continues sampling. On deny, the model receives the tool error `denied_by_approver`. Editing the source message after approval invalidates the approval (turn_hash changes) -> `canceled`.

An approval is valid only for its `proposal_hash`; replay against another invocation, turn or job fails. The worker never sees approvals. Rate cap per guardian: 20 decisions/hour; above it every approve needs a fresh assertion with a new 30 s delay regardless of risk.

## 10. Audit hand-off

All decisions above are journaled by skeind (audit-journal-spec section 4). GUI events go through `POST /v2/audit` `{gui_audit_id, type, actor_id, subject, workspace_id, outcome, detail}` -> `{journal_id, journal_seq, entry_hash}`, recorded in GUI `audit_journal_refs`. skeind rejects GUI submissions of skeind-only types (`tool.*`, `approval.*`, `lease.*`, `ticket.*`, `journal.*`).

## 11. Error codes

| HTTP | code | Meaning |
|---|---|---|
| 400 | `bad_request` | schema violation |
| 401 | `peer_unauthenticated` | wrong `SO_PEERCRED` uid or client cert |
| 403 | `policy_denied` | guardrail refusal (reason text verbatim) |
| 403 | `assertion_invalid` | WebAuthn verification failed |
| 404 | `not_found` | |
| 409 | `stale_fence`, `identity_rev_conflict`, `already_decided` | |
| 410 | `lease_expired`, `approval_expired`, `ticket_expired` | |
| 425 | `too_early` | challenge requested before `not_before` |
| 429 | `rate_limited`, `approval_cap` | with `retry_after_ms` |
| 503 | `sandbox_unavailable`, `egress_unavailable`, `no_slot` | |

## 12. OPEN

- WebAuthn relying-party ID set (loopback name and tailnet name) must be fixed before any enrolment.
- Whether skeind runs on one host or several (affects `slot:` lease naming and mTLS pairing).
- Encryption of LAN model traffic (tailnet or TLS proxy in front of llama-server) is a prerequisite for real conversations; owned by the packaging gate.
- Approver for a held call in an adult's own turn (proposed: the requester, with assertion) versus auto-block.
