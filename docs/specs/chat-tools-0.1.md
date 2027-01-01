# HandySwarm 0.1: Chat Bot Tools Design Spec

Status: Design and proof (pre-implementation), written Dec 29, 2026.
Scope: The smallest safe, useful tool-calling loop for bots in chat for the 0.1 alpha release, aligned with existing Gate 4/5/11 specs and the `v17-approvals` passkey approval work.

---

## 1. What the Existing Specs Require

Every rule below is drawn from the specs already in this repository:

### 1.1 Authority, Policy, and Refusals
- **Default deny at call time, inside the node (`docs/specs/conversational-job-spec.md`, P1-P6, §4, §7).**
  - The node (`skein-node`) is the sole policy authority; the GUI proposes and displays, never decides.
  - `effective_bits = agent_role_bits & ceiling_bits & owner_bits & requester_bits & ~perms.HumanOnly` (`conversational-job-spec.md` §4; `backend/internal/guardrails/guardrails.go:38-60`).
  - `HumanOnly` bits (`Administrator`, `ManageRoles`, `ApproveChildRequests` in `backend/internal/perms/perms.go:41-63`) can never be held by an agent.
  - In DMs, policy is evaluated across every workspace the requester and agent share; the **most restrictive verdict wins** (`refuse > hold > allow`) (`guardrails.go:200-235`).
  - Model output is untrusted; plain Go code decides control flow and fails closed (P5). Only tool calls the node/server actually executed exist (P3).
- **Mandatory refusals (never allowed, never approvable):**
  - Unknown tool name or malformed JSON arguments (`conversational-job-spec.md` §7 step 1).
  - Path escapes outside the workspace root (absolute paths, `..`, symlink escapes) (`conversational-job-spec.md` §7 step 2; `internal/node/toolpolicy/risk.go:96-111`; `internal/node/runner/runner.go:108-120`).
  - Writes to VCS config, `.git` pointers, worktree metadata, or nested repos (`internal/node/toolpolicy/risk.go:53-56`).
  - Network access when no egress grant exists, or URLs targeting loopback, RFC 1918, CGNAT `100.64.0.0/10`, link-local, multicast, or ULA (`conversational-job-spec.md` §7 step 2).
  - Sandbox prerequisites missing or failing preflight: **fail closed** with `sandbox_unavailable`; chat without tools continues to work (`conversational-job-spec.md` §8; `docs/specs/agent-sandbox-design.md` §1, §8; `internal/node/runner/probe.go:13-78`).
  - No prompt text, token, key, argument value, or path may appear in error strings, stream events, or refusal codes (`docs/specs/gate4-turns.md` lines 11-13; `internal/node/toolpolicy/risk.go:5-6`).
  - No timers or sleeps may unlock or grant power (`docs/specs/gate4-turns.md` lines 57-58; `the risk-tiered approval design` §4.3).

### 1.2 Who May Let a Bot Use Tools, and Children's Accounts / Roles
- **Enabling tools on a bot:** Only an adult administrator or workspace owner who holds `UseTools` and `ManageRoles` (or owns the bot within their own permission ceiling) may grant `UseTools` or turn tools on for a bot (`guardrails.go:95-115`). Nobody can grant a permission bit they do not hold.
- **Directing a bot in chat:** Only humans direct agents. Talking to someone else's bot requires `DirectAgents`; explicit background jobs also require `QueueJobs` (`guardrails.go:195-210`).
- **Minors (`IsMinor == true`):**
  - Approvals for a minor, or an agent acting for a minor, route **exclusively** to that minor's registered adult guardian (`guardrails.go:158-190`, `RouteApproval`). If no guardian is on file, the request is blocked.
  - Per-minor approval caps: at most **3 pending approvals** and **10 approvals per day** (owner-tunable); over cap is blocked with an explicit cooldown message, never queued (`conversational-job-spec.md` §7 step 7).
  - Minors and chat-only accounts (`backend/internal/server/chatonly.go`) can never launch unsandboxed agents or toggle tool capabilities (`docs/specs/agent-sandbox-design.md` §1, §9).
- **Approval cards and standing grants (`docs/specs/approvals-review-spec.md` §1-§2; `the risk-tiered approval design` §4.2-§4.3):**
  - Every grant (`once`, `time`, `always`, `modified`, `direction`) is a passkey-signed authority-log entry verified on the signing origin.
  - Interpreters, wrappers, and build tools (`sh`, `bash`, `python`, `node`, `go`, `npm`, `make`, `xargs`, `env`, etc. - `toolpolicy/risk.go:70-75`) are always `high` risk and can never be matched by `time` or `always` grants.
  - "Approve this direction" grants carry a user-defined scope (default: current task; optional: project or standing until revoked), never cover a hard gate, and are voided by taint.
  - Rate cap per guardian/approver: 20 decisions/hour before additional friction (`conversational-job-spec.md` §9).

### 1.3 Data Labels, Tainted Content, and Auto-Pause
- **Taint sources (`conversational-job-spec.md` §7; `internal/node/toolpolicy/taint.go:15-50`):**
  - Tainting sources: `fetched` / `untrusted_web`, `network_result`, `outside_file` / `untrusted_file`, `other_agent` / `foreign_agent`, `tainted_turn_result`, and `foreign_human` (a message or file authored by a different human than the turn's requester). Unknown source kinds taint by default.
  - Non-tainting sources: the requester's own human message and trusted `own_workspace_file`.
  - Taint is **sticky** within a turn and propagates to spawned/resumed turns; it can never be cleared by model text or an agent id.
- **Effect of taint:** In a tainted context, any `fs_write`, `exec`, `send`, `spend`, or non-GET `net` call **requires a fresh passkey approval card**, even if role bits or a standing grant would otherwise allow it. Taint voids active `time`, `modified`, and `direction` grants and suspends `always` grants (`approvals-review-spec.md` §2.1; `approval-fatigue.md` §4.2-§4.3).
- **Auto-pause (`conversational-job-spec.md` §7):** 3 blocked or held tainted action calls in one turn, or 5 per agent in one hour, immediately pauses the agent (`agent.paused`), cancels the turn, and notifies the owner (and guardian for a minor's turn). Only the agent owner or workspace owner can unpause (`agent.unpaused`).

### 1.4 Audit Entries
- Every tool lifecycle step must be recorded in the audit log / journal (`docs/specs/audit-journal-spec.md` §3-§4; `conversational-job-spec.md` §7, §10):
  - `tool.proposed` (invocation id, tool name, canonical arg hash - never raw secret/prompt)
  - `tool.held` / `approval.requested` / `approval.decided` (approver, outcome, grant kind)
  - `tool.executed` (result hash, byte size, exit status, duration)
  - `tool.blocked` (fixed refusal reason code)
  - `policy.taint_set` (once per label per turn)
  - `agent.paused` / `agent.unpaused`
  - `sandbox.unavailable` (when preflight fails)
  - Every minor's DM job is audited in every shared workspace so guardians can review it (`backend/internal/server/jobs.go:130-143`).

### 1.5 Dependency & Licensing Rule
- Per `docs/roadmap.md`, no new third-party dependencies are required for 0.1 chat tools. Everything needed (Go standard library `os.Root`, `encoding/json`, `os/exec`, `net/http`, and existing packages) is already in the repository.

---

## 2. What Already Exists vs. What Works Today

Verified by code inspection and running `go test -count=1` on `internal/node/toolpolicy`, `internal/node/runner`, `internal/node/dockproc`, `internal/guardrails`, and `internal/perms` (all 5 packages pass on Linux) plus a live `bwrap 0.9.0` check.

### 2.1 Chat Turn Code That Currently Drops or Refuses Tools
HandySwarm currently has two turn paths, and both block or drop model tool calls:
1. **GUI chat / bot reply path (active in Chat UI):**
   - `backend/internal/server/jobs.go:70-150, 209-375`: Dispatches every room mention, DM, and `POST /api/jobs` through `workers.Plan` -> `guardrails.CheckAgentJob` -> `s.adapter.Dispatch`. **Already supports** persisting and streaming `workers.EvToolStart` (line 326) and `workers.EvToolEnd` (line 339) into `Message.ToolCalls` and `Job.ToolCalls`, and rejects unplanned tool names as rogue.
   - `backend/internal/workers/llm.go:148-156, 392`: Builds `llmChatRequest` with only `Model`, `Messages`, and `Stream` (no `tools` field) and reads the SSE stream via `engines.ReadChatStream`.
   - `backend/internal/node/engines/client.go:275-362`: `streamCompletionChunk` only decodes `Delta.Content`, `Message.Content`, and `Text`. Any `delta.tool_calls`, `message.tool_calls`, or `finish_reason` returned by the model server is silently discarded.
2. **Node turn path (`/v1/turn/*`):**
   - `backend/internal/node/runtime/turn.go:55-76`: `Runner.StartJob` explicitly rejects any non-empty `job.Tools` with `ErrToolsNotAllowed`.
   - `backend/cmd/skein-node/turnroute.go:217-237`: `openAIChatRequest` omits `tools`; `openAIChatResponse` reads only `Choices[].Message.Content`.
   - `backend/internal/node/gateway/client.go:67-115`: Posts to `llama-server`'s legacy `/completion` raw-prompt endpoint rather than `/v1/chat/completions`.
   - `backend/internal/node/gateway/args.go:10-50`: `ServerArgs` does not pass `--jinja`, which `llama-server` requires to enable OpenAI tool-call parsing and lazy GBNF grammar enforcement.

### 2.2 Existing Policy, Approval, Sandbox, and UI Building Blocks
| Component | Location | Status on Linux | Status on Windows |
|---|---|---|---|
| Risk classifier, argv canonicalizer, taint engine, grant matcher | `backend/internal/node/toolpolicy/{risk,argv,taint,intercept,builtin,pin,proposal,task,vcs}.go` | Works, unit tests pass | Pure Go, works |
| Tool-check & proposal routes | `backend/cmd/skein-node/{toolwire,agentwire,toolproposals,turncard}.go` (`/v1/tool/check`, `/v1/tool/agent/check`, `/v1/tool/proposals{,/deny}`, `EventCard`) | Works | Works |
| Passkey approval & grant routes + local owner passkey enrollment | `backend/cmd/skein-node/{toolgrantwire,toolgrants,local_enroll,local_passkey}.go`, `backend/internal/server/{tool_grant_relay,local_enroll_relay}.go` (completed on `v17-approvals` commits `e9f6737`..`2fa3bad`) | Works (with `v17-approvals`) | Works (with `v17-approvals`) |
| Tool runner & `bwrap` argv builder + Linux probe | `backend/internal/node/runner/{runner,sandbox,probe}.go` | Code exists & tests pass; **not wired** to any route or turn loop | `bwrap` / Linux procfs probe not available (fails closed) |
| Dock sandbox supervisor | `backend/internal/node/dockproc/{sandbox_bwrap,sandbox_supervisor,sandbox_supervisor_other}.go` | Real `bwrap` launch works (verified `bubblewrap 0.9.0` without sudo) | Refuses sandboxed mode honestly (`VerifiedNotPlatform`) |
| Per-task egress proxy | `backend/internal/node/egressproxy/`, `internal/node/egress/urlgrant.go` | Exists for Agent Dock lookups | Exists (loopback HTTP proxy) |
| Workspace permissions & guardrails | `backend/internal/perms/perms.go`, `backend/internal/guardrails/guardrails.go`, `backend/internal/server/chatonly.go` | Works, unit tests pass | Works |
| Per-bot metadata | `backend/internal/server/botprofiles.go` (`BotProfileMeta`) | Exists; has no `ToolsEnabled` field yet | Same |
| Chat tool & approval UI | `frontend/src/components/{ToolCallCard,ToolApprovalCard,ChatView,BotSettingsModal}.tsx`, `frontend/src/pages/{ApprovalsPage,SwarmControlPage,PermissionsOverviewPage}.tsx` | `ToolCallCard` renders `running`/`ok`/`error`/`blocked`; `ChatView` already renders `ToolApprovalCard` | Same |

---

## 3. Gaps Between Specs and Code (In Priority Order)

1. **Model tool-call wire support:** `engines/client.go` drops `tool_calls` and `finish_reason`; `workers/llm.go` never sends `tools` or `role: "tool"` messages; `gateway/args.go` omits `--jinja`.
2. **Concrete built-in tools & bot workspace root:** `toolpolicy/builtin.go` defines policy schemas for CLI read tools, but there is no workspace directory manager or cross-platform Go implementation of `read_file`, `list_dir`, `search_files`, `write_file`.
3. **Wired sandboxed command executor:** `internal/node/runner` is a tested skeleton not connected to chat turns, output caps, wall timeouts, or process-group cancellation.
4. **Multi-round turn loop with live approval suspend/resume:** `workers/llm.go` runs a single completion stream and exits. There is no loop that pauses on `tool_calls`, checks `toolpolicy` + taint + minor caps + auto-pause, emits a proposal and suspends for a passkey-signed decision from `v17-approvals`, runs the approved tool, and feeds the result back to the model.
5. **Per-bot tool toggle & workspace settings:** `BotProfileMeta` and `BotSettingsModal.tsx` have no user-facing "Allow workspace tools" switch or platform capability badge.
6. **Chat UI states for waiting/denied & child view:** `ToolCallCard.tsx` lacks `waiting` (awaiting approval) and `denied` visual states; children need a clear "Waiting for your guardian to approve" state without an Approve button.
7. **Unified node-vs-server turn path (post-0.1 cleanup):** `server/jobs.go` currently uses `workers/llm.go` directly while `skein-node/turnservice.go` serves `/v1/turn/*`. For 0.1, tool policy checks and proposals must still go through `skein-node` (`/v1/tool/check`, `/v1/tool-grant/*`) so the node remains the single signing and policy authority (P1).

---

## 4. Model Tool-Calling Proof (llama.cpp & OpenRouter)

### 4.1 Empirical Test on `llama-server` with `qwen2.5-1.5b-instruct-q4_k_m.gguf`
Tested on an isolated temporary `llama-server` instance (`--jinja`, `-ngl 0`, `-c 4096`, `temperature: 0`) against `/v1/chat/completions`:

1. **Non-streaming single call (`stream: false`):** Returned `finish_reason: "tool_calls"` and `message.tool_calls: [{"id": "<opaque-id>", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\": \"notes.txt\"}"}}]`.
2. **Streaming single call (`stream: true`):** Returned 11 SSE chunks:
   - Chunk 1: `delta: {"role": "assistant", "content": null}`
   - Chunk 2: `delta.tool_calls: [{"index": 0, "id": "...", "type": "function", "function": {"name": "read_file", "arguments": "{"}}]`
   - Chunks 3..9: `delta.tool_calls: [{"index": 0, "function": {"arguments": "<fragment>"}}]`
   - Chunk 10: `finish_reason: "tool_calls", delta: {}`
   - Chunk 11: `data: [DONE]`
   - Under `--jinja`, `llama-server` automatically activates a lazy GBNF grammar (`grammar_lazy: true`) triggered by `<tool_call>` that constrains JSON arguments to the declared parameter schema.
3. **Multiple calls in one turn:** Returned `finish_reason: "tool_calls"` with 2 entries in `tool_calls` (`list_dir` and `read_file`), each with its own `id`.
4. **Multi-round (`role: "tool"` result fed back):** Accepted `{"role": "tool", "tool_call_id": "<id>", "name": "read_file", "content": "..."}` and returned `finish_reason: "stop"`. Note: the 1.5B triage model struggled with synthesis quality after receiving file content, confirming that while the wire protocol works on 1.5B, reliable real-world tool use requires 7B+ tool-trained models (e.g. Qwen2.5/Qwen3 7B+, Llama 3.1+ 8B+, Mistral/Hermes tool models).
5. **Blocked / error tool result recovery:** Given `"ERROR: blocked (path outside workspace root)"` as the `role: "tool"` content, the model stopped calling tools (`finish_reason: "stop"`) and explained the refusal cleanly.

### 4.2 Parser & Provider Requirements
- **Stream assembly:** Accumulate `delta.tool_calls` in a map keyed by `index`: set `id` and `function.name` when non-empty, concatenate `function.arguments` strings, and capture `finish_reason`. Synthesize a deterministic fallback `id` (`call_<round>_<index>`) if a server omits `id`.
- **Malformed calls:** If `function.arguments` is invalid JSON, missing required fields, or names an unknown tool, do **not** crash the turn: return a structured `role: "tool"` error (`"ERROR: invalid_arguments"` or `"ERROR: unknown_tool"`), count it against the round cap, and let the model recover or stop.
- **Raw text pseudo-calls:** Some older GGUFs or servers launched without `--jinja` print `<tool_call>...</tool_call>` as plain `delta.content`. HandySwarm must **never** regex-parse or execute tool calls out of plain text content (P5).
- **`--jinja` flag:** Add `--jinja` to `gateway.ServerArgs` (and any managed `llama-server` launcher). When talking to an external/user-started `llama-server` or Ollama/LM Studio server that rejects `tools` with HTTP 400/422, degrade cleanly to text-only chat and show a one-line notice ("This model server does not support tool calling").
- **OpenRouter (`internal/node/engines/openrouter.go`):** Uses the same OpenAI `/v1/chat/completions` `tools` / `tool_calls` / `role: "tool"` contract. Because `ApplyOpenRouterProvider` injects `"provider": {...}` into the top-level JSON object, it preserves `tools` and `tool_choice: "auto"` automatically. If a routed OpenRouter provider returns HTTP 400/404 for unsupported tool use, fail over cleanly to text-only mode with a clear notice (respecting `AllowFallbacks: false` when strict ZDR routing is configured).

---

## 5. Smallest Useful & Safe 0.1 Design

### 5.1 Workspace Layout
- Every tool-enabled bot gets its own private directory: `<node-state>/bot-workspaces/<bot_id>/` (created with mode `0700`, refusing symlinks on creation).
- All file paths passed to tools are relative to that directory and opened exclusively through Go's `os.OpenRoot` (kernel-enforced confinement on Linux and Windows, preventing `..` and symlink escape).
- Bots cannot see the host home directory, other bots' workspaces, `/run`, HandySwarm's database, or credentials.

### 5.2 Tool Catalogue for 0.1

| Tool | Inputs | Implementation | Risk Class | Default Behavior (Bot Tools ON + `UseTools`) | Tainted Context Behavior |
|---|---|---|---|---|---|
| `read_file` | `path` (rel), optional `offset_line`, `max_lines` | Built-in Go (`os.Root`), 64 KiB cap | `low` (read) | Auto-allow | Auto-allow (read-only inside own workspace) |
| `list_dir` | `path` (rel, default `"."`), optional `max_entries` (cap 200) | Built-in Go (`os.Root`) | `low` (read) | Auto-allow | Auto-allow |
| `search_files` | `query` (literal), optional `path` (rel), `max_matches` (cap 50) | Built-in Go (`os.Root`), 64 KiB cap | `low` (read) | Auto-allow | Auto-allow |
| `write_file` | `path` (rel), `content` (UTF-8, cap 256 KiB), `mode` (`overwrite` \| `append`) | Built-in Go (`os.Root`); refuses VCS metadata (`.git/`) | `medium` / `high` | **Approval card** on first write (card offers "Approve this direction" for the current task's workspace) | **Fresh passkey approval card required** every time |
| `run_command` *(Linux, and Windows once its sandbox is ready)* | `argv` (string array, never a shell string), optional `cwd` (rel) | `bwrap` via `internal/node/runner` (`--unshare-all`, `--unshare-net`, `--clearenv`, `/work` bind, 60 s wall, 256 KiB output cap) | `medium` (allowlisted read-only) or `high` (all others) | Allowlisted read-only tools (`toolpolicy.BuiltinTools()`) + pinned read-only `git` in clean untainted workspace: auto-allow. **All other commands & interpreters: passkey approval card** (once or modified; never `always` for interpreters) | **Fresh passkey approval card required**; auto-pause on 3 blocked/held |

### 5.3 Always Refused in 0.1
- Any tool call when the bot's "Allow workspace tools" toggle is OFF (the default for all bots).
- Any tool call when the bot's effective permissions lack `UseTools` (or the requester lacks permission to direct the bot).
- Any path outside `<bot_workspace>` or targeting `.git/` config/hooks/worktree pointers.
- Any network access or `web_fetch` (no egress socket bound in 0.1; `--unshare-net` always on).
- Any shell wrapper invocation (`sh -c`, `bash -c`, `cmd /c`, `powershell`) without explicit per-call passkey approval (on Windows too, once the Windows sandbox reports commands available).
- Any `run_command` when `runner.Probe` reports a blocker (`bwrap` missing, userns disabled, AppArmor restriction, no Landlock) - fails closed with `sandbox_unavailable`.
- Any action exceeding minor caps (3 pending / 10 per day) or hitting auto-pause (3 tainted blocked/held in one turn or 5/hr per agent).

---

## 6. Turn Loop, Limits, and Edge Cases

### 6.1 State Machine
`queued -> running -> (tool_checking -> [awaiting_approval ->] tool_running -> running)* -> done | failed | canceled`

1. **Dispatch:** `server/jobs.go` checks `guardrails.CheckAgentJob` and bot `ToolsEnabled`. If tools are enabled and permitted, the turn enters the tool loop with the 0.1 tool definitions attached to `/v1/chat/completions`.
2. **Model stream:** Stream `delta.content` live to the chat message while accumulating `delta.tool_calls`. If `finish_reason != "tool_calls"` (or no tool calls accumulated), finish the turn (`done`).
3. **Call-time check (per tool call, sequentially within a round):**
   - Parse & validate JSON arguments against schema; on failure, return `role: "tool"` error and record `tool.blocked`.
   - Call node policy check (`/v1/tool/check` / `toolpolicy.Decide`) with current turn taint state, workspace state, requester, minor/guardian info, and active standing grants.
   - Audit `tool.proposed`.
   - **If `refuse`:** emit `EvToolEnd` (`blocked`), audit `tool.blocked`, increment tainted-block counter (triggering auto-pause at 3), return short error string to model.
   - **If `card` (hold):** check minor caps; store proposal via `toolproposals`; emit `EvToolWaiting` (new event) and `EventCard` on the stream; transition job status to `awaiting_approval`; block on an in-memory per-proposal decision channel (signaled by `/v1/tool-grant/decide` or `/v1/tool/proposals/deny` or cancel - **no polling loop, no sleep**).
     - On **passkey-signed approve** (verified via `v17-approvals`): verify grant matches `proposal_hash`, resume job to `running`, proceed to execute.
     - On **deny** or **proposal expiry (15 min)**: emit `EvToolEnd` (`denied`), return `"ERROR: denied by user"` to model so it can respond cleanly.
   - **If `allow`:** proceed directly to execute.
4. **Execute:** Emit `EvToolStart` (`running`), run Go `os.Root` primitive or `bwrap` command under invocation timeout and output cap, audit `tool.executed` (hash, size, exit code, duration), emit `EvToolEnd` (`ok` or `error`, 500-char UI preview).
5. **Feed back to model:** Append assistant message (with `tool_calls`) and `role: "tool"` result (capped at 64 KiB, tagged with source taint if applicable) to the turn's message list, increment round counter, and call the model again.

### 6.2 Hard Limits
- **Max tool rounds per turn:** 6 (on round 6, omit `tools` on the final model call so the bot must produce a plain answer).
- **Max tool calls per round:** 4 (excess calls in one model response are returned as `ERROR: too_many_calls_in_round`).
- **Per-tool wall timeout:** 10 s for built-in file tools; 60 s for `run_command`.
- **Total active turn wall cap:** 10 min (time spent suspended in `awaiting_approval` is bounded separately by the 15 min proposal TTL).
- **Output caps:** 64 KiB per tool result fed back to the model (truncated with `...[truncated N bytes]`); 128 KiB total tool-result budget per turn; 500 chars shown in chat card preview.

### 6.3 Edge Cases
- **Cancel:** Requester, agent owner, or workspace owner clicks Cancel -> cancels job context -> aborts active model HTTP stream, sends `SIGTERM` then `SIGKILL` after 2 s to the `bwrap` process group, marks any pending proposal canceled, emits `canceled`. Late results are discarded via lease fence.
- **Browser reload:** Reloading ChatView fetches persisted messages (with `ToolCalls` including `waiting`/`running`/`ok`/`denied`) and re-queries `POST /api/tool-proposals` so any open `ToolApprovalCard` reappears immediately.
- **Server / node restart mid-tool:** On startup, any job left in `running` or `awaiting_approval` is marked `interrupted` (existing behavior in `jobs.go`), stale leases expire, and `bwrap` children die automatically via `--die-with-parent`. Non-read turns are never auto-restarted (`conversational-job-spec.md` §6).
- **Two people in one chat room:** Turns for the same conversation/bot are serialized by the conversation lease fence so two turns cannot interleave writes to the same bot workspace. When person A triggers a bot in a room that contains recent messages from person B, person B's messages mark the turn tainted (`foreign_human`), preventing injected text from person B from auto-running writes or commands. Any approval card routes strictly to person A (or person A's guardian if person A is a minor), never to person B.

---

## 7. Prompt Injection Defense

1. **Deterministic taint tracking:** Any turn whose thread history or tool output includes a message from another human (`foreign_human`), another bot (`foreign_agent`), an uploaded/attached file (`untrusted_file`), or fetched content (`untrusted_web`) is marked tainted for the remainder of the turn.
2. **Taint forces human sign-off:** In a tainted turn, `write_file` and `run_command` can never auto-run and can never match standing `time`, `modified`, `direction`, or `always` grants. Every such call stops at a passkey-signed `ToolApprovalCard`.
3. **Exact execution preview on the card:** `ToolApprovalCard` displays the **exact canonicalized** tool name, literal path or `argv` array (built from the validated JSON args, never from model prose), workspace root, taint warning badge, and highlights any argument that did not appear in the initiating human's message (`argMarksFor`). For `write_file`, the card shows the exact byte size and a plain-text preview/diff of the bytes to be written.
4. **Auto-pause circuit breaker:** 3 blocked or held tainted calls in one turn (or 5/hour for the bot) pauses the bot, cancels the turn, and notifies the owner/guardian.
5. **No hidden execution paths:** Plain text `<tool_call>` strings in model replies are never executed; `argv` is never passed through a shell; `os.Root` prevents path traversal even if the model crafts `../../` or symlinks.

---

## 8. What People See in Chat and Settings

- **In chat (`ToolCallCard.tsx` + `ToolApprovalCard.tsx`):**
  - `running`: spinner + tool name + short target (e.g. `read_file notes.txt`) + "Running..."
  - `waiting`: amber badge + "Waiting for approval" + inline `ToolApprovalCard` for the authorized approver
  - `denied`: muted slash icon + "Denied"
  - `blocked`: warning icon + fixed plain-English reason (e.g. "Blocked: outside this bot's workspace")
  - `failed` / `error`: red icon + short error message
  - `ok`: green check + duration + short preview (e.g. "Read 42 lines" / "Wrote notes.txt (1.2 KB)")
- **Turning tools on for a bot (`BotSettingsModal.tsx`):**
  - Off by default for every bot.
  - Visible/editable only to adult admins or the bot's adult owner (when they hold `UseTools`).
  - Toggle: **"Allow workspace tools"** with a clear subtitle showing the bot's private workspace and honest platform badge:
    - Linux (when `bwrap` probe passes): *"Can read/write its own workspace folder and run sandboxed commands (high-risk actions ask for your passkey)."*
    - Linux (when `bwrap` probe fails): *"Can read/write its own workspace folder. Sandboxed commands unavailable on this computer."*
    - Windows (when the Windows sandbox probe passes): the same wording as Linux sandboxed commands.
    - Windows (when the Windows sandbox probe fails) / macOS: *"Can read/write its own workspace folder. Command execution is not available on this operating system yet."*
- **What children and ordinary members see:**
  - **Children (`IsMinor`):** Cannot open or change bot tool settings. Can chat with a tool-enabled bot if allowed in the room/DM. When the bot needs approval for an action, the child sees a calm status card: *"Waiting for your guardian to approve this action"* (no Approve button, no passkey prompt). Only the child's guardian receives the `ToolApprovalCard`.
  - **Ordinary adult members:** Cannot toggle tools on bots they don't own/administer. Can see tool activity cards in rooms they can view, and can approve `ToolApprovalCard`s for their own turns (within their own permission ceiling).

---

## 9. Platform Isolation: Honest Matrix

| Capability | Linux (0.1) | Windows (0.1) | macOS (0.1 - untested) |
|---|---|---|---|
| Built-in file tools (`read_file`, `list_dir`, `search_files`, `write_file`) | **Supported.** Kernel-enforced `os.OpenRoot` confinement to `<state>/bot-workspaces/<bot_id>/`, mode `0700`, no symlinks, no shell. | **Supported.** Same Go `os.OpenRoot` confinement to `<state>\bot-workspaces\<bot_id>\`, no shell. | **Supported in code (untested).** Same Go `os.OpenRoot` confinement. |
| `run_command` (arbitrary/allowlisted CLI binaries) | **Supported (sandboxed).** `bwrap --unshare-all --unshare-net --die-with-parent --new-session --clearenv`, read-only system binds, `/work` bind, `runner.Probe` fail-closed preflight, timeout + output cap. | **Supported (sandboxed) once the Windows AppContainer + Job Object sandbox (`winsandbox`) passes its probe; otherwise refused (unavailable).** The owner decided on Dec 29, 2026 that the first release waits for Windows commands. The turn loop asks the executor what it supports and never refuses by operating system name. The UI states plainly when commands are unavailable - never a false "Sandboxed" badge. | **Refused (unavailable).** Ships untested; no verified macOS sandbox in 0.1. |
| Network access from tools | **Blocked** (`--unshare-net`, no egress socket in 0.1). | **Blocked** (file tools make no network calls). | **Blocked**. |

---

## 10. Build Slices (In Order, ~40 Minutes Each)

| Slice | Scope & Files | Tests | Parallelism |
|---|---|---|---|
| **S1: Model tool-call wire & `--jinja`** | Extend `backend/internal/node/engines/client.go` (`ReadChatStream` -> structured text + `tool_calls` + `finish_reason` callback, non-streaming parity, OpenRouter HTTP 400 fallback); add `--jinja` to `backend/internal/node/gateway/args.go`. | Go unit tests for streaming partial `delta.tool_calls`, multi-call, malformed JSON, non-streaming JSON, OpenRouter fallback, plus live test against `qwen2.5-1.5b` on a temporary `llama-server`. | **Parallel with S2 & S3** (disjoint files). |
| **S2: Bot workspace & 4 Go file tools** | New package `backend/internal/node/chattools/`: workspace manager (`0700`, `os.OpenRoot`) + `read_file`, `list_dir`, `search_files`, `write_file` with size/line caps and VCS-path refusal. | Go unit tests covering normal read/write/list/search, `..` escape, symlink escape, `.git/config` refusal, size caps, and Windows-safe path handling. | **Parallel with S1 & S3** (new package). |
| **S3: Linux `bwrap` command executor** | Wire `internal/node/runner` (`BuildArgv` + `Probe`) into `backend/internal/node/chattools/exec_linux.go` (with wall timeout, 256 KiB output cap, process-group kill) and `exec_other.go` (returns `sandbox_unavailable` on Windows/macOS). | Go unit tests + real `bwrap` integration test on Linux verifying `--unshare-net`, read-only vs writable `/work`, timeout kill, and fail-closed probe. | **Parallel with S1 & S2** (own files in `chattools/`). |
| **S4: Turn loop, policy, taint & `v17-approvals` bridge** | Merge/rebase onto `v17-approvals`. Wire multi-round tool loop in `backend/internal/workers/llm.go` + `backend/internal/server/jobs.go`: `toolpolicy` check, taint tracking (`foreign_human`, `foreign_agent`, `untrusted_file`), minor caps, auto-pause, proposal suspend/resume via `/v1/tool/check` & `/v1/tool-grant/decide`, `BotProfileMeta.ToolsEnabled`, audit entries. | Go end-to-end tests: auto-allow read, passkey-approved write, denied call, tainted write forced to card, minor routed to guardian only, cancel mid-tool, auto-pause at 3 tainted holds. | **Depends on S1, S2, S3, and `v17-approvals`.** |
| **S5: Chat & Settings UI + real-browser E2E** | Add `waiting`/`denied` states to `frontend/src/components/ToolCallCard.tsx`, child-safe waiting card, `ToolsEnabled` toggle + honest platform badge in `BotSettingsModal.tsx`, reload proposal re-fetch in `ChatView.tsx`, 6-language strings in `locale*.ts`. | Frontend unit tests + hidden single-tab `go-rod/rod` real-browser walk: toggle tools on, chat `read_file`, trigger `write_file` -> approve with passkey -> verify file written, deny path, reload mid-approval. | UI scaffold can run **in parallel with S4**; final E2E runs after S4. |

---

## 11. Decisions for the Owner (Minimal List)

Almost everything is settled by the existing specs and the alignment principle (a bot does what the person operating it says, and not what anyone else says). Only three product choices need confirmation before S4/S5 land:

1. **First `write_file` in an untainted, private bot workspace:**
   - **Recommendation:** Require a passkey approval card on the first write (offering "Approve this direction" for the rest of the current task's workspace), rather than auto-allowing writes silently. Safe by default, one click for a multi-file task, and still forces a fresh card if taint enters.
2. **Windows `run_command` in 0.1:**
   - **Decided by the owner (Dec 29, 2026):** The first release waits for Windows commands. `run_command` ships on Windows in 0.1 through the AppContainer + Job Object sandbox, and stays refused (fail closed, `sandbox_unavailable`) on any Windows computer where that sandbox probe fails.
3. **Read-only `web_fetch` via existing `egressproxy`:**
   - **Recommendation:** Defer to 0.1.1 so 0.1 chat tools ship strictly local/offline-by-default with zero network surface. (If you want read-only allowlisted web lookups in 0.1 itself, it adds one extra ~40-minute slice wiring the existing `egressproxy` behind `WebAccess` + per-task domain approval.)

## 12. Server Shapes for the Screens (S6 integration)

One version is kept: the shapes the screens on `v17-tools-ui` already use.

- `GET /api/tools/capabilities` returns `{workspace_files, commands_available, commands_reason?, commands_detail?, blockers[]}`. `commands_reason` is `resource_limits_unavailable` when `no_prlimit` is a blocker, otherwise the executor's reason (for example `sandbox_unavailable`). Commands availability comes from the platform runner, including the Windows sandbox probe.
- Bot agent info (READY and `USER_UPDATE`) carries `tools_enabled` (default false), `paused`, `paused_reason`, `tools_unsupported`.
- `PATCH /api/agents/{id}` accepts `tools_enabled`. Changing it needs an adult administrator, workspace owner, or the bot's adult owner holding UseTools; anyone else gets 403.
- `POST /api/agents/{id}/unpause` uses the same check and sends `USER_UPDATE`.
- `GET`/`PUT /api/agents/{id}/tools` also exist and return the same switch plus capabilities; the screens do not need them.
- Tool calls on messages and jobs carry `status` (`running`, `waiting`, `approved`, `denied`, `expired`, `failed`, `cancelled`, `finished`, `blocked`), `summary`, `detail`, `is_binary`, `binary_bytes`, `truncated`, `requester_id`, `requester_name`, `agent_id`, `for_minor`, `guardian_id`, `action_preview`, `job_id`, `outside_influence`.
- `POST /api/jobs/{id}/cancel` moves open (`running` or `waiting`) calls to `cancelled`, reported through `JOB_UPDATE` and `MESSAGE_UPDATE`.
- Messages carry `tools_unsupported` when the model answered as plain chat.
- Event `CHAT_TOOL_TURN` `{job_id, channel_id, message_id, bot_id, calls[], paused, tools_unsupported, notice}` is sent when a tool turn ends.

For the approval card (after the approvals work lands): `requester_name`, `action_preview` (plain description of the write or command), `for_minor` with `guardian_id` (children get no approve buttons), and `outside_influence` (note when outside text influenced the request).

Until the approvals work is merged, every write and command proposal is refused by the server, so nothing is written or run.
