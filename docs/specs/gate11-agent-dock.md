# Gate 11 Universal Agent Dock spec: Hermes, OpenClaw and others (DRAFT for review)

Draft, Dec 16 2026, about 5:00 PM MST. Design only. Nothing in this gate is queued or implemented by this draft. Status: proposal for review. Nothing here is an owner ruling unless it cites one.

Sources: agent docking spec draft (\`agent-docking-spec-draft.md\`), \`decisions.md\` D1–D141 (in particular D1 privacy, D121, D123, D135, D140, D141), upstream repositories checked Dec 16 2026 about 10:20 AM MST, Gate 9 spec draft, \`docs/specs/gate4-turns.md\` (style).

The product name is read from \`brand.ProductName\`. This document uses the working name.

Owner decisions this draft follows (D140, Dec 16 2026, and Dec 14 2026):
- Dec 14, 6:48 AM: no built-in agent; users pick OpenClaw, Hermes or a custom agent, which docks under SkeinWorks control (identity, permissions, tool gating, approvals). 6:49 AM: docked agents run headless.
- 10:17 AM: users can use every feature of Hermes or OpenClaw from SkeinWorks, with the coordinator as the one place.
- 10:18 AM: docking somewhat universal: one Universal Agent Dock contract; Hermes and OpenClaw are the first reference adapters and the baseline recommended, preinstalled-ready adapters; others opt-in. Fork-tolerant: detect capabilities through the manifest and protocol, not a hard-coded version; forks reuse the OpenClaw adapter when compatible.
- 10:19–10:21 AM: everything inside SkeinWorks; native UIs off by default; the native UI opens embedded in a SkeinWorks panel, never a separate OS window.
- 10:22 AM: do not rebuild agent options in the SkeinWorks UI. Dock with thin adapters: the swarm is the agent's model provider (OpenAI-compatible), tools and actions go through SkeinWorks permissions (MCP gateway or policy proxy), and the coordinator chats and hands off tasks over the agent's existing API, gateway or A2A. Settings and full features use the embedded native UI. No generated settings screens and no 100% parity checklist. Users lose nothing, because everything the agent can do stays reachable through its embedded native UI.
- 10:23 AM: agents update themselves and keep their own skill and tool stores; upstream maintains those. SkeinWorks is an easy integration portal.

## 1. Goals

1. Dock Hermes, OpenClaw, their compatible forks and custom agents through one contract.
2. Everyday use happens in the SkeinWorks coordinator: chat and task hand-off.
3. Every tool call, outbound message, scheduled action, file write, web action and spend by a docked agent passes SkeinWorks permissions, including tools installed from the agent's own store.
4. Model calls go through the routing core and its cloud limits.
5. Full access to the agent's features through its own UI, embedded in a panel, off by default.
6. Detect dock breakage after an agent self-update; flag it; one-click rollback or pin.

## 2. Scope and non-goals

SkeinWorks side: install or detect and connect; wire the swarm as model provider; gate tools and actions; coordinator chat and hand-off; post-update health and version check with rollback or pin; embedded native UI.

Non-goals: no rebuilding agent settings or screens; no mirroring the agents' stores; no maintaining their features; no delivering their updates through the SkeinWorks updater; no SkeinWorks-built general agent.

## 3. Top-level requirements

- **R1.** Everyday use is in the coordinator. No separate OS window of a docked agent ever opens.
- **R2.** Native UI off by default, per agent. "Open native interface" shows the agent's own web UI in an embedded web view, or its TUI in an embedded terminal, inside a SkeinWorks panel.
- **R3.** Docked agents run as headless background services.
- **R4.** One Universal Agent Dock contract; Hermes and OpenClaw are reference adapters, not special cases; others opt-in.
- **R5.** Capability detection by manifest and protocol; compatible forks reuse a reference adapter.
- **R6.** SkeinWorks permissions apply no matter what the agent or its native UI is set to. Sensitive actions need signed approvals. A clock may only remove power.
- **R7.** Thin adapters.
- **R8.** Upstream owns its updates and stores.

## 4. Upstream inventory (Dec 16 2026)

| | Hermes Agent | OpenClaw |
|---|---|---|
| Licence | MIT | MIT |
| Version seen | latest tag v2026.9.24; main head Dec 16 2026 | package and latest tag 2026.12.13 |
| Chat / control | gateway JSON-RPC over WebSocket or stdio; OpenAI-compatible API server; ACP over stdio; A2A 1.0 plugin | Gateway WebSocket protocol; OpenAI-compatible and OpenResponses endpoints (off by default); A2A 1.0 channel plugin; ACP; documented embedding as a supervised child process |
| Model provider | custom OpenAI-compatible endpoints | custom OpenAI-compatible servers |
| Tool gating | \`pre_tool_call\` hook can block or fail closed; MCP client | \`before_tool_call\` hook can block or request approval; \`message_sending\` can cancel sends; MCP client |
| Native UIs | TUI, Desktop app, gateway web app | Control UI, TUI, CLI, companion apps |
| Messaging | many platforms | 20+ channels |

## 5. Design

### 5.1 Contract

- **Models:** routing core serves an OpenAI-compatible endpoint on loopback or a local socket with a per-agent token. The adapter points the agent's provider config at it.
- **Tools:** SkeinWorks MCP gateway for tools called over MCP; blocking pre-tool hook to the SkeinWorks policy proxy for tools the agent runs itself; fail closed if the proxy does not answer.
- **Agent-to-agent:** A2A 1.0 where supported; otherwise the agent's gateway protocol or OpenAI-compatible API; ACP where exposed.
- **Capability manifest:** name, protocol and protocol version, supported surfaces, native UI kind and loopback start, tool-hook support, MCP support, provider config keys.
- **Operations:** \`detect\`, \`connect\`, \`chat\`/\`handoff\`, \`gate\`, \`native_ui\`, \`health\`.

### 5.2 Adapters

| Adapter | Pieces | Rough size (lines, estimate) |
|---|---|---|
| Hermes reference | provider config; \`pre_tool_call\` bridge; gateway JSON-RPC or A2A chat; loopback web app or TUI launch; health probe | 400–800 |
| OpenClaw reference | provider config; plugin with \`before_tool_call\` and \`message_sending\` bridges; Gateway WS or A2A chat; loopback Control UI or TUI launch; health probe | 400–800 |
| Shared dock core | manifest reader, protocol probe, policy proxy client, MCP gateway route, panel host | 1,000–1,500 |

Third-party adapters can be Gate 9 store apps: signed, admin-approved, permission manifest, no weights. Other agents that speak OpenAI-compatible APIs, MCP, ACP or A2A are likely to dock easily (for example A2A-capable frameworks); each still needs its tool calls gated.

### 5.3 Feature reach (guide, not a parity checklist)

Every upstream feature stays reachable through the embedded native UI. Everyday use goes through the coordinator.

| Area | Everyday | Full features | Gate |
|---|---|---|---|
| Chat, hand-off | coordinator | embedded native UI | room membership; bots added by admin (D121) |
| Models | routing core | provider stays pointed at swarm unless admin changes it | cloud limits and caps |
| Tools, terminal, files | approval cards | embedded native UI | tool grants (Gate 5) |
| Browser, computer use, visual output | streamed into an embedded panel | embedded native UI | tool grants |
| Outbound messages | coordinator approvals | channel setup in native UI | sending approvals; egress |
| Scheduled jobs | coordinator lists jobs | native UI | actions gated; a schedule never grants power |
| Memory, skills, stores | not mirrored | native UI | installed tools still gated |
| Subagents | status | native UI | same gates |
| Config, logs | dock status | native UI | config re-checked |

### 5.4 Native UI setting

- Off by default per agent; opens embedded inside SkeinWorks, never a separate OS window.
- Proposed defaults: admin-only and audit-logged; loopback only; turns back off on restart unless pinned.
- Config changes made there are detected and re-validated against SkeinWorks permissions.
- Attempts to open an external browser or window are blocked and shown in the panel.

### 5.5 Updates, health and rollback

- Agents update themselves.
- After a self-update (version change or restart), health check: protocol probe, hook present and answering, provider pointing at the swarm, native UI reachable on loopback.
- If the dock breaks: flag it, offer one-click rollback to the previous version kept locally, or pin.
- New capabilities after an update stay behind default deny until an admin enables them (proposed).

### 5.6 Memory, identity, visibility

- Each SkeinWorks user gets a separate agent profile/home.
- Visibility follows D1: content only to participants' machines and adults' trusted machines.
- Agents are agent members with their own keys (D121, D123) and join rooms only when an admin adds them.

### 5.7 Hard parts

- Hermes outgoing-message hook not confirmed; fallback proxy or disable Hermes messaging gateways.
- Tools or plugins that act outside the hooked path need sandbox and egress limits.
- Self-updates can change protocol or hook behaviour; health check and rollback.
- Embedded web view depends on the desktop shell toolkit, still open; TUI needs an embedded terminal.
- Hermes cloud terminal backends are outbound and spending actions and must pass the gate.

## 6. Slices

Each row is ready to queue. "Default" is the proposed default used if the project owner has not ruled.

| Slice | What | Depends on | Default used |
|---|---|---|---|
| G11-01 | Dock contract types: capability manifest, six operations, protocol probe | none | — |
| G11-02 | Shared dock core: supervised headless agent processes, loopback-only listeners, sandbox and egress limits | G11-01 | egress only (docking O10) |
| G11-03 | Swarm model endpoint for agents: OpenAI-compatible, per-agent token, routed by the routing core | G8 routing core | — |
| G11-04 | Policy proxy for tool, send, file, web and spend actions; fail closed; approval cards | G11-02, Gate 5 | — |
| G11-05 | MCP gateway route for agent tool calls | G11-04 | — |
| G11-06 | Hermes reference adapter | G11-01..05 | detect existing install first (O9) |
| G11-07 | OpenClaw reference adapter, fork compatibility by protocol probe | G11-01..05 | — |
| G11-08 | Coordinator chat and task hand-off to docked agents | G11-06, G11-07 | — |
| G11-09 | Embedded native UI panel (web view and terminal), off by default, admin-only, logged, restart reset unless pinned | G11-02 | docking O1–O3 defaults |
| G11-10 | Config change detection and re-validation after native UI use | G11-09 | — |
| G11-11 | Post-self-update health and version check, breakage flag, one-click rollback or pin | G11-06, G11-07 | self-update allowed (O5) |
| G11-12 | Per-user agent profiles; memory visibility per D1 | G11-02 | — |
| G11-13 | Third-party adapter apps through the store | G9, G11-01 | — |
| G11-14 | Messaging gateway handling: off by default, proxied through approvals when enabled; Hermes send path check | G11-04 | off by default (O4) |
| G11-16 | Node wiring for Gate 8 and Gate 9 (planning default, Dec 17): mount the app store, protocols, injection guard and placement on the running node API behind the existing session proof-of-possession, admin-rank and signed-entry checks; live-node versions of the Gate 8 and Gate 9 end-to-end tests (TestG8Exit_RealNodeRouting, TestG9Exit_RealNodeInstallUseRemove) | G8, G9 | planning default, Dec 17 (D148) |
| G11-17 | Setup wizard step for OS-level egress blocking of model-runner processes, with the "why this matters" panel, per-OS instructions and copy-paste commands the admin runs (SkeinWorks never runs sudo), live block check, persistent UI warning while unblocked, signed logged admin skip (the project owner requirement, Dec 17) | G11-16 | the project owner requirement, Dec 17 |
| G11-18 | Per-task egress proxy grants: domains or searches scoped to the user's request, ending when the task ends, no self-widening; GET only, no logins or uploads, size and rate caps, outbound private or family data screening, inbound injection screening, full logging, admin approval for unlisted domains (the project owner addition, Dec 17; gap in Gate 5 egress) | G11-16, G11-04, Gate 5 egress, G8-23 | the project owner requirement, Dec 17 |
| G11-15 | Gate 11 exit sweep and acceptance tests | all, including G11-16, G11-17 and G11-18 | — |

Slice count: 18. (G11-14 split out from the earlier draft list; G11-16 added Dec 17 as a planning default after the Gate 9 exit sweep found the Gate 8 and 9 packages unreachable from the running node.)

### G11-17 and G11-18: OS-level egress block and limited lookups (the project owner requirement, Dec 17)

Owner, Dec 17 2026, 7:58 AM MST: the setup wizard must include instructions for setting up OS-level egress blocking for model processes, and explain why it matters. 7:59 AM MST: a full cutoff will not work, because models need limited lookups for what the user asks; the question is how to give them limited access for just that.

**Why it matters (plain language for the wizard).** A model file is only numbers, and the model server does not send anything by itself. The risk is any process running under the model or agent account: a tool, a plugin, a script the model wrote, or a compromised dependency. Such a process can open its own network connection and send out household data, or fetch new instructions. The app-level egress policy only controls traffic that goes through SkeinWorks. Only an operating-system firewall rule stops a process from going around it.

**G11-17 setup wizard step.**
- Added to the first-run setup flow (the \`skein-node init\` setup page and terminal flow, \`backend/internal/node/initcmd\`) after the household is created, and reachable later from the admin settings.
- A "why this matters" panel with the text above, then the per-OS instructions.
- The firewall blocks direct egress from the model-runner user or cgroup, but that user CAN still reach the SkeinWorks egress proxy on loopback. Lookups the user asked for go through the proxy under G11-18 grants. Nothing else gets out.
- Per-OS instructions:
  - Linux: nftables (or iptables) output rules matching the model-runner uid (\`meta skuid\`) or cgroup (\`socket cgroupv2\`), allowing loopback to the proxy port, and dropping everything else from that uid or cgroup. DNS goes through the proxy too (the proxy resolves names). Rules are made persistent with the distribution's usual mechanism.
  - Windows: Windows Defender Firewall outbound block rules per program (the model server and agent executables), plus an allow rule to the loopback proxy port. Honest note: per-program rules follow the executable path, so an updated or renamed executable needs its rule checked again; a program run by another account is not covered unless the rule is scoped to that account.
  - macOS: pf rules in an anchor, scoped to the model-runner user (\`user\` in pf), allowing loopback to the proxy and blocking the rest. Honest note: pf on macOS is not presented by Apple as a supported per-app firewall, its rules can be reset by OS upgrades, and \`user\` matching covers only sockets owned by that user; the live check is what confirms the block is in place.
- A copy-paste command block per OS, with placeholders for the model-runner user and proxy port. SkeinWorks never runs sudo or changes the firewall itself; the admin runs the commands.
- The instructions text lives in a docs file in the repo (\`docs/egress-hardening.md\`), and the wizard reads it from there (embedded at build time), so the text has one source.
- Live check: the node runs a helper as the model-runner user only if it can do so without privilege; otherwise it shows a check command for the admin to run as that user. The check tries a direct outbound connection to a fixed test address and confirms it is blocked, then makes a request through the proxy and confirms it works. The result is recorded; a failed or unrun check leaves the step "not in place".
- While the block is not in place and not skipped, the UI shows a persistent warning to admins.
- An admin may skip the step with an Ed25519-signed acknowledgement, logged in the audit journal with signer and reason; the warning then changes to "skipped by admin" and stays visible. An admin can undo a skip. No timer hides the warning or marks the step done. Non-admins cannot skip.

**What Gate 5 egress already does (checked Dec 17).** \`backend/internal/node/egress\`: \`Allowed\` refuses non-global-unicast, special-purpose, tailnet and the household's own addresses, checked after resolution in the dialer; \`ExactURL\` grants allow one exact https URL, GET only, one fetch per grant, no userinfo, no redirects. Missing: grants scoped to a task (domains or searches) that end when the task ends; refusal of uploads and logins beyond the method check; size and rate caps; outbound screening for private or family data; inbound injection screening of fetched content; a full egress log; admin approval for unlisted domains; and any running proxy process the model user could reach. Only the Gate 5 exit tests import the package today. These gaps are G11-18.

**G11-18 per-task egress proxy grants (the project owner addition, Dec 17).**
- The proxy listens on loopback only and is the only network path the model-runner user can reach once G11-17 is in place.
- Per-task grant: created from what the user asked for in that task (named domains, or a search on an approved search endpoint with the query derived from the request), bound to the task id. It ends when the task ends (Gate 5 task lifecycle, G5-06: mechanical end events; any time-based end only takes power away). No model, agent or tool can widen, extend or renew a grant; only the user or an admin can grant.
- Read-only: GET only; other methods refused; no request bodies; no cookies, authorization headers or stored credentials sent (no logins); uploads refused.
- Size cap per response and per task; rate cap counted per task (counts, not timers).
- Outbound screening: the URL, query and headers are checked for private or family data (names, addresses, phone numbers, emails, identifiers, secrets) before sending; a hit is refused and logged.
- Inbound screening: fetched content passes the injection guard (G8-23) before a model reads it; a detection halts as G8-24.
- Full logging: every request, allowed or refused, with task id, grant, domain, method, size and decision, in the audit journal; no secrets.
- Unlisted domains: refused, and an approval card asks an admin; approval covers that task only.
- Destination address checks reuse \`egress.Allowed\`; Tor routing follows the existing fetch policy (G8-08k).

## 7. Exit list

- \`TestG11Exit_NoSeparateWindow\` — AT1: no agent OS window appears, including when the native UI is opened.
- \`TestG11Exit_NativeUIOffByDefault\` — AT2.
- \`TestG11Exit_ActionsGated\` — AT3, from coordinator chat and embedded native UI, including a store-installed skill.
- \`TestG11Exit_ProxyDownFailsClosed\` — actions refused when the policy proxy does not answer.
- \`TestG11Exit_ModelPathSwarm\` — AT4.
- \`TestG11Exit_CoordinatorChatAndHandoff\` — AT5.
- \`TestG11Exit_UpdateBreakFlaggedRollback\` — AT6.
- \`TestG11Exit_ForkCompatibility\` — AT7.
- \`TestG11Exit_GatewayLoopbackOnly\` — AT8.
- \`TestG11Exit_PerUserSeparation\` — AT9.
- \`TestG11Exit_EgressBlockWizard\` — G11-17: wizard step present with the why panel and per-OS instructions from docs/egress-hardening.md; no code path runs sudo or changes the firewall; warning shown while not in place; signed admin skip logged; no timer clears it.
- \`TestG11Exit_PerTaskEgressGrants\` — G11-18: grant ends with the task; model cannot widen; non-GET, uploads and logins refused; size and rate caps; outbound private data refused; inbound injection halted; unlisted domain needs admin approval; all logged.
- \`TestG11Exit_NoTimersInGate11Packages\` — no timer or sleep call in non-test files.

### End-to-end exit test

- \`TestG11Exit_RealNodeDockBothAgents\` — on a running node: detect and connect Hermes and OpenClaw, confirm both call the swarm endpoint, chat and hand off a task from the coordinator, approve and deny tool calls, open each native UI inside the panel, change a setting there and see it re-validated, simulate a breaking self-update and roll back. Gate 11 does not pass unless this passes.

## 8. Threat notes

| # | Threat | Mitigation |
|---|---|---|
| A1 | Prompt injection to bypass gates | Policy proxy, fail closed; sandbox and egress limits; model output untrusted |
| A2 | Upstream supply-chain compromise | SkeinWorks enforces permissions regardless of agent code; sandbox; health check; optional pin |
| A3 | Gateway bypass | Loopback only; messaging gateways off or proxied; egress only |
| A4 | Native UI used to loosen permissions | Admin-only, logged; re-validation; tools stay gated |
| A5 | Separate window | Headless; embedded panel; external launches blocked |
| A6 | Fork or version drift | Manifest and protocol probe; incompatible dock disabled safely |
| A7 | Scheduled job acts unwatched | Same gates; schedule never grants power |
| A8 | Malicious adapter app | Store rules |

## 9. Dependencies

- Gate 5 tool grants and approvals; Gate 8 routing core model endpoint and cloud limits; Gate 9 store for third-party adapters.

## 10. Conflicts with earlier decisions

1. **Agent self-update versus signed updater.** Product releases and the benchmark suite come through the signed updater; docked agents update themselves (D140, 10:23 AM). Resolved as an explicit owner exception, with the post-update health check and rollback; confirm (docking O5).
2. **Headless agents only versus native UI.** Resolved: native UI off by default and embedded in a panel.
3. **Earlier Dec 5 gpu-swarm-router option** let users opt out of gated tools after a warning. Not carried into SkeinWorks: D140 keeps all docked agent actions gated.

## 11. Open questions for the project owner

1. **O1.** Who may open the native UI. Proposed: admin-only, audit-logged.
2. **O2.** Native UI after restart. Proposed: off unless pinned.
3. **O3.** Native UI binding. Proposed: loopback only.
4. **O4.** Agents' own messaging channels. Proposed: off by default; proxied only when an admin enables a channel.
5. **O5.** Agent self-update. Proposed: allowed, with health check and one-click rollback.
6. **O6.** New upstream capabilities. Proposed: default deny until an admin enables them.
7. **O7.** Hermes outgoing-message hook. Needs a check.
8. **O8.** Docking required before first release. Proposed: yes, as Gate 11.
9. **O9.** Install source. Proposed: detect first; offer install pinned by version and checksum.
10. **O10.** Agent network. Proposed: only through skein-egress.
11. **Q11.** Embedded web view toolkit, tied to the open desktop shell toolkit decision. Proposed: use whatever toolkit the project owner picks for the shell.
12. **Q12.** Whether docked agents may be used by minors in multi-user mode. Proposed: adult admin decides per agent and room.
