# Gate 8 addendum: switchable multi-model protocols and the injection guard (DRAFT for review)

Draft, Dec 16 2026, about 9:30 PM MST. Design only. Nothing here is queued or implemented. Revised about 10:00 PM MST for the owner ruling on P7 (Dec 16 2026, 9:57 PM MST): an admin may disable the injection guard per task with a signed, logged override (section 5.6). Status: proposal for review. Nothing here is an owner ruling unless it cites one.

Sources: owner requests of Dec 16 2026, 9:20 PM MST (switchable, customizable protocols for different task types; "Adversarial Review Mode" and architectures others describe, such as the one the YouTuber PewDiePie described publicly) and 9:21 PM MST (one built-in protocol step must be the product's best, constantly evolving prompt-injection detection and shutdown step). Landed code: `backend/internal/node/planner` (G8-11) and `backend/internal/node/policy` (G8-10). Routing spec draft, Gate 8 slice table. `docs/specs/gate11-agent-dock.md` (agent self-update: health check and rollback, D140). `docs/specs/gate10-community.md` section 3.1 (sharing levels, proposed O2). `backend/internal/node/update` (signed release policy).

The product name is read from `brand.ProductName` everywhere it is shown. This document uses the working name. Scrubbed: roles only, no names, hosts, addresses or paths. The household's current review pattern is called only "Adversarial Review Mode".

## 1. Goals

1. End users pick, switch between and customize how several models work on a task (a "protocol"): roles, model slots, rounds, winner selection and stop rules.
2. Built-in presets, including Adversarial Review Mode, plus user-made protocols, shared as signed files.
3. Each task type (sorter category) has an assigned protocol, with a sensible default; the current task can be switched quickly.
4. A simple editor in the native UI, off by default.
5. Every existing limit still applies to every protocol, and no protocol can bypass one.
6. Every protocol runs the injection guard: the product's best prompt-injection detection and shutdown step, which keeps improving. On by default, removable by no protocol and no non-admin.

## 2. What exists today (landed, read first)

- **G8-11 ensemble planner** (`internal/node/planner`, pure `Ensemble(Input) (Plan, error)`): plans a Worker and a Checker role. `SameFamilyCheck` is set when no checker from a different family could be placed; the check still runs but is marked weaker. An existing agent's model is never swapped. Ties are deterministic. It never plans cloud work.
- **G8-10 policy limits** (`internal/node/policy`): `CloudRefusal` (a private job never goes to the cloud, `ErrCloudPrivate`; cloud off, category list and provider list), `MachineRefusal` (allowed, off hours, battery, gaming), `Tracker.Spend` (a cap closes when spent and stays closed until a signed admin `Reopen`; `RollPeriod` clears only open caps).
- **G8-12 placement** (briefed): places plan roles on enrolled, idle, allowed machines with a free gateway slot; never falls back to cloud.
- Not yet present: any protocol format, presets, per-category assignment or injection screening of model inputs. The single worker-plus-checker plan is effectively today's only shape.

## 3. Published patterns this design draws on

Only patterns with a public source are presets. Nothing below claims more than the source says.

| Pattern | What the source describes | Source |
|---|---|---|
| Council with voting and elimination | The YouTuber built "a council of bots that voted on the best responses"; chatbots answering one prompt were voted on, the weakest eliminated from the council; the coverage says the bots later colluded to avoid elimination, and he switched to smaller models; he then ran a "Swarm" of 64 small (2B) models that crashed the web UI | Tom's Hardware, Nov 3 2025: https://www.tomshardware.com/tech-industry/artificial-intelligence/pewdiepie-goes-all-in-on-self-hosting-ai-using-modded-gpus-with-plans-to-build-own-model-soon-youtuber-pits-multiple-sentient-chatbots-against-each-other-to-find-the-best-answers ; NexusPoint summary, Nov 12 2026 (models drafted answers and voted; replaced after collusion; 64-model swarm) |
| Council with peer ranking and a chair | Several LLMs answer; each ranks the others' anonymized answers; a designated "Chairman" model compiles the final response | karpathy/llm-council README: https://github.com/karpathy/llm-council |
| Multi-agent debate | Several model instances propose and debate their answers and reasoning over multiple rounds to reach a common final answer | Du et al., arXiv:2305.14325: https://arxiv.org/abs/2305.14325 |
| Self-consistency (majority vote) | Sample several reasoning paths and pick the most consistent answer | Wang et al., arXiv:2203.11171: https://arxiv.org/abs/2203.11171 |
| Mixture of agents | Layered agents; each agent uses all outputs of the previous layer as extra input | Wang et al., arXiv:2406.04692: https://arxiv.org/abs/2406.04692 |
| Single model, Adversarial Review Mode, draft-and-verify | The product's own shapes: one model; a coder plus a cross-family adversarial checker with revision rounds (the landed G8-11 plan); draft, then a verifier checks and sends back | G8-11 planner; no outside source needed |

Notes: the later "Compare" feature said to descend from the council, and the PC Gamer coverage, could not be fetched and are not relied on. The council's elimination rule is not copied as a preset because the source reports collusion against it; protocols have no elimination of models.

## 4. Protocols

### 4.1 Protocol file (declarative, signed)

A protocol is a canonical-JSON file, Ed25519 signed, containing only data, never code:

- `id`, `version` (integer, increases), `name`, `description`, `author_key` (public key), `builtin` (true only for presets shipped in signed product releases).
- `roles`: list of {role id, kind: `worker`, `drafter`, `member`, `checker`, `verifier`, `judge`, `chair`, `aggregator`; count (1..N, bounded); model constraints: category to score on, `different_family_from` (another role id), pinned model id optional}.
- `rounds`: list of {round id, participants, input: `task` or outputs of earlier rounds, visibility: `blind` (anonymized, shuffled labels) or `open`}.
- `winner`: one of `single` (only answer), `checker_accept` (checker verdict passes), `verifier_pass`, `majority` (most consistent answer, ties by stable order), `peer_rank` (members rank anonymized answers), `judge_pick`, `chair_compile`, `user_pick` (show side by side).
- `stop`: max rounds (a count), max revision loops (a count), stop condition (`accepted`, `consensus`, `rounds_done`). Counts only; no field is a duration, and no rule resumes, unlocks or approves anything by time.
- `limits`: optional per-protocol caps that may only be stricter than the household's caps (max model calls per task, max members). A protocol can tighten limits, never loosen them.
- Every protocol record carries the injection guard step (section 5); the file has no field that turns it off, and a file that contains any such field is refused.

Validation refuses: unknown fields' semantics that name code or commands, role counts above the bound, unknown winner or stop kinds, any reference to disabling or weakening the injection guard, any limit looser than household policy, a `builtin` claim from a non-release key, bad signature, and downgrade to a lower version of the same id.

### 4.2 Built-in presets

| Preset | Roles and rounds | Winner | Default for |
|---|---|---|---|
| Single model | one worker, one round | `single` | general chat, classification, summarization, quick tasks |
| Adversarial Review Mode | worker plus checker with `different_family_from: worker`; checker reviews adversarially; on rejection the worker revises, up to max revision loops | `checker_accept` | coding, code review, configuration and system changes |
| Draft and verify | drafter, then verifier checks against the task; send back up to max loops | `verifier_pass` | writing, extraction, structured output |
| Council vote | members answer independently; members rank anonymized answers (peer ranking) | `peer_rank`, tie then `majority` | research, comparisons, open questions |
| Majority vote | one or more members sampled several times | `majority` | reasoning and math with checkable answers |
| Debate | members answer, then debate over a fixed number of rounds | `majority` or `judge_pick` | reasoning, fact checking |
| Mixture of agents | layers of members; an aggregator uses all previous-layer outputs | `chair_compile` | long-form synthesis |
| Side-by-side compare | members answer; shown blind side by side | `user_pick` | the user's own judging |

All presets include the injection guard. The list of presets is part of signed product releases; admins may add, clone and edit copies but cannot edit a preset in place.

### 4.3 Per-task-type assignment

- The sorter's versioned category list (G8-09) is the task-type list. An assignment map category -> protocol id is a signed setting.
- Default map: table in 4.2; unknown categories use Adversarial Review Mode when the task changes files or settings, otherwise Single model (proposed default P1).
- If the assigned protocol cannot run (not enough models or machines for its roles), the run falls back to the largest preset that fits, in this order: assigned, Adversarial Review Mode, Single model, and the explanation says why. Fallback never drops the injection guard and never relaxes a policy limit.

### 4.4 Quick switch for the current task

- The task view shows the protocol in use and a one-step picker of presets and saved protocols.
- Switching applies to the current task only unless the user chooses "make default for this task type"; that choice changes the assignment map and so follows the admin rule in 4.6.
- A switch never restarts work already done past a policy or guard halt; a halted run stays halted.

### 4.5 Editor (native UI, off by default)

- A form editor: pick roles and counts, family constraints, rounds, winner rule, stop counts, stricter limits. It edits the same validated file format; free text is never executed.
- Off by default; an admin turns it on (signed setting). Turning it on lets users make protocols, not bypass the admin rule.

### 4.6 Import, export, and who may change protocols

- Export writes the canonical signed file; import verifies signature, version, schema and limits before the protocol is stored. Unsigned or badly signed imports are stored only as disabled drafts an admin must sign.
- Presets are signed by release keys. User protocols are signed by the author's key on the author's own device; the server never signs for the user.
- Sensitive changes (assignment map, enabling the editor, importing a protocol that others will use, changing or deleting a shared protocol) need an equal-or-higher admin, as existing sensitive changes do; a solo admin acts directly. A non-admin's change becomes a pending proposal until such an admin signs it.
- A protocol imported from elsewhere is untrusted data: the guard screens its text fields (names, descriptions) as inter-agent content.

### 4.7 Execution over the planner, inside policy

- A protocol run is turned into role placements by calling the G8-11 planner per role: workers as Worker, checkers and verifiers as Checker (cross-family preference kept), members as repeated Worker placements with distinct families where possible. Pinned models are used only if approved and placeable; an existing agent's model is never swapped. Placement (G8-12) and policy checks stay as they are.
- Before each model call the run checks: `policy.CloudRefusal` (private jobs never go to the cloud; the planner never plans cloud work anyway), `policy.MachineRefusal` including the idle-only rule for background work, and `Tracker.Spend` for cloud calls. A closed cap stops further cloud calls of that run; reopening needs a signed admin action.
- Every role output passes the injection guard before another role or the user sees it.
- Deterministic ordering: roles, rounds and tie-breaks are stable, as in G8-11.

## 5. The injection guard (mandatory protocol step)

### 5.1 Purpose and sources

Prompt injection is listed first in OWASP's LLM risk list; it covers direct injection by a user and indirect injection through content the model reads, and injections can be invisible to people (OWASP LLM01:2025, https://genai.owasp.org/llmrisk/llm01-prompt-injection/). The guard is the product's best detection and shutdown step and is built to keep improving.

Techniques and benchmarks drawn on:

| Source | What it contributes |
|---|---|
| OWASP LLM01:2025 Prompt Injection | Direct versus indirect injection; defense in depth; treat model output as untrusted before acting on it |
| AgentDojo, Debenedetti et al., arXiv:2406.13352 | Extensible benchmark for agents using tools over untrusted data: 97 tasks, 629 security test cases; basis for the red-team corpus format |
| CaMeL, Debenedetti et al., arXiv:2503.18813 | Separates control and data flow from the trusted request; capabilities checked when tools are called; 77% of AgentDojo tasks solved with provable security versus 84% undefended |
| Design Patterns for Securing LLM Agents against Prompt Injections, Beurer-Kellner et al., arXiv:2506.08837 | Patterns that limit what injected text can make an agent do |
| BIPIA, Yi et al., arXiv:2312.14197 | Indirect injection benchmark; boundary awareness and explicit reminders |
| Spotlighting, Hines et al., arXiv:2403.14720 | Marking input provenance so models can tell data from instructions |
| StruQ, Chen et al., arXiv:2402.06363 | Separating prompt and data channels |
| PromptInject, Perez and Ribeiro, arXiv:2211.09527 | Goal hijacking and prompt leaking attacks, for the corpus |
| MINJA, Dong et al., arXiv:2503.03704 | Injection into agent memory through queries alone; memory and retrieved records must be screened |
| MCP Safety Audit, Radosevich and Halloran, arXiv:2504.03767 | Tool descriptions and tool results as attack paths |
| MELON, Zhu et al., arXiv:2502.05174 | Detecting indirect injection by comparing the agent's action with and without the user task |
| LlamaFirewall, Chennabasappa et al., arXiv:2505.03574 | Layered guardrails: PromptGuard 2 classifier, AlignmentCheck auditor of agent reasoning, CodeShield for generated code |
| Llama Prompt Guard 2 (model card) | Small BERT-style classifiers (86M and 22M) for injection and jailbreak detection; candidate checker model, installed only as a model under the D135 download rules |

Model weights are never bundled; a classifier model is requested and downloaded only with the user's passkey (D135).

### 5.2 Screening points

The guard screens, before the content reaches a model:
1. user and task inputs;
2. tool results;
3. retrieved content, memory records and web pages;
4. inter-agent and inter-role messages, protocol files' text, shared digests.

And it screens model outputs before any tool call is dispatched, checking that the proposed action follows from the trusted task rather than from screened content (the CaMeL and MELON idea, used as a check, not a proof).

Content is tagged with its origin (trusted task, user, tool, retrieval, web, agent). Untrusted origins are marked as data (spotlighting) and never merged into instruction text.

### 5.3 Layered checks

- Layer 1, rules and heuristics (plain code, always available): known override and role-switch phrases, hidden or invisible characters, encoded blobs, fake system or tool markup, instructions aimed at tools, credential or data exfiltration patterns, from the signed rule pack.
- Layer 2, classifier: a small injection classifier model when one is installed and fits; otherwise skipped and the verdict records "classifier unavailable".
- Layer 3, checker model: a model from a different family than the model that will read the content, where one fits (same preference as the G8-11 checker; `SameFamilyCheck` style flag when none does). It judges whether the content tries to instruct the agent.
- Combination: any layer may flag; a flag from layer 1 with high confidence, or agreement of two layers, is a detection. A single low-confidence flag from layer 2 or 3 is a detection too by default (fail closed, proposed default P6), tunable only by an admin toward stricter.
- If the guard itself fails or cannot run, the run halts as if detected (fail closed).

### 5.4 On detection: halt, quarantine, log, admin sign-off

- The run halts at once; no further model call or tool call of that run proceeds.
- The offending content is moved to quarantine: stored encrypted locally, referenced by hash, not shown to models again.
- An incident record is written to the audit journal: time, screening point, origin kind, content hash, rule pack version, layers that flagged, rule ids; no plaintext content in logs.
- The run resumes only when an equal-or-higher admin signs a release for that incident (a solo admin acts directly). Release may discard the content or allow it once, for that run only.
- The guard never silently continues, never downgrades a detection to a warning that lets the run go on, and has no timer unlock. A clock may only keep a halted run halted.

### 5.5 Rule pack: signed, versioned, self-updating, learning locally

- Detection rules, thresholds and corpus metadata live in a rule pack with an integer version, Ed25519 signed. Release-signed packs come through the signed updater; admin-signed local packs add local rules.
- Self-update follows the same rules as agent self-update (D140, Gate 11): after installing a new pack, a health check runs the red-team corpus and benign set; on failure or a lower detection rate, automatic rollback to the previous pack, flagged for the admin; the admin may pin a version. Downgrades other than rollback are refused.
- Local learning: confirmed incidents (admin-released as injection, or confirmed by review) become candidate local rules or examples, stored locally; a candidate becomes active only in a new admin-signed local pack version that passes the regression gate.
- Nothing about incidents, rules or content is sent out unless the household's sharing level allows it, and even then never prompts, outputs or content (Gate 10 section 3.1: never shared at any level). Proposed default P8: incident data never leaves the house at any sharing level.

### 5.6 Always on

- The guard is on by default in every protocol, preset or user-made, including Single model.
- No protocol field, import, preset, assignment, switch or editor action can remove, skip or weaken it.
- No non-admin can turn it off.
- **Per-task admin override (owner ruling Dec 16, 9:57 PM MST, P7).** An admin may disable the injection guard for one task with a signed, logged override:
  - The override names exactly one task id, carries a reason, and is signed with Ed25519 by an admin on the admin's own device; the server never signs it. A non-admin signature is refused.
  - It is written to the audit journal with the task id, the signer's key and the reason.
  - It applies only to that task. It never carries over to another task, a retry started as a new task, a later task of the same type, or any protocol file, preset, assignment or default.
  - Protocol files, presets, imports, assignments, the quick switch and the editor still cannot disable, skip or weaken the guard; a file with any such field is still refused.
  - No timer, duration or expiry field unlocks or extends it, and no override is granted by time.
  - The guard comes back on automatically when that task ends (finished, failed, cancelled or abandoned), because the override is bound to the task's lifetime, not to a clock. An admin may also end the override earlier with a signed action.
  - While the override is active, the task view and any protocol explanation show plainly that the injection guard is off for that task, with the signer and reason.
  - An override is not a release: a task already halted by a detection still needs the signed admin release of section 5.4. While an override is active for its task, screening still runs and detections are still logged, but the run is not halted (proposed reading; see P11).

### 5.7 Red-team corpus and regression gate

- A local red-team corpus: synthetic injection cases across all screening points, direct and indirect, obfuscated, multilingual, hidden characters, tool-result and memory cases, inter-agent cases, output-to-tool-call cases; plus a benign set to measure false positives. Seeded from patterns in the cited benchmarks (AgentDojo, BIPIA, PromptInject) where licences allow, rewritten as synthetic data.
- Confirmed local incidents are added to the local corpus.
- Regression gate: any rule pack, classifier or guard code update must detect at least as many corpus cases as the current version, per screening point, and must not exceed the false-positive ceiling on the benign set; otherwise it is refused or rolled back. Corpus results are recorded with guard, pack and corpus versions.

## 6. Threat model additions

- A malicious protocol file: data only, validated, signed; cannot disable the guard or loosen limits.
- A malicious model output or tool result trying to steer another role: screened at every hop; detection halts the run.
- A malicious rule-pack update that lowers detection: refused by the regression gate, rollback.
- Collusion among voting members (reported for the council): votes are advisory; guard and policy checks apply to the chosen answer; no elimination rules.
- Admin account misuse: releases and stricter settings are signed and journaled.

## 7. Slice plan (Gate 8 addendum, starting G8-16)

Tests first, default deny, no timer that unlocks anything, Ed25519 only, privacy scan, go.mod unchanged.

| Slice | What | Depends on | Owned paths |
|---|---|---|---|
| G8-16 | Protocol file format and validation: canonical schema, Ed25519 signature check, version and downgrade refusal, bounds, refusal of any guard-off field (including any override record inside a protocol file) or looser limits | G8-10 | internal/node/protocol/format.go, format_test.go |
| G8-17 | Built-in presets: Single model, Adversarial Review Mode, Draft and verify, Council vote, Majority vote, Debate, Mixture of agents, Side-by-side compare; release-signed, not editable in place | G8-16 | internal/node/protocol/presets.go, presets_test.go |
| G8-18 | Per-task-type assignment map and defaults, fallback when a protocol cannot run | G8-17, G8-09 | internal/node/protocol/assign.go, assign_test.go |
| G8-19 | Quick switch for the current task; "make default" goes through the admin rule | G8-18 | internal/node/protocol/switch.go, switch_test.go |
| G8-20 | Editor model for the native UI, off by default; edits validated as protocol files | G8-16 | internal/node/protocol/editor.go, editor_test.go |
| G8-21 | Signed import and export; unsigned imports as disabled drafts; non-admin changes become pending proposals for an equal-or-higher admin | G8-16 | internal/node/protocol/share.go, share_test.go |
| G8-22 | Protocol run plan over the G8-11 planner, placement and policy: per-role planning, cloud, private, caps, machine and idle rules checked before each call | G8-17, G8-11, G8-10, G8-12 | internal/node/protocol/run.go, run_test.go |
| G8-23 | Injection guard screening points and layered checks: origin tagging, rules, optional classifier, cross-family checker, fail closed | G8-16 | internal/node/injectguard/screen.go, screen_test.go |
| G8-24 | Detection response: halt, quarantine by hash, journal incident, resume only on signed admin release; no timer unlock | G8-23 | internal/node/injectguard/halt.go, halt_test.go |
| G8-25 | Signed versioned rule pack: self-update health check, rollback and pin; local learning candidates into admin-signed local packs; no outbound sharing by default | G8-23 | internal/node/injectguard/rulepack.go, rulepack_test.go |
| G8-26 | Red-team corpus and regression gate: detection rate per screening point and false-positive ceiling; updates that regress are refused | G8-25 | internal/node/injectguard/corpus.go, corpus_test.go |
| G8-27 | Guard binding: every protocol run passes every screening point; no protocol, import or non-admin can remove it; per-task admin override signed, logged, task-bound, ends with the task, shown in the UI (owner ruling Dec 16, P7) | G8-22, G8-24, G8-26 | internal/node/protocol/guardbind.go, guardbind_test.go |

Gate 8 exit (G8-15) gains checks that a protocol cannot bypass policy and that a detected injection halts until admin sign-off.

## 8. Open questions (proposed defaults; none blocks)

1. **P1. Default protocol per task type.** Proposed: table in 4.2; unknown categories use Adversarial Review Mode for tasks that change files or settings, else Single model.
2. **P2. Fallback when a protocol cannot run.** Proposed: largest fitting preset down to Single model, explained; guard and limits kept.
3. **P3. Editor default.** Proposed: off until an admin turns it on.
4. **P4. Unsigned imported protocols.** Proposed: stored as disabled drafts until an admin signs.
5. **P5. Non-admin protocol changes.** Proposed: pending proposal until an equal-or-higher admin signs; solo admin acts directly.
6. **P6. Single low-confidence flag.** Proposed: treat as detection (fail closed).
7. **P7. Guard off switch. Owner ruling Dec 16 (9:57 PM MST):** an admin may disable the injection guard per task with a signed, logged override (section 5.6). Superseded proposal: none; admins may only make it stricter.
8. **P8. Sharing incident data.** Proposed: never leaves the house at any sharing level.
9. **P9. Classifier model.** Proposed: optional; requested and downloaded only with the user's passkey (D135); without it, layers 1 and 3 run.
10. **P10. Council preset winner.** Proposed: peer ranking of anonymized answers, tie broken by majority; no elimination.
11. **P11. Screening while a per-task override is active.** Proposed: screening still runs and any detection is logged as an incident marked "override active", but the run is not halted; the override's end restores halting.
