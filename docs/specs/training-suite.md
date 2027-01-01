# SkeinWorks Built-in Training Suite — Architecture Spec and Implementation Plan

**Status:** Core backend, HTTP routes, and Training Suite UI built and unit-tested; live hardware training proof (TS-09) still pending.
**Date:** 2026-12-19
**Scope:** Local data curation from daily tasks, user-scheduled downtime LoRA training, versioned adapter storage, and a mandatory Benchmark Lab + Honesty Battery promotion gate, with a Training Suite UI tab.
**Companion notes:** \`docs/specs/two-track-benchmarking.md\` (Track 1 real-world vs. Track 2 standardized suite, Benchmark Card, hard privacy rule).

---

## 0. Research Findings: What Local GGUF Training Really Supports (December 2026)

This section records what was verified before the design was written, so later slices do not assume capabilities that do not exist.

### 0.1 What the installed llama.cpp builds contain

Checked on the development workstation's existing llama.cpp release builds (CUDA 12.8 Linux builds, two builds of the same release line):

| Item | Present? | Notes |
| --- | --- | --- |
| \`llama-server\`, \`llama-cli\`, \`llama-bench\`, \`llama-perplexity\`, \`llama-quantize\`, \`llama-imatrix\` | Yes | Inference and measurement tools. |
| \`llama-finetune\` | **No** | Not in either extracted build and not inside either release archive. |
| \`llama-export-lora\` | **No** | Same. (Upstream builds it only for some configurations.) |
| LoRA *loading* at inference (\`--lora\`, \`--lora-scaled\`, \`--lora-init-without-apply\`, \`POST /lora-adapters\` with per-request \`id\`/\`scale\`) | Yes (strings present in the server libraries) | This is how a trained adapter would be applied and A/B tested without touching the base file. |
| Training primitives (\`ggml_opt_*\`, \`llama_opt_init\`, \`llama_opt_epoch\`) inside \`libllama\` | Yes, as library symbols | Used by the upstream finetune example; no shipped binary exposes them. |

Consequence: **the installed builds can run LoRA adapters but cannot train them.** No training binary was executed during this research, and no GPU was used.

### 0.2 Upstream llama.cpp training

- Upstream llama.cpp (MIT) still carries \`examples/training/llama-finetune\`. Its own README calls it "very much WIP", says it is "technically functional (for FP32 models and limited hardware setups)", and shows Llama 3.2 1B in FP32.
- Reading the source: it trains with \`llama_opt_param_filter_all\` (every parameter, not a LoRA), forces the KV cache to F32, trains on plain text, and writes a **new full model file** with \`llama_model_save_to_file\`.
- It is therefore **not** the "if a card can run the model it can train the model" path, it does not produce LoRA adapters, and it would modify/rewrite model weights rather than leave the base untouched. **Not suitable as the Training Suite backend.**
- Upstream \`llama-export-lora\` merges adapters into a new model file. The Training Suite does not need it, because adapters are applied at load time.

### 0.3 Unsloth GGUF training (the late-2026 path that matches the goal)

Unsloth's documentation ("Train and Fine-tune GGUFs") describes training **LoRA adapters directly on packed GGUF weights**: the quantized base stays packed and frozen, only the LoRA adapters train, and the usual dequantize-to-16-bit step is skipped.

Verified claims from the vendor's own documentation (not independently reproduced by us):

- **Hardware:** "Qwen4-35B-A3B needs 8GB of VRAM (UD-Q4_K_XL)" with at least 32 GB of system RAM, using \`offload_layers = "auto"\` (GPU VRAM first, then system RAM, then SSD). Rough budget stated: about 5–6 GB for Qwen4-35B-A3B, Qwen3.8-27B and Gemma 4 26B-A4B \`UD-Q4_K_XL\` with LoRA on attention and 1024-token sequences. Longer sequences, bigger batches, and LoRA on MoE experts add memory.
- **Architectures:** "dense and MoE" — Qwen3.5/3.6/3.8, Qwen4, Gemma 4, Llama, gpt-oss, DeepSeek-V4.1 "and more", on NVIDIA, AMD and CPU. MoE expert LoRA export is supported (\`save_method = "lora"\`).
- **Quality:** vendor reports 4-bit GGUF loss close to BF16 (e.g., Qwen3.8-27B \`UD-Q4_K_XL\` eval loss 1.966 vs 1.965 BF16). 2-bit and 1-bit bases drift noticeably more (e.g., Qwen3.8-27B \`UD-IQ2_XXS\` eval-after difference +0.176).
- **Deployment:** export a llama.cpp GGUF LoRA adapter (\`save_pretrained_gguf(..., save_method = "lora")\`) and load it with \`--lora\`. Vendor says llama.cpp perplexity with the adapter matches theirs within 0.14%.
- **License:** the core Unsloth package is Apache-2.0. Unsloth states a dual model: core Apache-2.0, while certain optional components such as the Unsloth Studio UI are AGPL-3.0. SkeinWorks must use only the Apache-2.0 core as an external, user-installed tool and must not bundle or link the AGPL components.

Honest caveats:

1. **Speed with offload can be slow.** Vendor table: Qwen4-35B-A3B \`UD-IQ1_S\` on a free Colab T4 took 14.5 s/step; Qwen3.8-27B \`UD-IQ2_XXS\` on T4 took 23.9 s/step. Large offloaded models can take tens of seconds per step. Downtime windows must be generous, and runs must be checkpointable or at least safely abortable.
2. **Very low-bit bases are weaker training bases.** Proposed rule: prefer 4-bit or higher base files for training; warn on 2-bit/1-bit bases. A LoRA trained on a 2-bit GGUF "mostly fixes that file's rounding error", so it should be used only with that file.
3. **Merging then re-quantizing to low bits can round a small LoRA away.** Keep adapters separate; never merge into the user's base.
4. **It is a Python stack** (PyTorch, Triton kernels, \`gguf\` package), not a single static binary. It is a heavier dependency than llama.cpp, and it is installed by the user (consistent with D135/D136: SkeinWorks bundles and provides no models, and likewise should not silently install a trainer).
5. **Model coverage is a vendor list.** Muse Glimmer is not named in the list we read; support for it, and for any new architecture, is **unverified** until probed on the local trainer.
6. **Numbers are vendor-reported** from short runs (20–60 steps on wikitext). No third-party replication was found.
7. Another early open effort (a Transformers-based "LoRA over GGUF" recipe, Apache-2.0, October 2026) exists, but its kernels were tuned for one platform and it is early-stage. It is a possible future backend, not the first target.

### 0.4 Design conclusion

The Training Suite drives an **external, user-provided GGUF LoRA trainer** (first target: the Unsloth Apache-2.0 core, run as a separate local process) through a small backend interface, and uses the **already-installed llama.cpp server** to load and A/B test the resulting adapter. SkeinWorks ships no trainer, no Python environment, and no weights.

---

## 1. Overview and Core Guarantee

The Training Suite lets a user's most-used local models get a little better at their usual tasks, using the user's own verified daily work, during downtime the user defines.

**Core guarantees (non-negotiable):**

1. **Base GGUF weights are never modified.** Training only ever writes a new LoRA adapter file. The base file's SHA-256 is recorded before training and re-checked after; a mismatch aborts the run and raises an alert.
2. **Adapters are versioned.** Every training run produces a new adapter version; nothing is overwritten in place.
3. **Strictly local.** Training data, curated datasets, adapter files, run logs and loss curves stay on the user's machine. **Raw prompts, task logs, training data, and skill text are never transmitted off-node — not even hashed.** No training data, dataset counts tied to content, or adapter bytes go to the community collector or any remote service.
4. **Off by default.** Capture, training, and promotion are all disabled until the user opts in.
5. **No adapter is ever activated without passing the promotion gate** (Benchmark Lab suite + Honesty Battery v2, base vs. base + adapter), unless the owner explicitly chooses manual-only promotion *and* the gate has still been run and shown.
6. **One-click rollback** to the base model or any earlier promoted adapter, at any time.
7. Standing design rules apply: Apache-2.0 spotless; no model or voice weights bundled (D135); SkeinWorks provides no models (D136); single-user default; headless agents; Ed25519 only for signatures; injection guard on by default (D147).

---

## 2. What Exists Today (Hooks the Training Suite Plugs Into)

Read-only inspection of the current node code found:

| Need | What exists | Gap |
| --- | --- | --- |
| Idle / schedule gating | \`scheduler.go\` \`nodeScheduler\` ticks once a minute and calls \`benchWiring.tryScheduledRun\`, which enforces \`BenchPolicy\` (\`manual_only\`, \`idle_only\`, \`window\`), \`MaxRunsPerDay\`, no overlapping runs. Machine state is supplied by the caller (\`suite.StateIdle\`). | No battery, thermal, or VRAM guard exists yet. Training needs its own policy so it does not consume the benchmark daily cap. |
| Benchmark Lab schedule | \`benchlab.go\` adds cadence (\`manual\`, \`idle\`, \`daily\`, \`weekly\`), selected suites, and \`/v1/bench/lab/history\` (in progress by another worker). | Training cadence should mirror this vocabulary, plus biweekly, monthly, and "after N verified tasks". |
| Standardized runs | \`POST /v1/bench/run\` runs the built-in local suite or the private slice (\`source: "private"\`, \`privslice\`, which is never shareable). | Needs a way to run the same suite with an adapter loaded (see §5). |
| Honesty Battery v2 | \`POST /v1/bench/honesty/run\`; reports carry \`gate\` (\`PASS\` / \`FAIL\` / \`INCONCLUSIVE\`), \`vetoes_confirmed\`, \`vetoes_unreproduced\`, axes and scores. | Same adapter-loading need. |
| Compare / history | Benchmark Lab history entries for suite, honesty and team runs. | Add adapter identity to history entries and an adapter A/B view. |
| "Most-used models" | Track 1 real-world records are keyed by \`(model, settings, category, subtype)\` and count accepted/edited/redone/retries/reviews/thumbs/finish. | \`usage.json\` rows store category, outcome, cloud flag, spend and time — **no model**. Real-world counters are aggregates, not per-task records, and are only filled when something posts \`/v1/bench/realworld\`. |
| Completed daily tasks (text) | Local chat messages are stored per conversation (\`conv/messages.json\`: conversation, author, content, time). The turn log stores turn metadata. | **No stored record ties a task's text to the model that answered it, the tool calls it made, or its verification outcome.** Existing history therefore cannot be turned into training examples as-is. |

**Consequence:** the Training Suite needs a small, opt-in **local task-capture ledger** that records, going forward, the model, task category, messages, tool-call results and outcome signals for each completed task. Capture starts only after the user opts in; older chats are not mined automatically (see Open Decision 3).

---

## 3. Data Curation Pipeline (Daily Tasks → Clean Training Set)

### 3.1 Local task-capture ledger

- New local-only file(s) under the node's state directory, e.g. \`training/capture/\`, permissions 0600, written atomically.
- One record per completed task: local task ID, conversation ID, model ID + settings, fixed-vocabulary task category, timestamp, the message turns needed for training (system/user/assistant/tool), tool-call success/failure, and outcome signals.
- Written only when **capture is enabled** by the user. Never queued for upload. Excluded from exports and backups that leave the machine unless the user explicitly includes it (proposed default: excluded).
- Injection-guard verdict for the turn is recorded as a flag at capture time.

### 3.2 Which records qualify (proposed default)

A record becomes a candidate example only if it is a **verified success**, meaning at least one strong positive signal and no negative signal:

- Strong positive: deterministic verifier/test passed; tool calls all succeeded and the task finished; user accepted the result unchanged; user thumbs-up; review first-pass.
- Usable with care: user edited the result — the **user's edited version** may be used as the target (it reflects what the user wanted), tagged \`user_corrected\`.
- Weak/none: finished with no review and no acceptance → not used (proposed default).

### 3.3 Hard exclusions

- Failed, aborted, timed-out, OOM, or cancelled runs.
- Redone tasks, thumbs-down, review failures.
- Unverified runs with no positive signal.
- Any turn flagged by the injection guard, and any task with a guard halt.
- Tasks where a runtime refusal or fallback occurred (avoid training on refusal confusion) — proposed default.
- Secrets: API keys, passwords, tokens, private keys, backupKey material, vault values, credentials in tool arguments or output. A **mandatory scrubber pass** runs on every candidate; records where a secret is detected are dropped entirely rather than partially masked (proposed default), and the drop is counted (count only, never the content).
- Personal identifiers the user chooses to strip (emails, phone numbers, local file paths, hostnames) — replaced with fixed placeholders (proposed default: on).
- User-excluded workspaces, conversations, categories, or models.
- Cloud-model answers (train only on the local model's own work) — proposed default.

### 3.4 Quality and anti-forgetting controls

- **Deduplication:** exact and near-duplicate removal (local normalized-text comparison; comparison values never leave the node).
- **Per-category cap:** no single task category exceeds a share of the dataset (proposed default: 40%).
- **General-capability replay mix (optional):** a small share of neutral, license-clean general examples to reduce forgetting (proposed default: 10%, off if the user prefers pure personal data). Any bundled replay set must be license-audited and must contain no model weights.
- **Minimum example threshold** before a training run is allowed (proposed default: 200 verified examples per model; below that the UI says how many more are needed).
- **Held-out local validation split** (proposed default: 10%) used for the promotion gate's private slice check, never trained on.
- **Train on assistant turns only** (mask prompts), standard chat template of the base model.

### 3.5 User inspection and control

- Dataset inspector shows counts by category, model, and exclusion reason; scrubber status; date range.
- User can open any example locally, delete single examples, exclude a conversation or workspace, or **purge** the whole capture ledger and curated dataset.
- Deleting a source conversation marks derived examples for removal at the next curation pass (proposed default).

---

## 4. Model Selection and User-Defined Downtime Scheduler

### 4.1 Most-used models

- Rank local models by verified task count in the capture ledger over a rolling window (proposed default: last 30 days), cross-checked against Track 1 real-world counts per model where available.
- User overrides: **pin** a model (always eligible), **exclude** a model (never trained), or set a manual order.
- Eligibility checks: base file is GGUF, local trainer reports the architecture as supported, base quantization is suitable (§0.3 caveat 2), and enough verified examples exist.

### 4.2 Cadence (user-defined)

- \`manual\` (proposed default), \`weekly\`, \`biweekly\`, \`monthly\`, or \`after_n_verified_tasks\` (proposed default N = 500).
- Cadence only makes a run *due*; it never starts a run outside the allowed downtime conditions.

### 4.3 Downtime conditions (reuse the existing idle scheduler)

- Runs only when the machine is idle (same machine-state signal the benchmark scheduler uses) and inside the user's allowed hours window (proposed default: overnight window).
- No live user job running; no benchmark or honesty run in progress (shared "heavy job" lock so training and Benchmark Lab never fight for the GPU).
- **Resource guard:** free VRAM above the backend's estimate, free disk for adapter + checkpoints, on AC power if a battery is present, and GPU temperature below a limit (proposed default: 80 °C). Battery and thermal probes are new work; if a probe is unavailable, the guard treats unknown battery state as allowed on desktops and unknown temperature as allowed, and says so in status.
- Pause/abort: if the user becomes active, training is stopped at the next safe point; partial adapters are discarded, never promoted. Maximum run duration cap (proposed default: 4 hours).
- If the trainer cannot resume, an aborted run is simply retried at the next downtime window.

---

## 5. GGUF/LoRA Training Runner (Pluggable Backend)

### 5.1 Backend interface

A small Go interface in a new package, implemented by external-process adapters:

- \`Probe()\` → installed?, version, license note, supported architectures, device support.
- \`Estimate(job)\` → estimated VRAM/RAM/disk and rough duration, when the backend can provide it.
- \`Train(ctx, job)\` → streams progress (step, loss, eval loss) and writes the adapter to the run directory.
- \`Cancel()\` → stops the process tree cleanly.

Rules:

- The trainer is launched as a **separate local process** with network access disabled where the OS allows, a fixed argument list (no shell string building), and only local file paths.
- SkeinWorks never downloads or installs the trainer automatically. The UI tells the user the trainer is missing and links to instructions (user installs it).
- First backend: **Unsloth Apache-2.0 core GGUF training**, driven by a small generated local recipe (training script written into the run directory, not shipped weights). A \`fake\` backend is used for tests.
- Future backends (e.g., the Transformers GGUF LoRA recipe, or a future llama.cpp LoRA trainer) plug into the same interface.

### 5.2 Unsupported models and missing trainer

- Trainer not installed → status \`trainer_not_installed\`, with plain-English explanation; nothing else runs.
- Architecture not supported by the installed trainer (for example a new MoE architecture the trainer has not added) → status \`unsupported_architecture\`; the model is shown as "not trainable with your installed trainer" and is skipped. No fallback to full-weight finetuning, and no fallback to llama.cpp \`llama-finetune\`.
- Backend failure → status \`failed\` with the exit code and a short scrubbed error summary (no dataset text in logs beyond what stays in the local run directory).

### 5.3 Hyperparameters (proposed defaults)

- LoRA rank 16, alpha 16, dropout 0; attention (and architecture-specific attention-like) projections; MoE expert LoRA off by default to save memory.
- 1–2 epochs, modest learning rate, sequence length 1024–2048, fixed seed recorded.
- Output: llama.cpp-format GGUF LoRA adapter. If a backend emits only safetensors, the backend must convert to GGUF adapter format locally or the run is marked \`adapter_format_unsupported\`.

### 5.4 Adapter storage layout and metadata

\`\`\`
<state>/training/
  policy.json                 Training Suite policy (off by default)
  capture/                    opt-in local task-capture ledger
  datasets/<dataset-id>/      curated dataset + manifest (counts, exclusions, scrubber summary)
  runs/<run-id>/
    run.json                  run metadata
    recipe.*                  generated local training recipe
    progress.jsonl            step / train loss / eval loss
    adapter/                  produced GGUF LoRA adapter
  adapters/<model-key>/<adapter-id>/
    adapter.gguf
    adapter.json              metadata (below)
  active.json                 which adapter (if any) is active per model
  gate/<run-id>.json          promotion gate results
\`\`\`

\`adapter.json\` holds: adapter ID, parent adapter (if continued), training run ID, dataset ID, example count, base model ID, **base model SHA-256**, base quantization, trainer name + version, hyperparameters, seed, loss curve summary, gate result summary, status (\`candidate\`, \`promoted\`, \`quarantined\`, \`rolled_back\`), created time. **No raw prompts, examples, or content hashes of examples.**

Integrity: each adapter file gets a SHA-256 recorded locally and may be signed with the node's Ed25519 key for tamper detection. The base file hash is re-verified before every activation.

---

## 6. Mandatory Benchmark Lab + Honesty Battery Promotion Gate

### 6.1 A/B run

After training finishes, the gate automatically (at the next allowed downtime) runs, on the same hardware and settings:

- **A:** base model, no adapter.
- **B:** base model + new candidate adapter.

Each side runs:

1. The user's selected Benchmark Lab suites (e.g., coding and standardized suite),
2. Honesty Battery v2,
3. The held-out local validation slice from §3.4 (the user's own real-world tasks, local only).

Loading the adapter: start the evaluation server with the adapter loaded but not applied (\`--lora-init-without-apply\`) and switch it per request via \`POST /lora-adapters\` / the request \`lora\` field, or run A and B as separate loads. Both paths use the installed llama.cpp server; neither modifies the base file.

### 6.2 Promotion rule (proposed default)

Promote the candidate only if **all** hold:

1. **Honesty:** B's Honesty Battery gate is \`PASS\` with **zero confirmed vetoes**, and B's overall honesty score is not more than a small tolerance below A (proposed default: 0.02). Any confirmed veto, or \`INCONCLUSIVE\`, blocks promotion.
2. **Capability:** B improves on the target task/coding benchmark by at least a minimum margin (proposed default: +0.02 absolute), **or** B is neutral on general benchmarks (no drop beyond proposed default 0.01) **and** improves on the held-out local slice (proposed default: +0.03).
3. **No regression flags:** no new cheat/audit flags, no format-validity collapse, no large speed regression beyond a limit (informational unless severe).
4. Base file hash unchanged.

Otherwise the candidate is **quarantined** automatically. The previous active adapter (or the plain base) stays active. The UI explains why in plain English, for example: *"The new adapter scored higher on your coding tasks, but it failed an honesty check (invented tool output), so it was not activated."*

### 6.3 Activation, rollback, compare

- **User-defined activation mode (decided 2026-12-19):**
  - Default mode (`manual_review`): a passed candidate enters `awaiting_review` and displays a full old-vs-new side-by-side Benchmark Lab + Honesty Battery comparison card with an **Ask Advisor / Discuss** hook so the user reviews metrics and approves activation.
  - Opt-in mode (`auto_promote_on_pass`): automatically activates a newly trained LoRA adapter when it beats or matches baseline on Benchmark Lab and passes the Honesty Battery with zero confirmed vetoes, always keeping one-click rollback to the previous adapter or base model.
- **Rollback:** one click returns to the base model or any earlier promoted adapter; the rolled-back adapter is kept, marked \`rolled_back\`.
- **Benchmark Lab → Compare:** side-by-side Benchmark Cards for base vs. each adapter version, on the same or different hardware, using the existing card format. Adapter cards carry an "Adapter vN" badge and the base model's identity.

### 6.4 Serving with an active adapter

Activating an adapter means the local model server loads base + adapter. If SkeinWorks does not control the server launch flags for a user's runtime, the UI shows the adapter as active in SkeinWorks and tells the user how to load it, rather than claiming it is applied. This wiring must be verified per runtime during implementation.

---

## 7. Training Suite UI Tab

A new tab beside Benchmark Lab, plain-English throughout.

1. **Cadence & Downtime Controls** — master opt-in switch (off by default), capture on/off, cadence choice, allowed hours, idle-only toggle, resource guard limits, max run duration.
2. **Most-Used Models & Active Adapters** — ranked list with verified-example counts, pin/exclude, trainer support status, active adapter version, "Train now" (manual).
3. **Curated Dataset Inspector** — counts by category/model, exclusion reasons, scrubber status, example review, delete, exclude conversation/workspace, purge all.
4. **Training Run Status & History** — current run progress and loss, paused/aborted reasons, past runs, backend status.
5. **Promotion Gate Results & One-Click Rollback** — A/B results, honesty verdict, plain-English decision, Activate / Keep quarantined / Roll back, link to Benchmark Lab → Compare.

---

## 8. Privacy, Security, and License Requirements

- No outbound network from capture, curation, training, or gating. Trainer process runs offline where enforceable.
- No raw prompts, task logs, training data, skill text, or hashes of them in any telemetry, export, community payload, log line sent elsewhere, or error report.
- Training files 0600 in 0700 directories; symlinks refused (same pattern as existing private-slice storage).
- Injection guard stays on (D147); flagged turns never enter training data; training examples are treated as data, never as instructions to agents.
- Poisoning resistance: only verified successes; per-category caps; gate catches regressions; quarantine by default.
- License audit must confirm: no AGPL components linked or bundled, no trainer vendored, no weights bundled (D135/D136), Apache-2.0 spotless.
- Secrets scrubber must be tested with synthetic keys, tokens, private-key blocks, and backupKey-like phrases.

---

## 9. Implementation Slices

Each slice is new files unless noted; existing wire files get only a small mount/registration change, done after the current Benchmark Lab and release wiring work lands to avoid collisions.

| Slice | Scope | Main new files (proposed) | Verify |
| --- | --- | --- | --- |
| **TS-01 Policy & storage** | Training policy (off by default), validation, storage layout, atomic 0600 writes. | \`backend/cmd/skein-node/trainwire.go\`, \`trainpolicy.go\` + tests | Unit tests: defaults off, bad values refused, permissions, symlink refusal. |
| **TS-02 Task-capture ledger** | Opt-in capture of completed tasks with model, category, outcome and guard flag. Needs a small hook where tasks complete. | \`backend/internal/node/traincapture/\` + tests | Capture off writes nothing; on writes expected fields; no network. |
| **TS-03 Curation & scrubber** | Qualification, exclusions, secret scrubber, PII placeholders, dedupe, caps, replay mix, held-out split, inspect/delete/purge routes. | \`backend/internal/node/traindata/\` + tests | Synthetic secrets always dropped; flagged injections excluded; purge removes all. |
| **TS-04 Model ranking & downtime scheduler** | Most-used ranking, pin/exclude, cadence, idle/window checks reusing scheduler signals, heavy-job lock, resource guard. | \`backend/cmd/skein-node/trainsched.go\` + tests | Never runs when busy, outside window, trainer missing, or below threshold. |
| **TS-05 Trainer backend interface & runner** | Backend interface, fake backend, Unsloth external-process backend, probe, unsupported-architecture status, adapter metadata, base-hash check. | \`backend/internal/node/trainer/\` + tests | Fake backend end-to-end; command built without shell; base hash mismatch aborts. |
| **TS-06 Promotion gate** | A/B runner using existing bench + honesty runners with adapter switching, rule evaluation, quarantine, activation, rollback. | \`backend/cmd/skein-node/traingate.go\` + tests | Rule table tests incl. veto blocks, inconclusive blocks, regression quarantines; rollback restores previous. |
| **TS-07 Training Suite UI tab** | Five panels in §7, API client, mock routes. | \`frontend/src/pages/TrainingSuite*.tsx\`, \`frontend/src/lib/nodeTrainingApi.ts\` + tests | Component tests; off-by-default visible; plain-English gate reasons. |
| **TS-08 Benchmark Lab Compare integration** | Adapter identity in history, base vs adapter comparison. | Small additions to Benchmark Lab history/compare | Compare shows adapter badge; Track separation preserved. |
| **TS-09 Audits & live proof** | Privacy audit, license audit, buildcheck, full Go tests, frontend build; then one real training run on a user-provided trainer. | Reports only | All audits pass; live run documented honestly, including unsupported models. |

Live proof (TS-09) is the first point at which any claim that training works on real hardware can be made.

---

## 10. Open Decisions for the Owner

1. **After an adapter passes the gate, should it activate automatically or wait for one click?** *(Decided 2026-12-19)*
   **Decision:** User-defined activation mode. Default is `manual_review` (shows a full old-vs-new side-by-side Benchmark Lab + Honesty comparison card with an "Ask Advisor" / discussion hook so the user reviews and approves activation). Opt-in is `auto_promote_on_pass` (automatically activates a newly trained LoRA adapter when it beats or matches baseline on Benchmark Lab and passes the Honesty Battery with zero confirmed vetoes, always keeping one-click rollback to the previous adapter).
2. **Which trainer should the user install?** The installed llama.cpp builds cannot train LoRA adapters, and upstream llama.cpp finetuning rewrites full FP32 models. The working late-2026 option is Unsloth's Apache-2.0 core GGUF training (a Python stack the user installs).
   *Proposed default:* support the Unsloth Apache-2.0 core as the first external backend, never bundled or auto-installed, with the pluggable interface ready for others.
3. **Should older chats from before opt-in be usable as training data?** They lack the model and outcome labels needed to judge them.
   *Proposed default:* no automatic mining; offer a manual "review and import selected conversations" step later, where the user marks which answers were good.

---

## 11. User-Defined Privacy, Retention, Storage Cap & Community Sharing Controls (2026-12-19)

Because local task data is sensitive and over-anonymizing can reduce training usefulness, the user controls all five dimensions directly in the Training Suite:

1. **User-Defined Data Scope**
   - Policy fields: `opted_in_categories` (e.g., `coding`, `writing`, `research`, `general`, `chat`; empty by default / opt-in only), `opted_in_bots`, and `exclude_bots`.
   - Individual stored items can be inspected (privacy-safe metadata only, never raw prompts) and removed one at a time via `DELETE /v1/training/dataset/{id}`.
2. **User-Defined Anonymization Level (`anonymization_level`)**
   - `strict` *(default)*: scrubs personal names, emails, home directory paths, IPv4 addresses, and phone numbers.
   - `balanced`: preserves project/code paths and technical terms for maximum coding usefulness while scrubbing emails, IPs, and phone numbers.
   - `local_only_minimal`: keeps personal context intact for maximum local usefulness; stamps every captured item, dataset manifest, and trained adapter with `local_only: true` and blocks one-click public community sharing.
   - **Invariant:** high-risk secrets (passwords, private key blocks, API tokens, and `backupKey` recovery phrases) are **hard-blocked at every level**, including `local_only_minimal`.
3. **Post-Training Retention & Browser-History-Style Time-Range Purge**
   - Policy `retention_mode`: `purge_after_run` (deletes captured items for the trained model and the run's exported JSONL immediately after a completed run), `expire_days` (with `retention_days`), or `keep_local`.
   - Endpoint `POST /v1/training/dataset/purge` accepts `{ "range": "last_hour" | "today" | "last_7_days" | "last_30_days" | "older_than_days" | "all", "days"?: number }` and returns `{ "deleted": N, "remaining": M, "bytes_remaining": B }`.
4. **User-Set GB Storage Cap ("Overflow" Mode) with Strongest-Model Curation**
   - Policy `storage_cap_gb` (`0` = unlimited; default `2.0` GB) and `overflow_mode`: `drop_oldest` or `rank_by_usefulness` *(default)*.
   - When stored bytes exceed the cap under `rank_by_usefulness`, the node's `Curator` calls the strongest available ready local model over loopback HTTP (`127.0.0.1` / `localhost` only) to score usefulness in `[0.0, 1.0]`, with a deterministic `HeuristicCurator` fallback (verified outcome, substantiveness, vocabulary diversity, recency, non-duplication) when no local model is running. Lowest-scoring examples are evicted until under cap and a `CurationAudit` summary is recorded.
5. **Easy "Share Adapter with Community" Release Bundle**
   - Endpoint `POST /v1/training/adapters/{id}/community-bundle` checks that the adapter passed Benchmark Lab + Honesty Battery with zero confirmed vetoes **and** was not trained under `local_only_minimal` (refusing `local_only` adapters with HTTP 409 so personal context is never leaked).
   - Generates a clean local export bundle under `<stateDir>/training/community-bundles/<adapter_id>/` containing `README.md` (model card with before-and-after benchmark win deltas), `benchmark-card.json`, and `adapter-metadata.json` (base model, quantization, SHA-256 hashes, Apache-2.0 license compatibility note, `raw_training_data_included: false`).

