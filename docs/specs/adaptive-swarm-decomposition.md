# Adaptive Swarm Sizing, Task-General Decomposition, and Self-Refining Pipeline

Status: Draft specification (implemented in `backend/internal/node/swarmdecomp`)

## 1. Problem Statement

Earlier SkeinWorks orchestration briefs assumed small, fixed-context local workers:

1. **Fixed context ceilings (`262144` tokens):** Rejecting or capping workers above 256K tokens artificially cripples rigs running 1M, 2M, or 4M+ context models.
2. **Hardcoded "large job" routing cutoffs (`32768` tokens):** Treating any job above 32K tokens as a "large job" forces unnecessary splitting and routes modest jobs exclusively to the single largest worker, even when the entire configured swarm has 1M+ context windows.
3. **Static chunk budgets (`150` lines / `24000` bytes) and Go-only hard-cut splitting:** Splitting single files at `func ` or blank lines with `[cut]` markers breaks down on non-Go languages, prose, research corpora, tabular/CSV data, and mixed multi-file jobs.
4. **Static pipeline mechanics:** Model routing alone cannot fix recurring seam mismatches, cross-chunk contradictions, output truncations, or excessive revision loops caused by poor chunking, weak shared-context contracts, or mismatched coordination patterns.

This specification defines three coupled pillars that replace those fixed limits with swarm-capacity-aware sizing, intelligent task-general decomposition under fail-closed deterministic guardrails, and a logged, bounded, reversible self-refining pipeline.

---

## 2. Pillar 1 — Swarm-Capacity-Aware Sizing

### 2.1 Worker Pool Validation & Lifted `NCtx` Ceiling
- Each registered worker carries:
  - `ID` (unique, `^[a-z0-9._-]{1,32}$`)
  - `Role` (`coder`, `checker`, `planner`, `general`)
  - `NCtx` (actual context window in tokens)
  - `OutputReservation` (tokens reserved for completion output; must satisfy `0 < OutputReservation < NCtx`)
  - `CapabilityScore` (relative reasoning/planning strength for selecting the strongest planner)
  - `Awake` (liveness state; asleep workers are skipped)
  - `Endpoint` (validated IP literal + port when remote; hostnames and unspecified addresses rejected)
- **Context bounds (proposed default):**
  - `MinNCtx = 2048` tokens
  - `DefaultMaxNCtx = 16_777_216` tokens (16M sanity ceiling, configurable per pool via `PoolConfig.MaxNCtx`, replacing the legacy `262144` hard cap)
- **Hard context-window invariant:** A worker may **never** be assigned a unit where:
  ```
  system_tokens + shared_contract_tokens + unit_payload_tokens + output_reservation > worker.NCtx
  ```
  This check is non-negotiable and fail-closed.

### 2.2 Swarm-Relative Routing Tiers (Replacing Hardcoded `32768`)
Routing tiers are derived dynamically from the awake, eligible workers in the user's configured pool:

- Let `usable(w) = w.NCtx - w.OutputReservation - overhead`, sorted ascending across awake workers as `U_min <= ... <= U_median <= ... <= U_max`.
- **Tier Small:** `need <= 0.50 * U_min` (proposed default) — any eligible worker fits comfortably; pick the smallest-usable worker that fits to keep large-context workers free.
- **Tier Medium:** `0.50 * U_min < need <= U_median` (proposed default) — pick the smallest awake worker whose usable budget fits `need`.
- **Tier Large:** `U_median < need <= U_max` (proposed default) — route to the smallest worker in the upper half of the pool that fits whole (or the largest-context worker when only it fits).
- **Tier Overflow:** `need > U_max` — cannot fit whole on any single worker; decomposition is mandatory.

On a 1M-context swarm (`U_min = 900K`, `U_max = 1.9M`), a 120K-token job is **Tier Small** and passes through whole without splitting. On a 32K/64K swarm, the same 120K-token job is **Tier Overflow** and decomposes automatically.

### 2.3 Dynamic Chunk Budgets & Whole-Job Pass-Through
- For any worker `w`, the usable payload budget for a single unit is:
  ```
  UsablePayloadTokens(w) = floor(w.NCtx * WholeJobFitRatio) - SystemPromptTokens - SharedContractTokens - w.OutputReservation
  ```
  where `WholeJobFitRatio` is a tunable ratio bounded in `[0.50, 0.95]` (proposed default `0.85`).
- **Whole-job pass-through:** If the entire job's estimated token count fits within `UsablePayloadTokens(w)` of an eligible awake worker (and the task class does not explicitly require multi-stage splitting), the pipeline emits a **single whole-job unit** with zero artificial splitting.
- **Dynamic byte/line equivalents:** Fallback splitters derive byte budgets directly from `UsablePayloadTokens(w) * BytesPerToken` (proposed default `3.5` bytes/token for code, `4.0` for prose, `3.0` for dense tables) rather than hardcoded `150` lines or `24000` bytes.

---

## 3. Pillar 2 — Intelligent, Task-General Decomposition

### 3.1 Supported Task Classes
The decomposer classifies and handles all major work types:
- `code`: Any programming language (Go, Python, JavaScript/TypeScript, Rust, C/C++, Java, SQL, Shell, etc.) using language-aware structural boundaries (top-level declarations, classes, functions, impl blocks, modules) rather than Go-only `func ` matching.
- `prose`: Documents, specifications, essays, and long-form writing split along heading hierarchy (`#`, `##`, `###`) and paragraph boundaries.
- `research`: Multi-source literature, notes, transcripts, and evidence corpora split by source/topic boundaries with citation-preserving shared contracts.
- `table`: CSV, TSV, and Markdown tables split by row groups while **repeating the header row** in every chunk so no unit loses column schema.
- `mixed`: Multi-file jobs combining code, docs, configs, and data, grouped by file/module cohesion and dependency order.

### 3.2 Strongest-Available-Model Planning
- At project/job start, the pipeline selects the **strongest awake worker** in the pool (ranking by `CapabilityScore` descending, breaking ties by `NCtx` descending, then `ID` ascending for determinism).
- That planner worker receives a bounded job manifest (file paths, sizes, task class, structural outlines, target worker pool budgets, and current tuned hints) and returns a structured `DecompositionPlan`:
  - `Units`: ordered work units, each with `ID`, `Title`, `TargetWorkerID`, `Items` (file/span references), `PayloadTokens`, `SharedContract`, `DependsOn` (DAG edges), and `MergeHint`.
  - `CoordinationMode`: `whole`, `parallel`, `staged`, or `checkpointed`.
  - `RecombineStrategy`: how outputs stitch back together (e.g., `concat_ordered`, `file_patch_merge`, `table_union_dedup_header`, `section_synthesis`).
  - `SharedContract`: global definitions, interfaces, terminology, or schema invariants shared across units.

### 3.3 Deterministic Fail-Closed Guardrails & Fallback Splitter
Every planner-produced `DecompositionPlan` must pass deterministic Go validation before execution. Validation fails closed on any violation:
1. **Non-empty & complete coverage:** Every input item/file must be covered by at least one unit; zero empty units.
2. **Strict context fit:** For every unit `u` assigned to worker `w`, `SystemTokens + ContractTokens(u) + PayloadTokens(u) + w.OutputReservation <= w.NCtx`.
3. **Contract completeness:** Multi-unit plans must carry a non-empty `SharedContract` and valid `RecombineStrategy`.
4. **DAG acyclicity:** `DependsOn` references must exist and form a strict DAG (Kahn's topological sort check).
5. **Valid coordination mode:** Must be one of the known enum values.

If no planner model is available, the planner call errors/times out, or the returned plan fails any guardrail check, the pipeline logs the exact guardrail rejection reason and automatically falls back to the **deterministic task-type-aware splitter**, which itself must pass the exact same validator before returning.

---

## 4. Pillar 3 — Self-Refining, Self-Tuning Pipeline

### 4.1 What Adapts (and What Never Adapts)
The self-refining loop tunes **coordination, splitting, and recombining parameters** per `(TaskClass, SwarmProfile)` key:

| Tunable Parameter | Proposed Default | Safe Bounds | Purpose |
|---|---|---|---|
| `WholeJobUtilization` | `0.85` | `[0.55, 0.92]` | Fraction of usable context before triggering a split |
| `ContractBudgetRatio` | `0.12` | `[0.05, 0.30]` | Fraction of unit budget reserved for shared-context contract |
| `OverlapLines` | `10` | `[0, 60]` | Seam overlap lines between adjacent chunks |
| `SeamStrategy` | `structural` | `structural`, `coarse_module`, `fine_section` | Granularity preference for seam placement |
| `CoordinationMode` | `parallel` | `parallel`, `staged`, `checkpointed` | Execution topology for multi-unit jobs |
| `StitchRule` | `strict_boundary` | `strict_boundary`, `overlap_dedup`, `contract_verify` | Output recombination rule |

**Hard Safety Invariants (Strictly Locked — Never Tunable):**
- `EnforceContextCeiling = true` (prompt + system + contract + output reservation <= `NCtx`)
- `FailClosedValidation = true` (invalid plans never execute)
- `PrivacyRedactionLocked = true` (privacy/redaction gates cannot be weakened)
- `AuthorityBoundaryLocked = true` (approval, egress, and permission checks cannot be bypassed)

Any attempt to mutate a locked invariant or push a tunable parameter outside its hard bounds is rejected with an error.

### 4.2 Structured Outcome Signals
After each run, the pipeline records an `OutcomeSignal`:
- `RunID`, `Timestamp`, `TaskClass`, `SwarmProfile`
- `UnitCount`, `SeamMismatches`, `Contradictions`, `Truncations`, `Retries`
- `RevisionRate` (`0.0..1.0`), `UserOverrides` (count of manual overrides)
- `CompletedCleanly` (`bool`)

### 4.3 Deterministic Tuning Rules, Versioning & Rollback
When enough observations accumulate (proposed default: evaluated per recorded run or batch window):
- **Truncations > 0:** Lower `WholeJobUtilization` (step `-0.05`, floor `0.55`) to give workers more headroom.
- **Seam mismatches > 0:** Increase `OverlapLines` (step `+4`, cap `60`), increase `ContractBudgetRatio` (step `+0.02`, cap `0.30`), and upgrade `StitchRule` toward `overlap_dedup` / `contract_verify`.
- **Cross-chunk contradictions > 0:** Escalate `CoordinationMode` (`parallel` -> `staged` -> `checkpointed`) and increase `ContractBudgetRatio` (`+0.03`, cap `0.30`).
- **High revision rate (`>= 0.35`) or repeated retries (`>= 2`):** Prefer `coarse_module` seams and `staged` / `checkpointed` coordination.
- **User overrides > 0:** Record explicit override cause; tighten `ContractBudgetRatio` slightly and move toward `checkpointed` verification.
- **Sustained clean runs (e.g., `>= 3` consecutive clean runs with zero mismatches/truncations/contradictions):** Gently relax `WholeJobUtilization` (`+0.02`, cap `0.92`) and trim excess `OverlapLines` (`-2`, floor `4`) to reclaim throughput.

Every profile change:
1. Increments a monotonic `Version` integer.
2. Appends an immutable `TuningEvent` entry recording `Version`, `Timestamp`, `TaskClass`, `SwarmProfile`, `Cause`, `MetricsSnapshot`, `Before`, and `After`.
3. Persists atomically through `os.OpenRoot` (mode `0600` files, `0700` directories, temp + fsync + rename).
4. Supports instant `RollbackTo(version)` and `ResetToBaseline()` (which themselves append a logged rollback event so history is never silently rewritten).

---

## 5. Verification Plan
- Unit tests covering:
  - 1M, 2M, and 4M+ `NCtx` workers accepted; below `MinNCtx` and above `MaxNCtx` rejected; `OutputReservation >= NCtx` rejected.
  - Swarm-relative routing tiers across small-context (32K/64K) and large-context (1M/2M) swarms.
  - Whole-job pass-through when job fits on an eligible worker; mandatory decomposition on overflow.
  - Strongest-available-model planner selection, structured plan validation, fail-closed rejection on context overflow / missing coverage / cyclic DAG / missing contract, and deterministic fallback across Go, Python, JS/TS, Rust, prose, research, CSV/Markdown tables, and mixed multi-file jobs.
  - Self-refining tuning responses to truncations, seam mismatches, contradictions, high revision rates, user overrides, and clean-run recovery; strict enforcement of locked safety invariants; atomic persistence across reload; versioned rollback and baseline reset.
- Concurrency safety verified with `go test -race`.

---

## 6. Front-Door Prefilter, Live Detectors, Non-Agent StallWatchdog & Node Wiring

### 6.1 Zero-LLM Front-Door Prefilter (`prefilter.go`)
- Runs deterministically before any planner or chunker call.
- Uses character-class-aware `EffectiveBytesPerToken` (handling non-ASCII/CJK at `1.1 bpt` and minified JSON/CSV/Base64 at `2.0 bpt`) plus optional `ExpansionRatio` scaling on `OutputReservation`.
- Normal jobs fitting within `BypassMargin * WholeJobUtilization` (proposed default `0.80 * 0.85`) bypass the chunker and planner completely (`PrefilterBypassed = true`, `CoordinationMode = whole`).

### 6.2 OpenAI-Compatible HTTP Planner Adapter (`http_planner.go`)
- Speaks `POST <endpoint>/v1/chat/completions` with strict context timeout (proposed default `30s`), `io.LimitReader` bounded reads (proposed default `2 MiB`), markdown-fence stripping, balanced JSON object extraction, and fail-closed fallback to the deterministic splitter on any network/HTTP/timeout/parse/guardrail failure.
- `ValidatePlan` additionally enforces 1D line-range interval tiling (rejecting gaps, tail truncation, or excessive overlap) and caps multi-unit `SharedContract` size at `MaxContractBudgetRatio` (`30%`) of worker `NCtx`.

### 6.3 Live Outcome Detectors & Bidirectional Self-Refining Hysteresis (`detectors.go`, `refine.go`)
- `InspectOutputs` runs during `RecombineAndInspect` to catch:
  - Truncations (`finish_reason=length`, unclosed code fences, comment/string-safe unbalanced delimiters, Python dangling block openers).
  - Seam mismatches (missing unit output, dangling closing braces, mid-clause prose breaks, missing required contract symbols).
  - Contradictions / duplicates (Go receiver-aware method deduplication, duplicate top-level declarations/headings, table column drift).
- `Refiner` ignores `PrefilterBypassed` runs for `CleanStreak`, enforces `RelaxCooldown = 2` after any tightening adjustment, and supports bidirectional de-escalation of `CoordinationMode` and `StitchRule` after `>= 8` sustained clean chunked runs (preventing permanent ratchet deadlock).

### 6.4 Non-Agent StallWatchdog & DiagnosticWakeHandler (`watchdog.go`, `diagnostic_wake.go`)
- Pure deterministic Go watchdog (zero LLM calls while healthy) detecting:
  1. `WakeInProgressStall`: active unit past `ProgressDeadline` (proposed default `10m`) or hitting `MaxStalledRetries` (proposed default `3`).
  2. `WakeFeedStarved`: `in_progress == 0 && runnable_queue == 0 && status != completed/paused/cancelled` sustained past `FeedStarvedGrace` (proposed default `2m`).
- Completed/paused/cancelled projects never wake; per-project cooldown prevents spam; alerts auto-clear on recovery/completion.
- `DiagnosticWakeHandler` wakes the strongest awake model with a compact `DiagnosisSnapshot` (`requeue_or_replan | retry_worker | escalate_owner`), enforces a hard cap (`DefaultMaxDiagnosisAttempts = 3` per episode + `DefaultMaxLifetimeRetries = 5` Sisyphus loop breaker), and short-circuits deterministically when host telemetry proves `OOMKilled` or `ContextExceeded`.

### 6.5 Live `skein-node` Wiring (`cmd/skein-node/swarmwire.go`)
- Mounted at `/v1/swarm` on the node API behind session PoP authentication (POST-only):
  - `POST /v1/swarm/plan`
  - `POST /v1/swarm/recombine`
  - `POST /v1/swarm/tuning`
  - `POST /v1/swarm/tuning/rollback` (admin co-owner+ rank enforced)
  - `POST /v1/swarm/watchdog/check`
  - `POST /v1/swarm/watchdog/alerts`


---

## 7. Switchboard Per-Phase Specialty Routing, Fleet Summoning & Engineering Gates

### 7.1 Multi-Phase Zero-LLM Prefilter Detection (`prefilter.go`)
- `JobInput` accepts optional `RequiredCapabilities []string` and explicit ordered `Phases []PhaseSpec`.
- `EvaluatePrefilter` checks explicit phases, explicit multi-specialty tags, and conservative zero-LLM detection of distinct sequential specialty domains in `Objective` (such as `research`, `media_harvest`, `audio_cleanup`, `voice_train`, `code`).
- Multi-phase or multi-specialty jobs never falsely bypass the splitter just because the prompt text is short; single-specialty short jobs continue taking the zero-LLM fast path.

### 7.2 Extensible Capabilities & 3-Step Chunker <-> Switchboard Protocol (`switchboard.go`, `sizing.go`)
- `Worker` carries extensible normalized lowercase capability slugs (`Capabilities []string`, e.g., `code`, `research`, `media_harvest`, `audio_cleanup`, `voice_train`, `checker`, `planner`, `general`) plus optional hardware metadata (`HostID`, `HardwareOffline`, `MaxConcurrency`, `EstimatedWarmupSec`, `VRAMMB`, `RAMMB`, `KVMBPer1KTokens`).
- Specialized phases are **never** silently routed to a generic `general` worker unless that worker explicitly declares the specialty.
- **3-Step Chunker <-> Switchboard Handshake:**
  1. **Batch Model-Type Query (`ResolveJobCapabilities`):** The chunker asks The Switchboard for the best available models on available hardware for the job's required model types (evaluating both awake and configured-but-asleep wakeable workers).
  2. **Hardware-Aware Best-Settings Report & Fleet Summoning (`ModelBestSettings`, `SummonFleet`):** The Switchboard reports each model's exact available settings (`WorkerID`, `HostID`, `NCtx`, `OutputReservation`, `CapabilityScore`, `MaxConcurrency`, `Awake`/`Wakeable`, `EstimatedWarmupSec`) or fails closed with `CapabilityGapError` (`MissingCapabilityGap`) before execution starts. For large parallel jobs (e.g., `coder(s) + checker`), `SummonFleet` balances instance count vs per-instance `NCtx` against host VRAM budgets (proposed default `DefaultFleetMinNCtx = 8192`, `DefaultKVMBPer1KTokens = 0.5`, `DefaultHostMaxSlots = 4`) and automatically selects `CheckerModeLive` on roomy hardware or `CheckerModeBatched` on tight VRAM (caching completed units and scheduling periodic checker swap-ins at proposed defaults `DefaultBatchTriggerUnits = 4`, `DefaultBatchTriggerTokens = 32768`, plus end-of-wave flush).
  3. **Ordered Call-Up Schedule (`ScheduleCallUps`):** Given the validated DAG plan, The Switchboard emits a deterministic wave-ordered `CallUpSchedule` waking models strictly when needed, marking shared-host handoff/standby transitions, and emitting `batched_swap_in` steps when `CheckerModeBatched` is active.

### 7.3 Clean-Room Engineering Gates (Apache 2.0, Zero Telemetry)
- **Per-Unit Git Worktree Isolation (`worktree.go`):** `BuildWorktreeSpec` and `WorktreeManager` isolate parallel coding units on dedicated branches and sandboxed worktree paths with strict path-traversal checks, branch-name sanitization, clean-baseline verification, and create/list/cleanup lifecycle.
- **Verify-Before-Done Gate (`verify_gate.go`):** Units with `VerificationCriteria` (and strict completion checks) fail closed unless live `VerificationEvidence` (check name, exit code `0`, non-empty output digest/summary, timestamp) is supplied.
- **Two-Part Pre-Recombine Review Gate (`review_gate.go`):** `RunPlanPreRecombineReview` enforces (a) Spec Compliance and (b) Quality & Verification before recombination/closure, blocking progress on critical findings.
- **Root-Cause Diagnosis Enforcement (`diagnostic_wake.go`):** `ActionRetryWorker` and `ActionRequeueOrReplan` require a non-empty structured `RootCause` (both deterministic host telemetry and model-diagnosed), preventing blind retry loops.

### 7.4 Additional `skein-node` Routes (`cmd/skein-node/swarmwire.go`)
- `POST /v1/swarm/switchboard/workers` — query Switchboard inventory, batch-resolve `model_types`, negotiate `fleet_request`, or register workers/hosts (admin co-owner+ rank enforced for registration).
- `POST /v1/swarm/review` — run the two-part Pre-Recombine Review Gate on a plan and unit results.
- `POST /v1/swarm/plan` — supports Switchboard capability gap detection (`422 missing_capability_gap`), optional `hosts` and `fleet_request`, and returns `resolved_models` and `call_up_schedule`.
- `POST /v1/swarm/recombine` — supports optional `enforce_review: true` in addition to automatic `VerificationCriteria` enforcement.

## 8. Hardware-Fit Model Recommendations for Capability Gaps

### 8.1 Recommendation Catalog (`swarmdecomp/recommendations.go`)
- `ModelRecommendationEntry` carries `model_id`, `display_name`, `capabilities`, `min_vram_mb`, `recommended_vram_mb`, `min_ram_mb`, `quantization_note`, `license`, `quality_tier`, `source_url`, and `bundled`.
- Licensing (D135/D136): the catalog is metadata only. Model weights are **never** bundled; every entry explicitly serializes `"bundled": false`, names its upstream license, and gives an upstream `source_url` (built-in entries use scheme-less references such as `huggingface.co/...` so production code carries no external URL literals; signed catalogs may use `https://` URLs, and non-HTTPS schemes are rejected). `ValidateRecommendationEntry` rejects any entry with `bundled: true`, a missing license, or a missing source.
- The built-in **offline baseline catalog** covers `code`, `checker`, `planner`, `research`, `vision`, `speech_in`, `tts`, `audio_cleanup`, `voice_train`, `media_harvest`, and `general`, spanning tight 4-8 GB VRAM / CPU-only setups through 16-24 GB and 48+ GB multi-GPU setups. Non-permissive upstream licenses (for example research-only or custom model licenses) are labeled as such so the user reviews terms before downloading.

### 8.2 Ed25519-Signed Network Catalog Feed
- `SignedRecommendationCatalog` envelope: `algorithm` (must be `ed25519`), `version`, `published_at`, optional `expires_at`, `key_id`, `entries`, and `signature` (base64 or hex).
- The signature covers the canonical JSON of all envelope fields except `signature` (UTC, monotonic-free timestamps; fixed struct field order).
- `VerifyAndLoadCatalog(raw, trustedPubKeys)` is strictly Ed25519-only and **fail-closed**: unknown `key_id`, missing/malformed/invalid signature, any other algorithm, tampered payload, unknown fields or trailing data, `version <= 0`, missing `published_at`, `published_at` more than 24 h in the future, expired `expires_at`, empty catalog, duplicate IDs, or any `bundled: true` entry are all rejected.
- Trusted keys are configured locally in `<stateDir>/swarmdecomp/recommendation-trust.json` (`{"keys": {"<key_id>": "<base64 or hex Ed25519 public key>"}}`). With no trusted keys, no network catalog can be accepted.
- An accepted catalog is persisted to `<stateDir>/swarmdecomp/recommendations.json` with mode `0600` (atomic temp-file rename). On restart it is re-verified against the trusted keys; a persisted catalog that fails re-verification is ignored and the baseline stays active. A signed catalog older than or equal to the active signed version is refused (rollback protection). An accepted signed catalog that later expires falls back to the baseline.
- An accepted signed catalog replaces the baseline catalog as a whole.
- **No phoning home:** the node never fetches catalogs on its own; a catalog arrives only when an administrator submits it via `POST /v1/swarm/recommendations`.

### 8.3 Hardware-Fit Scoring and Ranking
- `RecommendForCapability(capability, hosts []HostBudget, catalog, limit)` scores each catalog entry for the capability against the best online host:
  - `vram_optimal`: host available VRAM >= `recommended_vram_mb`.
  - `vram_tight`: host available VRAM >= `min_vram_mb` (but below recommended).
  - `ram_offload`: CPU-native entries (`min_vram_mb == 0`) whose `min_ram_mb` fits system RAM, or GPU entries that do not fit VRAM but fit in system RAM (`min_vram_mb + min_ram_mb`).
  - `exceeds_hardware`: fits nowhere reported; returned with `runnable: false` and a plain-English reason saying it needs larger hardware. When no online host budget is reported, fit cannot be confirmed and entries are labeled `exceeds_hardware`.
- Each `HardwareFitRecommendation` includes the model entry, `fit_level`, `target_host_id`, `headroom_mb` (negative = shortfall), `fit_reason`, and `runnable`.
- Ranking is strict: `vram_optimal` > `vram_tight` > `ram_offload` > `exceeds_hardware`, then higher `quality_tier`, then ascending `model_id`. `limit <= 0` uses the proposed default `DefaultRecommendationLimit = 3`.

### 8.4 Automatic Gap Enrichment and Routes
- Every `MissingCapabilityGap` returned by `ResolveJobCapabilities`, `SummonFleet`, `CheckPlanCapabilities`, and `/v1/swarm/plan` (`422 missing_capability_gap`) is enriched with `recommendations` (keyed by missing capability) and `recommendation_catalog` (source, version, key). Hosts are the Switchboard's registered hosts, else hosts reported in the request, else the node's registered hosts.
- `GET /v1/swarm/recommendations` (PoP via `X-Skein-Session`, `X-Skein-Pop-Nonce`, `X-Skein-Pop-Sig` headers): lists the active catalog; optional `?capability=<slug>` filters and returns ranked host-fit recommendations; optional `?host_vram_mb=` / `?host_ram_mb=` evaluate against an explicit budget instead of registered hosts; optional `?limit=` (1-50).
- `POST /v1/swarm/recommendations` (PoP in JSON body; admin co-owner+ rank enforced): body `{"catalog": <SignedRecommendationCatalog>}`; verifies the Ed25519 signature against trusted keys before accepting and persisting. Failures return `422` with `no_trusted_catalog_keys`, `catalog_signature_invalid`, `catalog_unknown_key`, `catalog_expired`, or `catalog_malformed`.

## 9. Hardware Efficiency Tricks in Switchboard Fit

Runtime efficiency tricks let a host do more with the same VRAM: larger `NCtx`, extra parallel slots, or a live checker instead of a batched one. They are modeled deterministically in `swarmdecomp/efficiency.go` with conservative multipliers so The Switchboard never overcommits VRAM. Every multiplier below is a **proposed default**.

### 9.1 Trick Catalog

| Trick slug | Effect | Proposed default |
| --- | --- | --- |
| `flash_attention` | Reduces attention scratch overhead; prerequisite for quantized KV caches. Fleet sizing credits back 25% of an assumed 5% overhead share of worker VRAM (about 1.25%). | `FlashAttentionOverheadCredit = 0.25` |
| `kv_quant_q8` | Q8_0 KV cache, effective KV VRAM multiplier 0.55 (conservative vs theoretical ~0.5x). Credited only with `flash_attention`. | `0.55` |
| `kv_quant_q4` | Q4_0 KV cache, effective KV VRAM multiplier 0.35 (conservative vs theoretical ~0.25x). Credited only with `flash_attention`. If both Q8 and Q4 are declared, the less aggressive Q8 factor is used. | `0.35` |
| `basin_kv` | BasinKV / adaptive KV-cache compression, effective KV VRAM multiplier 0.40; stacks with KV quantization. | `0.40` |
| `moe_expert_offload` | Keeps attention, KV cache, and active layers in VRAM while cold MoE experts live in system RAM. Applies only when `is_moe` is true and `moe_active_vram_mb > 0`, `moe_offload_ram_mb > 0`, and host RAM holds the offloaded experts. | n/a |
| `shared_prefix_kv` | Reuses the shared system/contract prefix KV across parallel slots; each slot after the first costs 0.80x KV. | `0.80` |
| `mtp_speculative` | Multi-token prediction / speculative decoding. **Throughput-only**: never reduces VRAM. | n/a |

### 9.2 Safety Bounds (fail-closed)
- Stacked KV multipliers are floored at `MinStackedKVMultiplier = 0.20` (proposed default), and the per-slot effective KV returned by `EffectiveKVMBPer1K` is floored at `base * 0.20 * 0.80` and capped at the base value.
- Unknown or malformed trick slugs are never credited; malformed slugs are rejected on host registration and on the recommendations query.
- `EffectiveModelVRAM` falls back to the full minimum VRAM when the model is not MoE, metadata is missing, or the offload trick is absent.
- A host with no declared tricks keeps the conservative baseline, so all pre-existing behavior and tests are unchanged.
- For catalog recommendations, only an assumed KV-bound share of `min_vram_mb` (1 - 0.75 weights - 0.05 overhead = 0.20, proposed defaults) can be shrunk by KV tricks, so weights that do not fit cannot be "tricked" into fitting.

### 9.3 Declaring Tricks
- `HostHardware` and `HostBudget` accept optional `supported_tricks` and `enabled_tricks`. `supported_tricks`, when non-empty, is an allow-list for `enabled_tricks`; if only `supported_tricks` is set it is used as-is.
- `FleetSummonRequest.enabled_tricks` may restrict (never expand) the host's tricks.
- `Worker` accepts optional `is_moe`, `moe_active_vram_mb`, `moe_offload_ram_mb` for fleet MoE offload sizing; offloaded experts are deducted from the host's remaining RAM.
- Each `SummonedInstance` and the `FleetProfile` report `applied_tricks`, so the chunker and operator can see why a host got a bigger `NCtx`, an extra slot, or kept `CheckerModeLive`.

### 9.4 Recommendations
- `ModelRecommendationEntry` gains optional `is_moe`, `moe_active_vram_mb`, `moe_offload_ram_mb`, `supports_basin_kv`, `supports_kv_quant`, `supports_mtp` (all `omitempty`, so catalogs signed before they existed keep identical canonical bytes).
- `RecommendForCapability` first scores the native fit. If the native fit is not `vram_optimal`, it evaluates applicable tricks: KV tricks (for KV-bound fits) and MoE expert CPU offload (when the model is MoE and host VRAM holds the active part while RAM holds the offloaded experts plus `min_ram_mb`). When tricks improve the fit, the recommendation carries `recommended_tricks` (trick id, summary, effect, prerequisite), `native_fit_level`, and a `fit_reason` naming the tricks. A native `vram_tight` fit that stays tight still lists context-extending tricks.
- When a host declares no tricks, recommendations consider every trick the candidate model supports and state the prerequisite; when a host declares tricks, only those are considered.
- If even with applicable tricks the host lacks VRAM/RAM, the entry stays `exceeds_hardware` with `runnable: false`.

### 9.5 Routes
- Host registration and `hosts` on `POST /v1/swarm/plan` and `POST /v1/swarm/switchboard/workers` accept `supported_tricks` / `enabled_tricks`; `fleet_request.enabled_tricks` is optional. Responses include `applied_tricks` when tricks were credited.
- `GET /v1/swarm/recommendations` accepts optional comma-separated `?supported_tricks=` and `?enabled_tricks=` applied to the evaluated hosts, and returns the `efficiency_tricks` catalog.

## 10. Local Model Lifecycle & Swap Runner

On a single-admin, single-machine (or multi-host) deployment, The Switchboard's ordered `CallUpSchedule` is executed by `ModelLifecycleManager` (aliased `SwapRunner`) in `backend/internal/node/swarmdecomp/lifecycle.go`.

### 10.1 Admin-Configured Launch Profiles (`ModelLaunchProfile`)
- Profiles are registered explicitly by a co-owner+ administrator and validated fail-closed by `ValidateLaunchProfile`:
  - `worker_id` and optional `host_id`: restricted ASCII identifiers.
  - `binary_path`: must be absolute, clean (no `..` traversal segments), a regular executable file on disk, and **never** a shell interpreter (`sh`, `bash`, `dash`, `zsh`, `cmd.exe`, `powershell`, etc.).
  - `base_args`: direct `exec.Command` argv tokens (zero shell execution); null bytes, newlines, and shell metacharacters are rejected.
  - `health_url`: must be loopback-only (`127.0.0.1`, `::1`, or `localhost` resolving strictly to loopback) with an explicit port matching `port` when set; the health HTTP client also enforces loopback-only dialing at connect time.
  - `ctx_flag` / `parallel_flag`: optional strict CLI flag names (e.g., `--ctx-size`, `--parallel`).
  - `trick_flags`: allowlisted flag expansions keyed by known efficiency trick slugs (`flash_attention`, `kv_quant_q8`, `kv_quant_q4`, `basin_kv`, `moe_expert_offload`, `shared_prefix_kv`, `mtp_speculative`). Unconfigured or unknown tricks are never injected.
- **Proposed defaults:**
  - `DefaultStartupTimeoutSec = 60` (proposed default; capped at 600 s).
  - `DefaultShutdownGraceSec = 10` (proposed default; capped at 120 s).
  - `DefaultHealthPollInterval = 100ms` (proposed default).
  - `DefaultHealthRequestTimeout = 2s` (proposed default).
  - `DefaultPortReleaseTimeout = 3s` (proposed default).
  - `DefaultMaxSwapAuditEntries = 256` (proposed default).

### 10.2 Real Process Lifecycle & Wave Swapping
- **`StartModel(ctx, workerID, settings)`:** spawns the configured binary directly into its own process group (`Setpgid: true` on Unix), injects `NCtx`, `ParallelSlots`, and allowlisted `AppliedTricks` flags, and polls `health_url` until HTTP 200 or startup timeout. Early exit, timeout, or context cancellation immediately terminates the process group so no orphan survives.
- **`StopModel(ctx, workerID)`:** sends graceful `SIGTERM` to the process group, waits up to `shutdown_grace_sec`, escalates to `SIGKILL` if stubborn, waits for process exit and loopback port release, and appends a timestamped `SwapAuditEvent` to the bounded in-memory audit log.
- **`ExecuteSchedule(ctx, schedule, phaseRunner)` / `ExecuteScheduleWithSettings`:** executes a Switchboard `CallUpSchedule` wave by wave:
  1. Stops outgoing/standby models on shared hosts **first** so GPU VRAM clears cleanly.
  2. Starts the wave's required models and invokes `phaseRunner(ctx, wave, activeEndpoints)`.
  3. Supports `batched_swap_in` steps (stops active coder, starts checker, runs batch verification, stops checker, and restarts the coder when more waves follow or `flush_at_wave_end` is false).
  4. Always cleans up schedule-started models on completion, phase error, or context cancellation, and `ModelLifecycleManager.Close()` is wired into `skein-node` shutdown so zero child processes leak.

### 10.3 Live `skein-node` Routes
- `GET /v1/swarm/lifecycle/status` (PoP via `X-Skein-Session`, `X-Skein-Pop-Nonce`, `X-Skein-Pop-Sig` headers): read-only snapshot of registered profiles, running models (PID, state, health URL, started time, applied tricks), and bounded swap audit history.
- `POST /v1/swarm/lifecycle/profiles` (PoP in JSON body; co-owner+ admin rank required): validates and registers/updates an admin-configured `ModelLaunchProfile`.
- `POST /v1/swarm/lifecycle/swap` (PoP in JSON body; co-owner+ admin rank required): executes `action: "start" | "stop" | "swap"` with `start_worker_id`, `stop_worker_ids`, and optional computed `settings`.
