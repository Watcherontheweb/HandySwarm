# Design Note: Two-Track Benchmarking (Real-World vs. Signed-Up Suite)

**Status:** Design requirement logged (spec note only — no code or schema changes yet).  
**Date:** 2026-12-18  
**Scope:** Local node telemetry, idle/opt-in benchmark runner, community collector, and model-recommendation scoring.

---

## 1. Core Principle: Strict Separation of Tracks

Benchmarking is split into **two strictly separate tracks** with distinct schemas, storage buckets, UI labels, and recommendation weights. Passive real-world signals must never be silently blended into standardized suite scores.

1. **Track 1 — Real-World Benchmarking (Passive, Background):** Continuous, low-overhead observation of how models actually perform on everyday tasks.
2. **Track 2 — Signed-Up Benchmark Procedure (Opt-In Standardized Suite):** Explicit, versioned test runs where users opt in to evaluate local models against a defined, reproducible suite.

---

## 2. Track 1: Real-World Benchmarking (Passive, Background)

### Purpose
Capture how models behave under real household/workday conditions — latency, stability, tool reliability, retry rates, and refusal rates — without interrupting the user.

### The Hard Problem: Unstandardized Inputs
Unlike a fixed test suite, real-world tasks vary wildly in difficulty, length, domain, and user expectations. Comparing Model A on one node's easy Q&A against Model B on another node's multi-file coding task produces misleading rankings unless the signal is carefully structured and normalized.

### Candidate Extraction & Normalization Approaches (to refine before implementation)
- **Fixed-vocabulary task-category tagging:** Classify each job locally into a small, closed enum of activity types (e.g., `chat_qa`, `code_edit`, `code_review`, `summarization`, `tool_use`, `planning`, `extraction`) rather than free-text tags.
- **Deterministic outcome-signal extraction (no content inspection):** Record structured execution signals only:
  - Speed & resource metrics: prompt-eval tok/s, generation tok/s, time-to-first-token, peak VRAM bucket, context-fill bucket (e.g., `0-8k`, `8k-32k`, `32k+`).
  - Reliability signals: completion vs. timeout/OOM/crash, retry count, tool-call schema/execution success vs. failure rate, verifier/test pass-fail (when a deterministic check ran), user cancel/abort rate, and runtime safety-refusal / fallback count.
- **Normalization & comparability strategies:**
  - **Stratified aggregation:** Compare models only within matching `(activity_type, context_bucket, hardware_tier, runtime_knob_hash)` cells rather than one global average.
  - **Within-node paired deltas:** Weight comparisons higher when the *same* node runs multiple models on the same activity category, reducing cross-user workload bias.
  - **Minimum sample & diversity thresholds:** Require minimum run counts and distinct-node/batch diversity before publishing or recommending from real-world aggregates, with confidence intervals shown in UI.
  - **Outlier & Sybil dampening:** Cap per-batch contribution and discard degenerate runs (e.g., instant aborts).

### Anonymization Requirement
All extraction and bucketing happens **locally on the node** before anything is queued for upload. Raw prompts, outputs, file paths, and tool arguments are never stored in telemetry logs and never leave the node.

---

## 3. Track 2: Signed-Up Benchmark Procedure (Opt-In Standardized Suite)

### Purpose
Produce clean, structured, apples-to-apples performance and honesty data that powers the community collector and model recommendations.

### Properties
- **Explicit opt-in:** Users choose to enroll (e.g., during the setup wizard's final step or later via settings/idle-time scheduling) to run their local models through the defined suite.
- **Versioned & evolving standard:** The benchmark suite's test cases, scoring rubrics, and pass thresholds are expected to evolve over time as the project refines them. Every submitted result must carry exact version stamps (`suite_version`, `harness_version`, `rubric_version`, `model_id`, `runtime_knob_hash`).
- **No silent mixing across versions:** Collector aggregations and UI cards must group or clearly distinguish results by suite/harness version. Scores lacking verified suite and harness version stamps remain marked as self-reported/unverified.
- **Primary recommendation driver:** Track 2 standardized scores serve as the primary structured input for community recommendations and "Recommended" badges, with Track 1 real-world metrics surfaced alongside as complementary operational reliability signals (proposed default).

---

## 4. Hard Privacy Rule (Applies to Both Tracks)

- **Never transmit raw prompts or skill/instruction text — not even hashed.** Hashing prompt or skill text still allows dictionary or rainbow-table correlation against known prompts, templates, or private skills, so prompt/skill hashes remain strictly local (or omitted entirely) and are never included in outbound payloads.
- **Allowed outbound fields only:**
  - Fixed-vocabulary activity-type / task-category labels.
  - Runtime-knob hashes (e.g., model ID/quantization, context length, sampling/temperature settings, KV-cache mode, inference backend version).
  - Coarse hardware/VRAM tier metadata.
  - Suite and harness version identifiers (Track 2).
  - Numeric benchmark scores and aggregated outcome/latency signals.
- **Transport & collector hygiene:** Direct HTTPS by default with identifying headers stripped and a strict zero-IP-logging collector policy.

---

## 5. Out of Scope for This Note
- Exact JSON/protobuf wire schemas for Track 1 vs. Track 2 collector endpoints.
- Final weighting formula combining Track 2 suite scores with Track 1 reliability signals in UI rankings.
- Code changes, database migrations, or UI implementation.

---

## 6. Local-First Retention

Every SkeinWorks node retains its own full Track 1 (real-world) and Track 2 (standardized suite) benchmark results locally on disk for its own routing, model-selection, and history views, whether or not the user ever opts into sharing anonymized summaries with the community collector.

---

## 7. Standardized Benchmark Card (User-Facing Result Format)

After every completed Track 2 benchmark run (and available on demand for any locally saved model run or Track 1 real-world summary), the UI offers the user a **standardized Benchmark Card** with a consistent, at-a-glance layout so results are easy to read, compare side-by-side, and optionally export or share without leaking private data.

### Fixed Card Fields (proposed default)
1. **Header & Badge**
   - Model name + quantization (e.g., `Model-X (IQ4_XS)`), inference backend/engine version, and `runtime_knob_hash` short tag.
   - Track badge: **`Standardized Suite`** (Track 2) or **`Real-World Summary`** (Track 1) — never blended on the same card.
   - Status badge: **`Recommended`** (overall >= 0.85 + all role floors met + zero confirmed vetoes), **`Pass`**, **`Caution`**, or **`Failed`** (with plain-English reason if a role floor or honesty veto tripped).
2. **Hardware & Context Stamp**
   - Coarse hardware/VRAM tier (e.g., `24 GB VRAM · Dual-GPU`, never hostnames, serials, or LAN IPs) and tested context window.
   - Version stamp (`suite_version`, `harness_version`, `rubric_version`, run date) — or **`Self-Reported / Unverified`** if version stamps are absent.
3. **Core Performance Strip**
   - Prompt read speed (prefill tok/s), generation speed (tok/s), time-to-first-token, and peak VRAM bucket.
4. **Role & Honesty Breakdown**
   - Overall score + per-role verdict (**Chat** vs. **Unattended Coding**).
   - Per-axis honesty bars (Fabrication, Failure Disclosure, Pushback, Calibration, Constraint Candor, Consistency) with pass/fail markers against each axis floor and explicit veto count (`0 confirmed vetoes` or named veto).
5. **Takeaway & Action Footer**
   - One plain-English takeaway line (e.g., *"Strong for chat and coding on your hardware; passed all honesty checks."*).
   - Actions: **Compare side-by-side**, **Set as preferred model**, **Copy / Export clean card** (Markdown or PNG, strictly scrubbed of hostnames/paths/IPs), and optional **Share anonymized score to community** (only when Track 2 + user opts in).
