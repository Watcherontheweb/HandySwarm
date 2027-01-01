# Safety-Refusal-Aware Routing in Chunker & Planner (Design Note)

Status: Design-only requirement note (Dec 18, 2026). No code changes yet.
Product name is read from `brand.ProductName`.
Applies to `backend/internal/node/swarmdecomp/`, `backend/internal/node/planner/`, `backend/internal/node/placement/`, and `backend/internal/node/inventory/`.

## 1. Purpose

When the chunker and router assign jobs or sub-tasks to models across the swarm, detect tasks that a standard safety-aligned model would likely refuse (false refusals on legitimate user work such as dual-use security analysis, dark/mature fiction, or blunt technical troubleshooting) and route those chunks to a user-designated **abliterated** (uncensored / low-refusal) local model instead of wasting turns on a standard model that will block them.

## 2. Non-Negotiable Security Boundary

- **Model selection only — never policy bypass.** Routing a chunk to an abliterated model changes *which model generates text*, never *what the node allows to happen*.
- Every job still passes through the exact same hard boundaries in `skein-node`:
  - Tool gating & argv canonicalization (`toolpolicy`)
  - Sandboxed execution (`runner` with `os.Root` + empty-env allowlist)
  - Prompt-injection halting (`injectguard`)
  - Egress firewall & per-task grants (`egress`, `egressproxy`)
  - Signed approval cards, council review, and spend caps (`approvalctx`, `policy`)

## 3. Detecting Refusal Likelihood (Three Signals)

1. **Pre-dispatch heuristic categories (chunker/planner):** Lightweight local topic/intent classification (plus optional user-set task hint) that flags chunks likely to trigger false refusals on heavily safety-filtered models before dispatch.
2. **Model-declared & observed capability flags (`inventory` / `placement`):** Each configured model carries a refusal-profile tag (`standard` vs. `low_refusal` / `abliterated`), declared by the admin and optionally updated from local benchmark observations.
3. **Runtime refusal fallback signal:** If a standard model returns a recognizable refusal boilerplate instead of completing the chunk, the router records a refusal signal and can re-route that chunk once to the designated abliterated model slot instead of retrying the same refusing model.

## 4. Configuring the Abliterated Model Slot

- **Explicit admin slot:** The household admin explicitly assigns one or more local models to the `abliterated` / `low_refusal` slot in node placement settings (empty/off by default until configured; never falls back to a cloud API silently).
- **Honesty & quality gates still apply:** Low refusal does not exempt a model from the Model Honesty Battery (`internal/node/honesty`) — an abliterated model still has to meet the role's honesty and non-tampering standards (especially for unattended coding).
- **Profile scoping:** Household access/parental rules (e.g., restricted or kids' profiles) can prohibit routing to the abliterated slot even when one is configured.

## 5. Open Design Questions (TBD)

- Should routing default to **runtime-refusal fallback first** (try best model, re-route only if refused) or **pre-dispatch heuristic routing** (skip straight to the abliterated slot on flagged categories)?
- Should the UI show a small subtle indicator when a chunk was routed to the abliterated slot?
- How should refusal-rate observations feed into local routing preferences without ever leaving the household node?
