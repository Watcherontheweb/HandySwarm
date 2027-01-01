# Cross-Machine Job Orchestration

## Core Direction

Orchestrating work across paired machines is the core purpose of HandySwarm.

- **Multiple machines are the normal case; one machine is the fallback.** Every orchestration path — review jobs, coding jobs, chunked pipelines, and the Team Board — places work across available paired machines first and falls back to the local machine only when no suitable remote peer is available.
- **Capability-aware placement.** Placement considers what each machine can handle: context window, speed (tokens/sec), available VRAM/RAM, free slots, idle state, and device class. Small machines receive small jobs; larger jobs go to larger machines. The capability model explicitly leaves room for phones and older laptops as future lightweight worker nodes.
- **No silent cloud fallback.** Placement never silently routes a local-swarm job to a cloud provider.

## Wire Protocol & Authentication

Remote jobs ride over HandySwarm's existing authenticated peer links:
- **Authority-log / Tailnet peers (nodelink):** `/sync/v1/jobs/{start,status,result,cancel}`, protected by Ed25519 key pinning, Whois verification, rate limiting, and single-use server-issued challenge nonces.
- **LAN-paired peers (lanPeerManager):** `/lan/v1/jobs/{start,status,result,cancel}`, protected by Ed25519 signatures over request method, path, timestamp, and single-use replay nonce.

Jobs are asynchronous (`start` -> `status` -> `result` / `cancel`) so long model runs are never constrained by short HTTP request timeouts.

## Security & Limits

1. **Explicit receiving consent:** A machine refuses remote jobs unless its owner has enabled `accept_remote_jobs`.
2. **Owner limits:** Receiving machines enforce allowed models, maximum prompt/file size, maximum wall time, and maximum concurrent jobs (default 1 per local model server).
3. **Children / minor restrictions:** Minor principals cannot dispatch remote jobs beyond their existing permissions.
4. **Local-only secrets:** Model API keys stay in the local keystore of the machine that owns the model and are never transmitted in job requests or responses.
5. **Cancellation:** `cancel` aborts the active model request context immediately on the receiving machine.

## Reliability & Failover

- Each unit carries an idempotency `job_id`. Re-submitting the same `job_id` to the same machine returns the existing job record rather than running it twice silently.
- If a machine disconnects, times out, restarts, or returns empty/malformed output, the dispatcher retries or moves the unit to the next eligible machine with an incremented `attempt`, returning full provenance (`machine_id`, `machine_label`, `model`, `model_family`, and `evidence`).

---

## 7. Addendum: Pairing Flow, Opt-In UX, and Phones / Older Laptops Gap Analysis

### Reusing Existing Pairing (Swarm Page > Add a Computer)
- No hardcoded machines, addresses, model names, or keys anywhere in the product.
- Pairing reuses `SwarmOverviewPage.tsx:124` (`Add a Computer` -> `AddComputerModal.tsx` -> `lanPeerManager` in `lanpeer.go`) plus existing Tailnet/`nodelink` pairings.
- `gate89.live()` is fed dynamically from paired LAN + Tailnet peers plus this computer (deduped by canonical node ID), and `gate89.policy()` is fed from real settings.
- Receiving opt-in (`accept_remote_jobs`, off by default) is surfaced in plain words on the Swarm page and in the pairing flow with allowed models and a concurrent job limit; senders show `Paired, but not accepting work` when a peer has not opted in.
- Unpairing immediately causes the receiver to refuse that sender and cancels/moves active work.

### Can a Phone or Older Laptop Join Through "Add a Computer" Today?
- **Older laptop (Linux/Windows/macOS): Partially YES today.** It can run `skein-node` (`-headless` or desktop) and pair via `Add a Computer` over LAN. **What is missing for good older-laptop support:**
  1. Capability-aware placement fields (`ContextTokens`, `TokensPerSec`, `VRAMBytes`, `RAMBytes`, `DeviceClass`) so small/CPU-only laptops only receive small jobs.
  2. Battery/charging state reported in `lanStatusPayload` and enforced via real `policy.Settings` (currently `gate89.policy()` is stubbed empty).
- **Phone (Android/iOS): NO today.** Exactly what is missing (not built in 0.1):
  1. No mobile `skein-node` worker app/service serving `/lan/v1/*`, Ed25519 identity, UDP LAN discovery beacon, and local model bridge.
  2. No QR-code / deep-link pairing in `AddComputerModal.tsx` (currently 6-char code + manual address entry).
  3. No mobile background-execution / charging-only / thermal-throttling lease model (mobile OSes suspend background TCP listeners, so phones will need pull-based work leasing or foreground/charging-only mode).
  4. No `device_class` (`desktop`/`laptop`/`phone`), battery, or thermal fields in peer status and placement (we add extensible `DeviceClass` and capability fields to `placement.Candidate` and `lanStatusPayload` in Slice 1 so phones and older laptops fit cleanly later).

### Revised Estimate (Agent Time)
- **Slice 0 (Interface, Spec & Roadmap):** Done (`4fca7c8`).
- **Slice 1 (Remote job route, security gate, live `gate89.live()`/`policy()`, capability-aware placement, Swarm page opt-in UI, dynamic join/leave/offline/model-change tests, and live UI-paired proof):** ~60–75 min (~750–950 lines).
- **Slice 2 (Coding job with files, worktree, tests & cross-family checker):** ~45–60 min (~400–550 lines).
- **Slice 3 (Team Board on the same path with model keys):** ~30–40 min (~200–300 lines).

## Per-Paired-Machine Permissions & Audit Logging

- Permissions are stored **per paired machine**, never as one global switch for the whole computer. Each permission is independent and **off by default**:
  1. `send_jobs`: whether this paired peer may submit remote jobs to this machine.
  2. `see_models`: whether this machine reports its models/capabilities to that peer. When off, the sender displays that plainly and never guesses models for placement.
  3. `control_models` (stored now for zero-migration future use; no UI control until implemented): whether this peer may request model start/stop/swap via a separate route group (`/sync/v1/models/*`, `/lan/v1/models/*`).
- Unpairing a machine removes all of its permissions at once, refuses further requests immediately, and cancels or moves active work.
- The receiving machine checks permissions on every request and has the final say; refusals include a plain reason the sender can display.
- Both sender and receiver log who asked, what ran, and the result (`peer_node_id`, `job_id`, `model`, `status`, `reason`, `duration_ms`), with **no prompt contents and no secrets**.

## Future Remote Model Swaps (Design Note — Not Yet Built)

- Each machine starts and stops only its own models through its own lifecycle manager.
- A peer's request may name only a configured model profile on the receiving machine — never a program path, launch arguments, or an address.
- Models started outside HandySwarm are reported as externally managed and are never stopped unless their owner explicitly hands them over.
- The receiving machine performs its own busy, queue, and hardware-fit checks, gated behind a separate peer capability/version field so older nodes refuse cleanly.
