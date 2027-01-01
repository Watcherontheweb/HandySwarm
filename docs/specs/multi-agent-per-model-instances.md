# Agent-Centric Multi-Agent Concurrency & Swarm Brain Assignment (Spec Note & Codebase Audit)

Status: Design requirement + codebase audit (Dec 18, 2026). No code changes yet.
Product name is read from `brand.ProductName`.
Audited against `backend/internal/node/dock/` (`contract.go`, `core.go`, `modelendpoint.go`, `profiles.go`, `handoff.go`, `mcpgateway.go`, `policyproxy.go`).

## 1. Two Operating Modes (Agent-Centric Framing)

1. **Default Mode — One Agent, Many Models (Dynamic Swarm Brain):**
   - The swarm runs many models across the household's machines.
   - By default, a **single docked agent** dynamically takes control of whichever model is currently the strongest and most available across the swarm as its brain, routed automatically by the node's planner and placement layer.
2. **Multi-Agent Mode — Multiple Independent Agents Concurrently:**
   - Users can also run **multiple independent agents at the same time** (either different adapters such as Hermes and OpenClaw, or separate instances of the same adapter type).
   - In multi-agent mode, each independent agent is explicitly assigned its own model ("brain"), with its own isolated state, sandbox/profile directory, bearer token, and grants.
   - Every concurrent agent still passes all model calls, tool calls, outbound traffic, spend caps, and sensitive actions through `skein-node`'s policy proxy, MCP gateway, egress firewall, and signed approval engine.

## 2. Codebase Verdict: What Already Exists vs. What Needs Building

### Already Built (`backend/internal/node/dock/`)
- **Default one-agent-many-models routing (`modelendpoint.go`):** Already matches the default pattern — `modelEndpoint` does not hard-bind an agent to one model; it authenticates the agent by bearer token and forwards requests with `agentID` to the G8 `Router` / placement pool, which picks the best available model across the swarm.
- **Multi-agent process registry & isolation (`core.go`, `mcpgateway.go`, `policyproxy.go`, `profiles.go`, `handoff.go`):** `dock.Core` already supports multiple concurrent headless agent processes keyed by `agent` ID (each with its own `0700` sandbox dir, loopback listener, egress proxy env, and bearer token), per-`agentID` tool grants/spend caps/signed approvals, and multi-agent rooms/handoffs.

### What Needs Building for Explicit Multi-Agent Mode
1. **Per-agent brain assignment (`agent_instance_id -> model` binding):** Add an explicit mode/binding option in `modelEndpoint` + `placement` so an agent can be set to either *dynamic swarm routing* (default) or *pinned to a specific assigned model* (multi-agent mode).
2. **Separate `adapter_type` from `instance_id`:** `dock.Core` blocks duplicate `agent` IDs (`ErrAlreadyRunning`). Add first-class instance spawning so one installed adapter (e.g., Hermes) can run as multiple independent instances (`hermes-1`, `hermes-2`), each with its own sandbox dir, loopback port, bearer token, and assigned brain.
3. **Concurrent slot coordination:** Ensure `gateway/admission.go` and `placement` cleanly arbitrate concurrent demand when multiple pinned agents and dynamic-routing traffic share the swarm.
4. **Agent Dock UI:** Surface the default single-agent dynamic-swarm view cleanly, plus an explicit multi-agent mode UI to spawn additional agent instances and assign each agent its own model.
