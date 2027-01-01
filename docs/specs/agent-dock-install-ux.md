# Agent Dock UI: One-Tap Reference Install & Custom Agent Flow (Design Note)

Status: Design-only requirement note (Dec 18, 2026). No UI or code changes yet.
Product name is read from `brand.ProductName`.
Builds on `docs/specs/gate11-agent-dock.md` and `backend/internal/node/dock/`.

## 1. One-Tap Install Buttons for Reference Adapters (Hermes & OpenClaw)

In the Agent Dock UI, show prominent one-tap install buttons for the two built-in reference adapters: **Hermes** and **OpenClaw**.

### UX Flow: Button Press → Download → Integrate → Ready

1. **Button press:** User clicks "Install Hermes" or "Install OpenClaw" (with a brief plain-English note that it runs headless under the node's permissions and native UI stays off by default).
2. **Download:** Automatically fetch the official upstream agent package/runtime, verify download integrity, and place it into the managed headless service location. Show clear progress and failure recovery if offline or blocked.
3. **Integrate:** Automatically wire the agent into the Universal Agent Dock contract:
   - Point its model provider to the node's OpenAI-compatible model endpoint (`dock/modelendpoint.go`).
   - Route all tool calls and outbound actions through the MCP gateway / policy proxy (`dock/mcpgateway.go`, `dock/policyproxy.go`) and node egress rules.
   - Register it with the coordinator for chat and task hand-off (`dock/handoff.go`).
   - Keep its native UI disabled by default (reachable later only as an opt-in embedded panel).
4. **Ready:** Run a post-install dock health check (`dock/updatehealth.go`). Once healthy, mark the agent **Ready** and open it in the coordinator.

*(Agents still update themselves upstream and keep their own skill/tool stores; the node's post-update health check and rollback/pin safeguards continue to apply.)*

## 2. "Add a Custom Agent" Flow (Universal Agent Dock)

Provide a guided **"Add a custom agent"** button and workflow so users can bring in their own harness or third-party agent through the Universal Agent Dock, using the exact same **default-deny, admin-approved** permission model as Gate 9 store-app adapters (`dock/adapterapps.go`).

### UX Flow: Start → Inspect → Admin Approval → Integrate → Approved & Ready

1. **Start:** User selects "Add a custom agent" and chooses either a Gate 9 store-app adapter package or a local custom harness/service conforming to the Universal Agent Dock contract (`dock/contract.go`).
2. **Manifest & Capability Inspection:** The node reads the adapter manifest and detects supported capabilities via protocol negotiation (never hard-coded version assumptions). Display every requested permission in plain English.
3. **Default-Deny Admin Approval:** Present an explicit admin approval step following the store-app permission rule:
   - Capabilities are **default deny**.
   - An admin grant the adapter did not request is dropped.
   - A capability request that no admin explicitly approved is dropped.
   - Approval is recorded via the node's signed approval/fold path.
4. **Integrate & Verify:** Wire the approved agent to the node's OpenAI-compatible model endpoint, MCP/policy proxy, egress firewall rules, and coordinator hand-off, then run the dock health check.
5. **Approved & Ready:** Once the health check succeeds, the custom agent becomes **Ready** as a headless docked agent in the coordinator (with native UI off by default and embedded-only if enabled later).

## 3. Integration Points (For Future Implementation)

- **Universal Agent Dock contract & adapters:** `backend/internal/node/dock/` (`contract.go`, `core.go`, `adapterapps.go`, `hermes/`, `openclaw/`, `modelendpoint.go`, `mcpgateway.go`, `policyproxy.go`, `handoff.go`, `updatehealth.go`, `nativeui.go`).
- **Gate 9 store & permissions:** `backend/internal/node/appstore/` (`manifest.go`, `permissions.go`, `signature.go`).
- **Signed approvals:** `backend/internal/node/approvalctx/` and node fold entries.
