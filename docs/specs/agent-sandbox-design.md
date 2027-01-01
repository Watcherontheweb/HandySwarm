# HandySwarm agent sandbox: Sandboxed and Unsandboxed modes (DESIGN)

Design only, written Dec 24 2026. The requirement is to support sandboxed and unsandboxed modes, with a clear toggle in the GUI to choose which mode an agent starts in.

Nothing in this document is built. No application code was changed to write it. It is a proposal until the project owner confirms the open decisions in section 9.

Repo inspected: `<repo-root>` on the Linux host, local commit `b7d0139`.

---

## 1. What exists today (checked in the code, Dec 24 2026)

- **Agent Dock does not start agents inside a sandbox.** `backend/cmd/skein-node/dockwire.go` builds the dock instance manager (`dock.NewInstanceManager`) without a process supervisor (`Core` is left empty), and nothing in the node constructs `dock.New`. Spawning or starting an instance records it and marks it "running"; it does not launch the agent program under isolation.
- **Each instance does get a private folder.** `dock.PrepareWorkDir` creates `<state>/dock/sandboxes/<instance>` with mode 0700 and refuses symlinks. That is a tidy per-agent folder, not containment. The name "sandbox_dir" in the API is therefore misleading on its own.
- **The dock already plans clean environments.** `dock.BuildEnv` builds the agent environment from scratch: only `SKEIN_*` provider variables, proxy variables pointing at the node egress proxy, empty `NO_PROXY`, and `HOME` set to the agent's own profile folder. Nothing is inherited from the node. This is reused as-is.
- **A real bubblewrap sandbox builder already exists for the tool runner.** `backend/internal/node/runner/sandbox.go` (`BuildArgv`) produces a `bwrap` command line: `--unshare-all` (network included unless an egress grant is set), `--die-with-parent`, `--new-session`, `--clearenv`, read-only system folders, fresh home, and never `/run`. `runner/probe.go` checks prerequisites (user namespaces, AppArmor restriction, Landlock present, bwrap present) and the runner route refuses with HTTP 412 when blocked instead of running unsandboxed. The agent sandbox reuses this builder and probe rather than writing a second one.
- **A per-task egress proxy already exists.** `backend/internal/node/egressproxy` (G11-18): grants only by a user or admin, scoped to one task, GET only, https only, no uploads or logins, size and request caps, private-data screening, injection screening, admin approval for unlisted domains, full logging. It listens on loopback only.
- **The UI currently tells the truth.** After the Dec 24 wording fix, the Agent Dock tab, its badge, the multi-agent description and the Refusal Routing panel say "sandboxing not enabled yet". Those strings are replaced by the live badges in section 3 once the sandbox is real, and not before.
- **Who can reach Agent Dock today.** The dock API is reached through the browser node bridge. The chat-only gate (`backend/internal/server/chatonly.go`) lets non-administrators (other adults and every minor) use only chat, voice and a few delegated endpoints; `/api/node/v1/dock` is not among them. So today only administrators can spawn or start docked agents. Minors are marked with `IsMinor` on the user record.
- **Existing permission switches** (`backend/internal/perms/perms.go`): Administrator, Manage Workspace, Manage Roles, View Audit Log, Invite Members, Remove Members, View Rooms, Send Messages, Read History, Attach Files, Mention Everyone, Manage Messages, Manage Rooms, Add Agents to Rooms, Direct Agents, Queue Jobs, Approve Jobs, Use Tools, Web Access, Spend Credits, Approve Child Requests. Administrator, Manage Roles and Approve Child Requests are human-only.
- **Audit log:** the server already keeps an audit log (`store.AddAudit`), viewable with View Audit Log.

## 2. What the Linux host can do right now without sudo (probed Dec 24 2026, about 11:55 PM MST)

| Item | Result |
|---|---|
| OS / kernel | Linux (test host) |
| bubblewrap | Installed, `/usr/bin/bwrap`, version 0.9.0, not setuid |
| `unshare`, `nsenter`, `setpriv`, `prlimit` | Present |
| `systemd-run` | Present, systemd 255; user manager running; user lingering on |
| firejail, podman, docker, slirp4netns, pasta, proot, lxc, systemd-nspawn | Not installed |
| `newuidmap` / `newgidmap` | Not installed (only needed for multi-id rootless containers such as podman; bwrap does not need them) |
| flatpak | Installed (1.14.6), not needed |
| `kernel.unprivileged_userns_clone` | 1 (allowed) |
| `kernel.apparmor_restrict_unprivileged_userns` | 0 (not restricted) |
| Landlock | Built in and listed in the active LSM list |
| seccomp | Built in; bwrap accepts `--seccomp` |
| cgroups | cgroup v2; `cpu memory pids` delegated to the user manager |

Harmless probes run as a normal user account:

1. `bwrap --unshare-all ...` ran a shell inside: it printed `INSIDE_OK`; `/home` and `$HOME` did not exist inside; the only network interface was `lo`. Exit 0.
2. `unshare --user --map-root-user --net` showed only loopback. Exit 0.
3. `systemd-run --user --scope -p MemoryMax=256M -p TasksMax=32 -p CPUQuota=50%` placed the command in its own scope and `memory.max` read 268435456. Exit 0.
4. A Unix socket on the host was reachable from inside a `bwrap --unshare-all` sandbox through a bind-mounted folder: the sandbox received `BRIDGE_OK`. Exit 0. This is the bridge the network design relies on.

**Conclusion: nothing needs to be installed on the Linux host for the Linux sandbox.** Everything Phase 1 needs is already present and works unprivileged.

## 3. GUI: toggle and visual clarity

### 3.1 Launch-time toggle

In Agent Dock, the "Spawn Docked Agent Instance" form gets a full-width mode row directly above the Spawn button, not a small checkbox:

- A large two-position switch built on the existing `Toggle` component (`frontend/src/components/Toggle.tsx`), labelled **"Sandbox"**, with the two ends written out: **Sandboxed** and **Unsandboxed**.
- **Default: Sandboxed**, every time the form is opened. The choice is never remembered as Unsandboxed for the next launch.
- Next to the switch, a mode card that changes with it:
  - Sandboxed: green card, shield icon, **"Sandboxed: this agent can only use its own folder and HandySwarm. It cannot see your files or reach the internet directly."**
  - Unsandboxed: amber/red card, open-lock warning icon, **"Unsandboxed: this agent runs with your account's full access to this computer and the network."**
- The Spawn button text follows the mode: **"Spawn Sandboxed"** or **"Spawn Unsandboxed…"** (the ellipsis means a confirmation follows).
- If the person is not allowed to use Unsandboxed (section 3.3), the Unsandboxed side is shown but locked, with the reason: "Only an adult administrator can launch an agent unsandboxed."
- If the sandbox backend is not available on this computer, the Sandboxed side stays selected but Spawn is disabled with the plain reason (section 5.6). It never quietly switches to Unsandboxed.

The same mode row appears on the Start button of a stopped instance, pre-set to the mode the instance last ran in, except that Unsandboxed is never pre-set: a stopped instance that was unsandboxed comes back as Sandboxed unless the person chooses Unsandboxed again and confirms.

### 3.2 Running-state indicators (always from the backend's verified mode)

The badge shows the mode the backend **verified** for the running process (section 5.7), never the position of the switch.

| Place | Sandboxed | Unsandboxed |
|---|---|---|
| Agent Dock instance card | Green left border; badge **🛡 Sandboxed** | Thick amber border and amber tinted card; badge **⚠ Unsandboxed** |
| Agent Dock list header | Count line: "3 sandboxed, 1 unsandboxed" | If any unsandboxed agent is running, a persistent amber banner: "1 agent is running unsandboxed with full access to this computer." |
| Chat header / agent pill | Small green **Sandboxed** pill next to the agent name | Amber **Unsandboxed** pill, plus a thin amber line under the chat header while that agent is in the room |
| Tool approval card | Green **Sandboxed** tag beside the agent name | Amber **Unsandboxed** tag and one line: "This agent is not contained. Approving lets it act with full access to this computer." |
| Refusal routing panel | Replace "sandboxing not enabled yet" with the live count of sandboxed and unsandboxed agents | Same |
| Agent detail page | Badge next to the agent name | Badge next to the agent name |
| Stopped instance | Grey **Stopped (last: Sandboxed)** | Grey **Stopped (last: Unsandboxed)** |
| Mode unknown or not verified | Grey **Mode not confirmed**, treated as unsafe | Same |

Rules for the indicators:

- Colour is never the only signal: every badge carries the word and an icon, so it reads correctly for colour-blind users and in screenshots.
- Wording is translated through `locales.ts` like the other labels (English and Spanish).
- The "sandboxing not enabled yet" wording stays until the backend really enforces the sandbox and the verification in 5.7 passes in tests. The UI never claims a sandbox that is not enforced.
- On a platform where the sandbox is not built yet (Windows in Phase 1), the badge says **"Not sandboxed (Windows sandbox not available yet)"** rather than showing either green or a silent nothing.

### 3.3 Guardrails for Unsandboxed

- **Confirmation.** Choosing Unsandboxed and pressing Spawn opens a confirmation dialog that says plainly what the agent will be able to reach (home folder, SSH keys, browser data, other files the account can read, the network). The confirm button reads **"Launch unsandboxed"** and is not the default focus. Proposed extra step: the person types the word UNSANDBOXED. (Small choice, folded into decision 2.)
- **Who may.** Proposed: only an adult administrator (server owner, workspace owner, or holder of Administrator) who is not a minor. Minors and chat-only accounts cannot launch Unsandboxed, and today they cannot reach Agent Dock at all. The check is enforced on the server, not only by hiding the switch. Agents can never request or change a mode.
- **Optional delegation.** If the project owner later wants a trusted adult who is not an administrator to be allowed, add one new human-only switch, "Launch Unsandboxed Agents", off by default, never grantable to minors or agents. Not proposed for Phase 1.
- **Audit log.** Every unsandboxed launch, every refused unsandboxed attempt, and every relaunch that changes mode writes an audit entry: who, which agent instance, requested mode, verified mode, time, and the confirmation given. Sandboxed launches are logged too, so the record is complete.
- **Time limit (proposed).** An unsandboxed agent shows how long it has been running, and a reminder banner after a configurable time (proposed 4 hours). It is not stopped automatically, because that could cut off work; it just stays visible.

### 3.4 Changing mode for an agent that is already running

- There is no live switch on a running agent. The mode badge on a running instance is display-only.
- To change mode, the card offers **"Restart as Unsandboxed…"** or **"Restart as Sandboxed"**. The node stops the agent and waits until the process and everything it started are gone, then launches it again in the new mode and verifies the result before showing the new badge.
- While that happens the card shows **"Restarting…"** with no mode badge. If the stop does not finish, the relaunch is refused and the old instance stays stopped.
- The backend refuses any request that tries to change the mode of a running process in place. There is never a half-sandboxed state.

## 4. Data the backend keeps per instance

Add to the dock instance record:

- `requested_mode`: `sandboxed` or `unsandboxed`, default `sandboxed`.
- `verified_mode`: `sandboxed`, `unsandboxed`, `not_sandboxed_platform`, or `unknown`. Set only after launch verification.
- `sandbox_backend`: e.g. `bwrap`, `none`.
- `sandbox_blockers`: the probe codes when Sandboxed could not start.
- `mode_changed_by`, `mode_changed_at`.

Spawn and start requests accept `mode`; a missing value means `sandboxed`. Any unknown value is refused.

## 5. Real sandbox architecture: Linux (the Linux host first)

### 5.1 Mechanism

bubblewrap, already installed, run without sudo, wrapped in a user-level systemd scope for resource limits:

`systemd-run --user --scope --quiet -p MemoryMax=… -p MemoryHigh=… -p CPUQuota=… -p TasksMax=… -- bwrap … -- <agent command>`

The existing `runner.BuildArgv` is extended (or wrapped by a dock-specific builder that shares its helpers) for long-running agents.

### 5.2 Filesystem

Inside a Sandboxed agent:

- Read-only system folders: `/usr`, `/bin`, `/lib`, `/lib64`.
- `/etc`: **not** bound whole, unlike the current tool runner. Only the few files programs need are bound read-only (`/etc/ssl/certs`, `/etc/localtime`, a minimal `passwd`/`group` made for the sandbox). This keeps host configuration out.
- The agent program itself (for example Hermes under `$HOME/.local`) is bound **read-only** at a fixed path inside the sandbox. Only that program's install folder is exposed, never the rest of `$HOME`.
- `<sandbox-home>`: the instance's own private folder (`<state>/dock/sandboxes/<instance>`, already created 0700), bound writable, and used as `HOME`. Optional second writable folder `/work` for files the person deliberately hands the agent.
- `/tmp`: a fresh tmpfs with a size cap (`bwrap --size … --tmpfs /tmp`).
- `/proc` and a minimal `/dev`. `/run` and `/var/run` are never bound, so no host sockets (desktop session bus, systemd, Docker, SSH agent) are reachable.
- Not present at all: `$HOME` (SSH keys, browser profiles, documents), the HandySwarm database, state and secrets folders, other agents' folders, mounted drives, `/root`, `/mnt`, `/media`.
- `--unshare-all`, `--die-with-parent`, `--new-session`, `--disable-userns` (the agent cannot create further namespaces), and a new hostname.

Known limit to state honestly: files that are world-readable elsewhere on the system are only hidden if they are not bound in. Because the design binds an allowlist rather than the whole disk, they are not visible.

### 5.3 Network and internet

A sandbox made with `--unshare-all` has its own network with only its own loopback. The probe confirmed only `lo` exists inside. It cannot reach the host's `127.0.0.1`, the LAN or the internet. That is the enforcement, and it needs no root and no firewall change.

The agent still needs to reach HandySwarm's local model endpoint and approved tools. The probe confirmed a Unix socket crosses into the isolated sandbox through a bind-mounted folder. So:

- The node creates one private folder per instance holding Unix sockets, bound into the sandbox at `/bridge`.
- Socket 1, **model**: forwards to the dock model endpoint, authenticated with the instance's own `SKEIN_AGENT_TOKEN`.
- Socket 2, **tools**: forwards to the dock MCP gateway / policy proxy, so tool permissions and approvals still apply.
- Socket 3 (Phase 2), **lookups**: forwards to the existing per-task egress proxy, only when a person or admin has granted that task a lookup.
- Most agents expect an HTTP address such as `http://127.0.0.1:PORT`. A tiny HandySwarm helper inside the sandbox listens on the sandbox's own loopback and forwards each connection to the matching Unix socket. The helper is part of HandySwarm, read-only, and holds no secrets.
- The proxy variables from `dock.BuildEnv` point at that inside-sandbox helper, with `NO_PROXY` empty. A program that ignores proxy settings still cannot get out, because there is no route out.
- DNS inside the sandbox resolves nothing external.

Internet choices inside Sandboxed mode:

- **No internet** (Phase 1 default proposed): no lookup socket at all.
- **Local only**: HandySwarm model and tools only, same as no internet for outside sites.
- **Allowlist**: lookups only through the per-task egress proxy (Phase 2).

Unsandboxed mode: launched without bwrap, normal network, as today.

Honest limits: this contains the agent process and anything it starts. It does not contain the model server itself, which is a separate process; the model server's own egress is the separate G11-17 wizard topic.

### 5.4 Secrets and credentials

- `--clearenv` plus the dock's `BuildEnv`: only `SKEIN_*` variables, proxy variables, and `HOME=<sandbox-home>`.
- No host environment, no vault tokens, no cloud API keys, no `SSH_AUTH_SOCK`, no desktop session variables.
- The instance token is scoped to that instance and revoked when the instance is removed (already the case in the instance manager).
- Cloud model calls, if any, are made by HandySwarm's router outside the sandbox; the agent only ever talks to the local endpoint.
- The agent's own profile folder starts empty. If an adapter needs a config file, HandySwarm writes a generated one that points at the bridge and contains no real keys.

### 5.5 Resource limits

- User-level systemd scope (verified working): `MemoryHigh` and `MemoryMax` (proposed 4 GB high, 6 GB max per agent, adjustable), `CPUQuota` (proposed 400%, i.e. four cores of the 20 threads), `TasksMax` (proposed 512 processes/threads).
- `bwrap --die-with-parent` so the sandbox and everything inside it dies if the node stops.
- Stopping an instance stops the whole scope (`systemctl --user stop` on that scope, or kill of the cgroup), so child processes cannot survive.
- Scratch size: tmpfs `/tmp` capped; the private folder size is checked by the node and the agent is paused or stopped with a clear message if it grows past a cap (proposed 5 GB). A hard disk quota is not available without admin setup, so this is a watched cap, stated as such.
- Fallback if the user systemd manager is unavailable: `prlimit` for process count and address space, and the UI says limits are reduced.

### 5.6 Honesty invariant: fail closed

- Before a Sandboxed launch, run the existing `runner.Probe` plus a real trial: start `bwrap` with the planned options and a trivial command, and check it succeeds.
- If anything is missing or fails, **refuse the Sandboxed launch** and show: "Sandboxed mode is not available on this computer: <plain reason>. The agent was not started." Offer no automatic Unsandboxed fallback. The person may separately choose Unsandboxed, with its confirmation and permission check.
- If the sandbox starts but verification (5.7) fails, kill it and report failure.
- If the bridge sockets cannot be created, refuse; do not start the agent with host networking "just this once".

### 5.7 Verifying the running mode

After launch, the node checks the agent process from outside:

- Sandboxed: the process's user, mount, PID and network namespaces (`/proc/<pid>/ns/*`) differ from the node's; `/proc/<pid>/root/<host-home>` does not exist; the process is inside the instance's systemd scope.
- Unsandboxed: launched by an authorized adult administrator after confirmation, recorded in the audit log.

Only then is `verified_mode` set and the badge shown. If the check cannot be done, the badge is "Mode not confirmed".

### 5.8 Wiring note

Phase 1 must also connect the dock instance manager to a real process supervisor and give spawned instances a real agent command. Today instances are records only (section 1). Until that is done, no badge may say Sandboxed.

## 6. Windows desktop plan (honest)

- bubblewrap does not exist on Windows. Phase 1 on Windows: Sandboxed launch is refused with "Sandboxed mode is not available on Windows yet", and any agent launched there is badged "Not sandboxed (Windows sandbox not available yet)". No green badge on Windows until a real Windows sandbox passes its own checks.
- Phase 2 candidate: **AppContainer** (built into Windows, no admin install) for filesystem and network isolation, with capabilities withheld so there is no internet, plus **Job Objects** for memory, CPU and process limits and kill-on-close. The bridge can use a local named pipe or a loopback exemption limited to the helper. This needs a prototype on the Windows laptop before promising it.
- Not proposed as the main path: Windows Sandbox (a full separate desktop, not suited to headless background agents, and not on every edition) and WSL2 (may not be installed; adds a Linux VM dependency).
- Parity rule: the same toggle and badges on every platform; the backend reports which sandbox backend is in use, and the UI shows exactly that.

## 7. Tests the build must pass (for later, not run now)

- Sandboxed agent cannot read `$HOME`, `~/.ssh`, browser profiles, the HandySwarm database or another agent's folder.
- Sandboxed agent cannot open an internet connection or reach host loopback ports directly; it can reach the model bridge.
- Sandboxed agent environment contains no host secrets.
- Memory, CPU and process caps are applied; stopping the instance leaves no child processes.
- With bwrap renamed or namespaces blocked in a test environment, Sandboxed launch is refused and nothing starts unsandboxed.
- Minor and chat-only accounts cannot launch Unsandboxed, including by direct API call.
- Mode change on a running agent is refused in place; restart changes mode only after the old process is gone.
- Badges match `verified_mode` in Agent Dock, chat header, approval card and refusal panel.
- Walk the user's path in the real desktop app, not only unit tests.

## 8. Build phases

**Phase 1: Linux real sandbox, GUI toggle, role gate, fail-closed.**
1. Wire the dock instance manager to a real supervisor that launches the agent command.
2. Sandboxed launcher: bwrap profile from section 5.2, clean environment, private folder, systemd user scope limits.
3. Unix-socket bridge for model and tools, with the inside-sandbox loopback helper. No internet.
4. Probe, trial start, verification, fail closed.
5. Mode fields, server-side permission check, confirmation, audit entries, restart-to-change-mode.
6. GUI toggle, mode cards, badges, banners, Windows "not available yet" wording.
7. Full test battery plus a walk through the desktop app.

**Phase 2: allowlisted lookups and Windows parity.**
1. Lookup socket to the per-task egress proxy, with grants, screening and logging.
2. Windows AppContainer + Job Objects prototype, then parity badges.
3. Optional delegation switch "Launch Unsandboxed Agents" if the project owner wants it.

## 9. Decisions for the project owner before building

1. **Internet inside Sandboxed mode.** Proposed: none in Phase 1 (only HandySwarm's own local models and approved tools); allowlisted lookups through the existing per-task approval proxy in Phase 2.
2. **Who may launch Unsandboxed.** Proposed: adult administrators only, with a confirmation dialog, never minors or chat-only accounts, every use written to the audit log.
3. **Windows until its sandbox is built.** Proposed: refuse Sandboxed launches on Windows and label agents there "Not sandboxed", rather than letting the green badge appear anywhere it is not true.

No install decision is needed: bubblewrap and the other required pieces are already on the Linux host and work without sudo.
