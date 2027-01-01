# Gate 9 app store spec (DRAFT for review)

> **Status:** The App Store is disabled in v0.1.0-alpha and is coming in v2. The code is retained; build the backend with -tags appstore and restore the frontend to re-enable it.

Draft, Dec 16 2026, about 4:50 PM MST. Design only. Nothing in this gate is queued or implemented. Status: proposal for review. Nothing here is an owner ruling unless it cites one.

Sources: routing spec draft (\`routing-spec-draft.md\`, Part C section 7, section 2.4, Gate 9 slice table, open decisions), \`decisions.md\` D1–D141 (in particular D119, D133, D135, D136, D140), frozen plan v12-final section 7, \`docs/specs/gate4-turns.md\` (style), \`backend/internal/node/update\` (release signature policy).

The product name is read from \`brand.ProductName\` everywhere it is shown. This document uses the working name.

Owner decisions this draft follows:
- Dec 16 2026, 8:38 AM: the app store itself must work before shipment.
- D135 (9:41 AM): no model weights inside any app package; apps only declare requested models; every model download needs the user's direct passkey approval; local imports allowed; hash and unsafe-format scan before load; app updates that request new or different models need fresh approval.
- D136 (9:49 AM): the project provides no models.
- Business decision (Dec 16 2026): the project takes a percentage of paid app-store sales; free apps stay free forever.
- D140: third-party agent adapters can be app-store apps under the store rules.

## 1. Goals

1. A working app store before shipment: signed apps, install and approval by an admin, permissions, updates, removal.
2. Apps run sandboxed with default-deny permissions and never get keys.
3. No app package contains model weights, and no app downloads a model without the user's passkey.
4. The community app (Gate 10) and third-party agent adapters (Gate 11) can ship as store apps.
5. Paid apps pay the project a percentage; free apps stay free forever.

## 2. What exists today

- The frozen plan lists a "plugin marketplace" only as a scope hold until Gate 6 is done. It defines no app format, manifest, permissions, install flow or store.
- No code implements an app or store mechanism.
- Reusable: release signature policy (2-of-3 release keys, payload binds app id, version, OS, arch and artifact SHA-256, downgrade and cross-platform refusal, signed rollback order), skein-egress as the only outbound process, the D119 signing popup, the audit journal, the Gate 5 sandbox, Gate 8 model request screen and scan (G8-07, G8-08c) if Gate 8 has landed.

**Gap: the app store is a release blocker with no code yet.**

## 3. Design

### 3.1 App package

- A package is an archive with a manifest \`app.json\` and the app files.
- Manifest fields: format version, app id, version, app kind (\`ui-panel\`, \`service\`, \`model-source\`, \`agent-adapter\`, \`recommendation-source\`), product version range, OS and architecture, list of files with SHA-256, requested permissions, requested models, licence, publisher id, price kind (\`free\` or \`paid\`).
- **No model weights.** The store rejects a package that contains model weights in any format: by declared type, by file signature (for example GGUF, safetensors, pickle, ONNX) and by size and entropy heuristics. Checked at publisher review, at index build and again at install. Unknown large binary files are refused until reviewed.
- Requested models: each entry has name, size, source URL, licence and hash. The manifest carries no weights.
- Publisher signature and project countersignature: see 3.2.

### 3.2 Signatures

- Every app is signed. Proposed: the publisher signs the manifest and file list with its own Ed25519 key, and the project countersigns with 2-of-3 release keys after review (scans, manifest check, licence check, no-weights check). Both signatures are verified at install. Ed25519 only.
- The signed payload binds app id, version, OS, arch, package SHA-256 and price kind, so a paid/free or platform swap fails.
- Downgrades are refused unless an admin signs a rollback order, as for product releases.
- Project apps (the community app) are signed by the project keys directly.
- Developer key registration and revocation policy: open question Q3.

### 3.3 Index and listing

- A signed app index lists apps, versions, publisher, price kind, permissions and requested models.
- Fetching the index is outbound traffic and goes through skein-egress, under a signed setting or an explicit admin action (proposed: explicit admin action to refresh).
- The index is signed by the project keys. A stale or older index is refused (version and issue number only move forward).
- A blocklist of revoked apps, versions or publishers is part of the signed index. A blocked app is disabled on next index refresh; disabling only removes power.

### 3.4 Install and approval

- An admin reviews the app page: description, publisher, licence, permissions, requested models (shown like app-store permissions: name, size, source, licence, hash), price.
- Install is approved with the admin's passkey in the signing popup (D119). The server never signs for the node.
- Single-user default: the one admin approves directly. Multi-admin: an equal or higher admin approves.
- Installing never downloads a model. Each requested model download is a separate passkey approval on the Gate 8 model request screen (G8-08c), or the user imports a local file.
- An app is never installed or enabled automatically, including by an update.

### 3.5 Permissions

- Default deny. Named permissions, for example: read hardware inventory; read local benchmark results; read catalog; propose catalog or settings changes (proposals only, never direct writes); outbound network to named destinations; Tor through skein-egress; local storage quota; UI panels; read dock health (for adapter apps).
- An app gets only what its manifest lists and the admin approved. Granting more later is a new signed approval.
- Apps cannot write the catalog, settings or agent profiles. They submit proposals that an admin approves by signed action.
- App output, including any model output, is untrusted and rendered as plain text.

### 3.6 Isolation

- App code runs sandboxed like the Gate 5 runner: unprivileged user, no network except through skein-egress under grants, own storage directory with quota.
- Apps cannot reach keys. Signing stays with the node and the admin.
- App kinds that are only data (for example a model-source list) run no code.
- App kind \`agent-adapter\` follows Gate 11 rules: adapters only configure and bridge; the docked agent stays gated.

### 3.7 Updates

- Updates are signed like installs and refuse downgrades.
- An update that asks for more permissions is held until an admin approves.
- An update that requests new or different models is held until the user approves those models (D135).
- An update package containing model weights is rejected.
- An update never changes a free app into a paid app in place (free apps stay free forever). See Q5.
- No automatic update installs without approval when permissions or models change; proposed: all app updates need admin approval at first (Q6).

### 3.8 Removal and disable

- An admin disables or removes an app by signed action. Removal revokes its permissions and deletes or keeps its data as the admin chooses.
- Disabling the community app stops all sharing at once.
- Models downloaded at an app's request stay installed after removal unless the admin removes them separately.

### 3.9 Paid apps

- The project takes a percentage of paid app sales. Free apps stay free forever.
- The percentage, payment handling, refunds and developer payouts are business decisions not set here (Q4). The store records price kind in the signed manifest; payment flow is outside the node and must not weaken the signing rules.
- Paid status never grants permissions.

### 3.10 Audit

- Install, permission grants and denials, model requests, updates, disable, removal, blocklist hits and rejected packages are written to the audit journal.

### 3.11 Required app

- The community app is required before release but is still an app: shipped with the release, installed or enabled only by admin approval, sharing off until a separate signed opt-in. Preinstalled but disabled, or downloaded: Q7.

## 4. Fold kinds (proposed names)

- \`app.install\`, \`app.enable\`, \`app.disable\`, \`app.remove\`, \`app.permission_grant\`, \`app.permission_revoke\`, \`app.update_approve\`, \`app.rollback\`.
- All admin-signed; sensitive changes need an equal or higher admin.

## 5. Slices

Each row is ready to queue. "Default" is the proposed default used if the project owner has not ruled.

| Slice | What | Depends on | Default used |
|---|---|---|---|
| G9-01 | App manifest format and validation, including requested models (name, size, source URL, licence, hash) and price kind; reject any package containing model weights (declared type, file signature, heuristic) | none | — |
| G9-02 | App signature policy: publisher signature plus project 2-of-3 countersignature, payload binds app id, version, OS, arch, hash, price kind; downgrade refusal | G9-01 | developer signs, project countersigns (Q1) |
| G9-03 | Permission model, default deny; proposals-only for catalog and settings | G9-01 | — |
| G9-04 | Install/enable/disable/remove and permission fold kinds, admin-signed; audit entries | G9-02, G9-03 | — |
| G9-05 | App sandbox and storage quota; no key access | G9-03 | — |
| G9-06 | App update flow; permission widening held for approval; new or different requested models held for fresh user approval; update packages with weights rejected; free-to-paid change refused | G9-02, G9-04 | every update needs admin approval (Q6) |
| G9-07 | Signed app index and blocklist fetch through egress under the outbound rule; older index refused | G9-02 | explicit admin refresh |
| G9-08 | Store pages: listing, app page, install/permission screen listing requested models like permissions; hands model downloads to the Gate 8 request screen | G9-04 | admin approves downloads (Q7) |
| G9-09 | Paid/free record: price kind enforcement, free stays free; no payment processing in the node | G9-01 | percentage set later (Q4) |
| G9-10 | Community app packaging as a store app; preinstalled-disabled or download per Q2 | G9-04 | preinstalled but disabled (Q2) |
| G9-11 | Gate 9 exit sweep (TestG9Exit_*) | all | — |

Slice count: 11.

## 6. Exit list

Every \`TestG9Exit_*\` test and the claim it proves:

- \`TestG9Exit_WeightsInPackageRejected\` — a package containing a GGUF, safetensors or pickle weight file is refused at review and at install.
- \`TestG9Exit_UnsignedOrBadSignatureRefused\` — missing, wrong or non-Ed25519 signatures are refused.
- \`TestG9Exit_DowngradeRefused\` — an older version is refused without a signed rollback order.
- \`TestG9Exit_DefaultDeny\` — an app calling a permission it was not granted is refused.
- \`TestG9Exit_InstallNeedsAdminPasskey\` — install without a valid admin passkey approval installs nothing.
- \`TestG9Exit_InstallDoesNotDownloadModels\` — installing an app that requests models downloads nothing.
- \`TestG9Exit_UpdateWideningHeld\` — an update asking for more permissions or new models is held until approved.
- \`TestG9Exit_FreeStaysFree\` — an update that turns a free app into a paid app is refused.
- \`TestG9Exit_AppCannotReachKeys\` — sandbox check: app process cannot read key material.
- \`TestG9Exit_RemovalRevokesPermissions\` — after removal the app's permissions no longer work.
- \`TestG9Exit_BlocklistDisables\` — a blocked app is disabled on index refresh.
- \`TestG9Exit_NoTimersInGate9Packages\` — no timer or sleep call in non-test files of the store packages.

### End-to-end exit test

- \`TestG9Exit_RealNodeInstallUseRemove\` — on a running node with a real sign-in: refresh a signed index, install the community app with admin approval, confirm no sharing starts, grant and revoke a permission, apply an update that widens permissions (held, then approved), remove the app, and check the audit journal. Gate 9 does not pass unless this passes.

## 7. Threat notes

| # | Threat | Mitigation |
|---|---|---|
| S1 | Malicious app | Signed apps, review and scans before countersign, sandbox, default-deny permissions, blocklist, removal |
| S2 | Model weights smuggled in a package | No-weights rejection by type, signature and heuristic; review |
| S3 | App triggers model downloads silently | Downloads only through the passkey request screen (D135) |
| S4 | Update widens permissions or models | Held until fresh approval |
| S5 | Tampered or stale index | Project signatures; index issue number only moves forward |
| S6 | App reads keys or other apps' data | Sandbox, per-app storage |
| S7 | Paid status used to gain permissions | Price kind never affects permissions |
| S8 | Free app turned paid | Refused (free apps stay free forever) |
| S9 | Compromised developer key | Developer key revocation in blocklist (Q3) |

## 8. Dependencies

- Gate 8: model request screen, download and import scan, catalog proposals.
- Gate 10 and Gate 11 ship apps through this store.

## 9. Open questions for the project owner

1. **Q1 (routing O10). Third-party apps.** Only project-signed apps at first, or also apps signed by other developers? Proposed default: developers sign, project countersigns after review.
2. **Q2 (routing O11). Community app delivery.** Preinstalled but disabled, or downloaded from the store? Proposed default: preinstalled but disabled; admin enables; sharing off until separate opt-in.
3. **Q3. Developer identity and keys.** How developers register keys, and how a compromised developer key is revoked. Proposed default: project registers developer keys after review; revocation through the signed blocklist.
4. **Q4. Store percentage and payments.** What percentage of paid sales, and who handles payment, refunds and payouts. Proposed default: percentage set later by the project owner; payment outside the node.
5. **Q5. Free stays free.** May a developer publish a separate paid edition of a free app? Proposed default: yes, as a different app id; a free app itself never becomes paid.
6. **Q6. App updates.** Should every app update need admin approval, or only ones that change permissions or models? Proposed default: every update needs admin approval at first.
7. **Q7 (routing O20). Who approves model downloads in multi-user mode.** Proposed default: an admin.
8. **Q8 (routing O21). Pickle-format model files.** Proposed default: prefer safetensors; refuse pickle unless the user approves that file after a warning.
9. **Q9. Scanning tools.** Which malware and vulnerability scanners run at review, and whether they add dependencies needing licence review (D133 allowlist pending). Proposed default: decide at implementation; no new dependency without allowlist review.
10. **Q10. Review of third-party code.** Who reviews submitted apps before countersigning. Proposed default: project review plus automated scans.
