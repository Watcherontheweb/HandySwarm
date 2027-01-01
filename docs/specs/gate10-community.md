# Gate 10 community app spec: shared recommendations (DRAFT for review)

Draft, Dec 16 2026, about 4:55 PM MST. Design only. Nothing in this gate is queued or implemented by this draft. Status: proposal for review. Nothing here is an owner ruling unless it cites one.

Sources: routing spec draft (\`routing-spec-draft.md\`: Part B section 2.2, sections 4.5–4.8, 2.6, 6, 6.1, Gate 10 slice table, open decisions O1–O27), \`decisions.md\` D1–D141 (in particular D135, D136, D138, D139), Gate 9 spec draft \`docs/specs/gate9-app-store.md\`, \`docs/specs/gate4-turns.md\` (style).

The product name is read from \`brand.ProductName\`. This document uses the working name.

Owner decisions this draft follows:
- Sharing anonymized benchmarks is opt-in and give-to-get: everyone gets broad basic recommendations; refined suggestions and tuning go only to households that contribute.
- 8:38 AM: only the cross-household parts are the first app-store app; required before release.
- 8:40 AM: shared benchmarking uses one standardized, versioned suite delivered through the signed updater; results compare only within the same version.
- 8:48–8:49 AM: both suite and real-world scores are recorded, tagged by category and subtype; style fit recorded separately; cheat audit.
- D135: every model download needs the user's passkey; recommendations and the scout never download.
- D138: daily recommendations in one standardized, versioned format, signed offline; regular Optimization only offers options; Maximum optimization is a signed, revocable standing approval that auto-applies only verified tweaks after local idle-time testing.
- D139: one Recommendations Assistant; community-backed buy and upgrade cases; local log analysis stays local.
- Business decision: a scout bot watches social media for reported settings gains; households test them locally.

## 1. Goals

1. Opt-in, anonymized sharing of benchmark and real-use results with other households.
2. Give-to-get: basic recommendations for everyone; refined recommendations and tuning for contributors.
3. Daily recommendations: model per hardware class per category and subtype, settings, expected quality and speed, in one format every client renders the same way.
4. Optimization levels: regular Optimization offers; Maximum optimization applies verified tweaks under a standing approval.
5. Scout tips and new-model suggestions tested locally, never auto-applied unless verified and covered by Maximum optimization.
6. Community-backed buy and upgrade cases in the Recommendations Assistant.

## 2. Placement and interface

- The community app is a Gate 9 store app. It is installed or enabled only by admin approval, and sharing stays off until a separate signed opt-in.
- It reads from the Gate 8 baseline core (inventory, results store, catalog, policy limits, assistant inbox) through the app interface, and can only submit proposals. It never writes the catalog, settings or agent profiles directly.
- Baseline local features (suite runs, real-world metric, local insights, local assistant) work without this app.

## 3. Design

### 3.1 Sharing levels (O2, proposed, not confirmed)

1. Nothing shared.
2. Rounded speed and memory numbers, coarse hardware class.
3. Standard-suite scores, tagged with suite version, category and subtype.
4. Real-use category and outcome only, batched, time-blurred, no lasting ID.
5. Discovered settings files (allowlisted knobs only).

Never shared at any level: prompts, outputs, files, identity, IP address, anything linking one upload to the next.
Proposed: levels 2–5 each count as contributing; more sharing gives more tailored advice.

### 3.2 Contribution builder

- Builds records at the chosen level, coarsened, batched and time-blurred, with no lasting ID and no exact timestamps.
- Records carry suite version, category-list version, category, subtype, and separate correctness and style-fit figures.
- Queues locally; sends when the collector answers.

### 3.3 Transport and privacy

- Contributions and pass redemption go over Tor through skein-egress.
- Recommendation files are fetched over Tor from static hosting or mirrors; plain peer-to-peer is off by default because peers learn each other's addresses (H1, O8).
- Batch and delay sends; redeem passes at a different time (H8).

### 3.4 Collector and signing

- A small collector (free tier or volunteer-run, may be offline most of the time) receives contributions, aggregates them and checks for outliers, duplicates and Sybil patterns.
- Recommendations are built daily and signed with the offline recommendation key (O9), not a key on the server. A compromised server cannot push recommendations.
- Aggregate inputs are published alongside each issue so others can check (H7).

### 3.5 Give-to-get and passes

- Basic file: open, signed. Refined file: signed, encrypted under a per-issue content key.
- Anonymous pass: the node blinds a random pass secret, the collector blind-signs it, the node unblinds it, and redeems it over Tor for the refined content key.
- **Conflict:** blind signatures are not plain Ed25519, and SkeinWorks allows Ed25519 only (O4). Until the project owner rules, the proposed default is that refined advice is shown only as far as the basic file allows, and no pass scheme is implemented. See section 8.
- Passes are bearer secrets (H4). A pass running out only removes refined access; it never grants anything.

### 3.6 Daily recommendations format

- One standardized, versioned format: format version, issue number, suite version, category-list version, entries per hardware class, category and subtype: recommended model (name, source URL, licence, hash), settings, expected quality and speed, style fit, sample size, confidence, verified flag for tweaks, scout tips marked unproven, pooled cheat flags, value-per-dollar data.
- Compared only within the same suite and category-list versions.
- Every client renders it the same way.
- "Daily" is only how often a new file is published. Nothing applies on a clock.

### 3.7 Optimization levels (D138)

- **Regular Optimization:** each day the client presents all applicable model and settings recommendations as options and asks which, if any, to implement today. Nothing changes without the user's pick. Settings picks apply by signed action. Model picks open the passkey download screen (D135).
- **Maximum optimization:** requires contributing. Enabling is the admin's standing passkey-signed approval, revocable anytime. The daily sync auto-applies only verified settings and customization tweaks, only after a local idle-time A/B test beats the current setup, only on allowlisted knobs, and only inside admin limits. Every change is logged with its previous value (G8-06) and one-click revertible. Auto-apply only tunes: it never widens permissions, caps or cloud use, and never adds machines or sources.
- New models are never downloaded automatically; they wait in one daily approval list, each needing the user's passkey.
- Unproven scout tips are never auto-applied, only idle-tested and then offered.

### 3.8 Scout

- A scout bot watches social media and community sources for reported settings gains and new models, run by the project, not by households.
- Scout findings reach households as unproven tips in the recommendations file or suggestion inbox.
- Households test them locally in idle time. Recommendations and the scout never download anything.
- Household nodes do not scrape social media themselves; they only read the signed recommendations file.

### 3.9 Cheat flags and style

- Local cheat-audit flags (Gate 8) can be pooled anonymously under opt-in sharing; pooled flags arrive as suggestions only and never change a local catalog by themselves.
- Style-fit figures are shared separately from correctness, if the sharing level allows (O19).

### 3.10 Recommendations Assistant, community part (D139)

- Adds community-backed buy and upgrade cases: value-per-dollar per hardware class and category, community speed and quality, share of jobs runnable locally.
- Prices: user-entered bands or an optional signed community price file; no scraping (O27). No affiliate links by default (O26).
- Advice only; never purchases.
- Each item shows evidence, source, sample size, versions and confidence.

### 3.11 Turning off

- Disabling the app or withdrawing sharing is a signed admin action and stops all uploads at once.
- Local data stays local.

## 4. Slices

Each row is ready to queue. "Default" is the proposed default used if the project owner has not ruled.

| Slice | What | Depends on | Default used |
|---|---|---|---|
| G10-01 | Sharing levels and signed opt-in; default nothing; optimization level choice (basic, Optimization, Maximum optimization) | G9 store | five levels; level 1 default |
| G10-02 | Contribution builder: coarsening, batching, time blur, no lasting ID; suite and category-list versions; category and subtype tags | G10-01, G8-05b | — |
| G10-03 | Tor transport through skein-egress for contributions and redemption | G10-02 | — |
| G10-04 | Standardized, versioned daily recommendations format and offline-key signature verification; compare only within versions; identical rendering | none | separate recommendation key (O9) |
| G10-05 | Fetch of recommendation files over Tor from static hosting or mirrors; plain P2P off | G10-04 | Tor (O8) |
| G10-06 | Give-to-get pass issue and redeem | G10-03 | not implemented until O4 is ruled; refined access stays closed |
| G10-07 | Refined file encryption and unlock | G10-04, G10-06 | blocked behind G10-06 |
| G10-08 | Collector service: ingest, aggregate, outlier and Sybil checks, daily issue build for offline signing (separate small program) | G10-02 | project-run (O5) |
| G10-09 | Client-side checks of recommendation files: version match, stale issue refusal, unknown fields ignored safely | G10-04 | — |
| G10-10 | Suggestion inbox: new models and settings tips with local test results; suggested model shows name, size, source URL, licence, hash; download needs passkey (D135) or local import; never downloads | G10-04 | — |
| G10-10b | Anonymous pooling of cheat flags; pooled flags shown as suggestions only | G10-02, G8-09f | not shared until O19 ruled |
| G10-10c | Shared scores carry category and subtype tags and separate style-fit figures | G10-02 | — |
| G10-10d | Regular Optimization: daily list of options; nothing changes without the user's pick; model downloads passkey-approved | G10-04, G8-15b | available to everyone |
| G10-10e | Maximum optimization: standing passkey-signed enable, revocable; contributing required; auto-apply only verified allowlisted tweaks after local idle-time A/B win, inside admin limits; log and one-click revert; never widens permissions, caps or cloud; daily model approval list; scout tips only idle-tested | G10-10d, G8-06 | settings tuning only (O25) |
| G10-10f | Community-backed buy and upgrade cases: value-per-dollar aggregates; user-entered prices or signed price file; no scraping; no affiliates | G10-04, G8-15c | O26, O27 defaults |
| G10-10g | Scout tip intake: unproven tips marked, idle-tested locally, offered as options only | G10-10 | — |
| G10-11 | Gate 10 exit sweep, including privacy test that shared records carry nothing forbidden | all | — |

Slice count: 17.

## 5. Exit list

- \`TestG10Exit_SharingOffByDefault\` — a fresh install sends nothing.
- \`TestG10Exit_OptInNeedsSignedAdmin\` — sharing starts only after a signed admin opt-in.
- \`TestG10Exit_SharedRecordsClean\` — shared records at each level contain no prompts, outputs, files, identity, addresses or lasting IDs.
- \`TestG10Exit_VersionMismatchNotCompared\` — results from different suite or category-list versions are not compared.
- \`TestG10Exit_BadSignatureRefused\` — a recommendations file with a bad or missing signature is refused.
- \`TestG10Exit_StaleIssueRefused\` — an older issue does not replace a newer one.
- \`TestG10Exit_OptimizationOnlyOffers\` — at regular Optimization nothing changes without the user's pick.
- \`TestG10Exit_MaxOptimizationScope\` — auto-apply only touches verified allowlisted tweaks that won the local A/B test, inside admin limits; permissions, caps and cloud are never widened.
- \`TestG10Exit_MaxOptimizationRevoked\` — after revocation no further auto-apply happens.
- \`TestG10Exit_NoDownloadWithoutPasskey\` — recommendations, inbox and scout never download a model; a model pick opens the passkey screen.
- \`TestG10Exit_ScoutTipsNotAutoApplied\` — unproven scout tips are never auto-applied.
- \`TestG10Exit_DisableStopsSharing\` — disabling the app stops uploads at once.
- \`TestG10Exit_NoTimersInGate10Packages\` — no timer or sleep call in non-test files.

### End-to-end exit test

- \`TestG10Exit_RealNodeShareRecommendApply\` — on a running node: enable the app, opt in at a level with admin signature, build and send a contribution to a fake collector over a fake Tor transport, receive and verify a signed daily file, show Optimization options, pick one settings change, enable Maximum optimization, apply a verified tweak after a local A/B win, revert it, disable the app. Gate 10 does not pass unless this passes.

## 6. Threat notes

| # | Threat | Mitigation |
|---|---|---|
| C1 | Fake or Sybil contributions | Outlier and consistency checks, minimum contributors per bucket, proof-of-work per contribution, maintainer review |
| C2 | Poisoned settings or models in recommendations | Suggestions only; allowlisted knobs; local test; admin or standing approval; passkey downloads |
| C3 | Compromised collector or server | Offline signing key; clients verify signatures |
| C4 | Deanonymizing contributors | Tor, coarse data, batching, time blur, no lasting ID |
| C5 | Peer address exposure | Tor fetch; plain P2P off |
| C6 | Auto-apply widens power | Only allowlisted tuning; never permissions, caps, cloud |
| C7 | Manipulated price or benchmark data pushing purchases | Signed price file, user-entered prices, confidence shown, advice only |
| C8 | Sponsored bias | No affiliates by default |
| C9 | Pooled cheat flags hint at usage | Coarse flags, minimum contributors |

## 7. Dependencies

- Gate 8 baseline core (results store, catalog, settings revert, request screen, assistant core).
- Gate 9 store (install, permissions, disable).

## 8. Conflicts with earlier decisions

1. **Blind passes versus Ed25519 only (O4).** Give-to-get passes need a blind signature scheme, which is not Ed25519. Unresolved; G10-06 and G10-07 stay blocked until the project owner rules.
2. **Daily cadence versus no timers.** Resolved in the design: "daily" only describes publishing; nothing applies on a clock, and local tests run on idle events.
3. **Maximum optimization auto-apply versus "tips never auto-applied".** Resolved by D138: the standing approval covers verified tweaks only.
4. **Agent or app self-update** is not a Gate 10 issue; see Gate 11.

## 9. Open questions for the project owner

1. **O2. Sharing levels.** Proposed: the five levels; levels 2–5 count as contributing.
2. **O3. One switch or levels.** Proposed: five sharing levels plus the two optimization levels.
3. **O4. Blind passes and Ed25519 only.** Proposed until ruled: no pass scheme; refined access stays closed.
4. **O5. Who runs the collector and signs.** Proposed: project-run collector; offline key held by the project owner.
5. **O8. Downloads over Tor.** Proposed: Tor by default.
6. **O9. Recommendation signing key.** Proposed: separate Ed25519 key generated and stored by the project owner.
7. **O11. Community app delivery.** Proposed: preinstalled but disabled.
8. **O15. Cheat flags.** Proposed: down-rank, never remove automatically.
9. **O19. Sharing cheat flags and style scores.** Proposed: not shared until the project owner picks a level.
10. **O24. Stopping contributions.** Proposed: Maximum optimization drops back to regular; applied tweaks stay until reverted.
11. **O25. "Fine tunes".** Proposed: settings tuning, not weight retraining.
12. **O26. Affiliate links.** Proposed: none at launch.
13. **O27. Price data.** Proposed: user-entered prices plus optional signed community price file.
14. **Q14. Tor bundling.** Bundle Tor or use a system Tor, and its licence check. Proposed: decide at implementation with licence review.
15. **Q15. Scout sources.** Which social sources the scout watches and how often it publishes. Proposed: project-run, read-only, published with each daily issue.
