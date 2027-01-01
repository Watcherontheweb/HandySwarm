# Benchmark Setup Wizard Final Step & Schedule Reminder (Design Note)

Status: Design-only requirement note (Dec 18, 2026). No UI or code changes yet.
Product name is read from `brand.ProductName`.

## 1. Final Step of the Setup Wizard: Finding the Right Models for Your Hardware

Make benchmarking the **final step** of the first-run setup wizard (not a separate post-wizard popup):

- **Framing:** *"Let's figure out exactly which models to use on your computers."*
- Tell the user plainly that the node needs to inspect their system hardware and run benchmarks of various models against each other to find the best setup for their machines.
- Explain the community payoff: feeding those local benchmark results in lets the node match their hardware against what the rest of the community network reports and bring back tailored recommendations on **which models to use** and **how to tune them** so they run better and faster.
- Keep existing privacy and safety guarantees intact: community sharing stays opt-in under the zero-IP-logging collector rules, and any community recommendation remains unproven until verified locally by the scout.

## 2. Unscheduled Benchmark Popup Reminder (Separate Item)

Separately from the setup wizard, if the user is not running benchmarks on a recurring schedule, surface a popup reminder inviting them to use the benchmarking suite (and optionally enable scheduled idle runs).

### Open Design Questions (TBD)

- **Trigger & timing:** How long after setup (or after the last benchmark run) should the popup first appear?
- **Cadence & snooze:** How often can it reappear if dismissed, and should there be a "Don't remind me again" / "Remind me next week" option?
- **Suppression rules:** Should it stay quiet during active user chats, heavy GPU jobs, or when the user has explicitly disabled community features?

## 3. Integration Points (For Future Implementation)

- **Setup wizard:** Final onboarding step inside `initcmd` / web setup wizard.
- **Community benchmark collector:** `internal/collector` (de-identified telemetry, zero IP logging, daily feed).
- **Scout recommendation loop:** `internal/node/community/scout.go` (matches community findings against local hardware and verifies tips during idle runs before offering them).
- **Honesty & performance suite:** `internal/node/honesty` and local hardware benchmarks.
