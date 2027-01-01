# Compact model handoffs: A/B test and pass rule

This rule was written before any A/B results existed, dry-run or live.

## What is compared

The same three jobs run twice each, once with handoffs set to `normal` and once
with `compact`, several times (default 3 repeats). The order alternates: on
odd repeats normal runs first, on even repeats compact runs first, so a warm
cache or a busy machine does not favour one side.

1. Coding: a small Go package split into two units, checked by `go test`.
2. Research: a question answered from supplied made-up source notes.
3. Long-document summary: a supplied made-up multi-section document.

## Measurements per run

- Whole-job time from start to finish (wall clock).
- Input (prompt) tokens, output (completion) tokens, and thinking tokens when
  the server reports them.
- Tests passed (coding job only).
- Checker result (approved, rejected, skipped, incomplete).
- A fixed list of facts that must survive into the final result.
- Whether any failure was hidden (a job marked completed while a unit failed,
  a compact reply was incomplete, or the checker did not approve).

## Pass rule

Compact handoffs become the default only if both hold:

1. Quality no worse. Across all runs, compact must have:
   - at least as many passed coding test runs as normal,
   - at least as many checker approvals as normal,
   - at least as many surviving required facts as normal,
   - no hidden failure.
2. Whole-job time better. The median whole-job time over all compact runs
   must be lower than the median over all normal runs.

If quality is worse for a particular model, that model stays on normal
English (per-model fallback), and the comparison is repeated for the rest.
If either condition fails overall, the default stays normal.

A dry run with fake model servers only checks that the harness works. Its
numbers are not evidence about real models.
