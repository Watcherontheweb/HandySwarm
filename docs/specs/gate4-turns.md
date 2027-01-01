# Gate 4 turns: how one turn works on one node

This document describes the code that landed for Gate 4 (per-node runtime, chat
only). It is matched to `internal/node/turn`, `internal/node/runtime`,
`internal/node/gateway`, `internal/node/api/turn.go`,
`internal/node/convlog/turnreq.go` and `cmd/skein-node/turnwire.go`. Where the
plan hoped for something the code does not do, this document says what the code
does. The test `internal/node/exittest4/docs_test.go` keeps this document
honest: it fails when an exit test name, a route, a status code, a section or a
private detail drifts.

Signatures are Ed25519 only. No secret, token, key or plaintext prompt body is
written to a file, a log or an error string anywhere in this gate.

## Turn lifecycle

A turn is one request from one session against one conversation, run by the
node that holds the lease. The stages, in order, are:

1. **Request entry.** `POST /v1/turn/request` carries the proof-of-possession
   fields, a `turn.Request` and the prompt. The handler in
   `internal/node/api/turn.go` checks the proof of possession before any turn
   work, then calls `TurnService.Request`. The service queues the request and
   answers `202` with `{"id": ...}`. The id is the only thing the caller gets
   back; the prompt is never echoed.
2. **Validity at head.** `turn.Valid(facts, req)` (and `turn.Why`, which
   returns every reason at once) checks the request against the facts at the
   head of the conversation log, through `turn.LogFacts`:
   - `Consumed(idempotencyKey)` — the key is already queued or already run;
   - `PostedAfter(conversation, requester, seq)` — a newer post from the same
     requester supersedes the request;
   - `CurrentLease(conversation)` — the request must carry the current fencing
     token;
   - `SessionEnded(sessionID)` — the session is gone;
   - `CredentialRevoked(id)` — the credential that signed is revoked;
   - `Entitled(requester, conversation)` — the requester may post here.
   Each refusal has its own named test in the owning slice.
3. **Lease fence.** When the runner has a `Fence` (a `*turn.Table`), the run is
   started inside `Table.Do(conversation, token, op)`. The table lock is held
   across the check and the whole of the operation, so a `Grant` cannot slip
   between the check and the start. A stale token is refused with
   `turn.ErrStaleLease` before any model call.
4. **Admission.** The node's `gateway.Pool` admits the run against its group
   share. A group past its own share is refused with `gateway.ErrPoolFull` even
   when the pool still holds free tokens. See Admission below.
5. **Slot.** `gateway.Slots.Acquire(ctx, class)` picks the slot for the class
   and erases it when the class that last used it differs. See Slots and class
   switch below.
6. **Stream.** `runtime.Runner.Start(ctx, req, prompt)` returns a `*Run`. The
   first event is always `runtime.EventStarted`. Chunks arrive on the same
   channel as `runtime.Event` values; the HTTP stream route writes them as
   NDJSON, one object per line, flushing after each.
7. **Terminal event.** A run ends with exactly one of `runtime.EventDone`,
   `runtime.EventFailed` or `runtime.EventCanceled`, and the channel closes
   after it. `api.turnTerminal` treats those three as the end and stops
   writing. A mid-run refusal (the session ends, the lease is superseded, the
   credential is revoked) ends the run `failed` on its next chunk; the order is
   fixed by the gated model in the exit sweep, not by a sleep.

No stage reads the wall clock and no stage sleeps. The stream loop selects on
the request context and the service channel only.

## Routes

Three routes, all `POST`, all under the `/v1/turn/` prefix, all behind the same
peer-credential check and the same session proof of possession as the
conversation routes. The proof of possession is taken from the JSON body, not
from headers, because the conversation read route does the same; a browser
reader therefore uses a fetch-based reader rather than an event source.

| Route | Success | Body |
| --- | --- | --- |
| `POST /v1/turn/request` | 202 | `{"id": "<turn id>"}` |
| `POST /v1/turn/{id}/stream` | 200 | NDJSON, one event object per line |
| `POST /v1/turn/{id}/cancel` | 204 | empty |

Refusals map to a status and a fixed code. The body never carries a reason
beyond the code, and never carries a prompt.

| Status | Code | When |
| --- | --- | --- |
| 400 | `bad_request` | a proof-of-possession field is missing, or the signature does not decode |
| 400 | `tools_not_allowed` | the runtime was asked for a tool set (`runtime.ErrToolsNotAllowed`) |
| 400 | `consumed` | the idempotency key is already queued or run (`turn.ErrConsumed`) |
| 400 | `superseded` | a newer post from the same requester (`turn.ErrSupersededByPost`) |
| 400 | `lease_superseded` | the lease moved on before the run started (`turn.ErrLeaseSuperseded`) |
| 400 | `session_ended` | the session ended (`turn.ErrSessionEnded`) |
| 400 | `credential_revoked` | the signing credential is revoked (`turn.ErrCredentialRevoked`) |
| 400 | `not_entitled` | the requester may not post in this conversation (`turn.ErrNotEntitled`) |
| 400 | `no_lease` | no lease was ever granted for the conversation (`turn.ErrNoLease`) |
| 401 | `pop_refused` | the proof of possession names the wrong method or target, or does not verify |
| 401 | `session_ended` | the session is ended, expired, revoked or replaced |
| 404 | `not_found` | unknown path under the prefix, unknown session, or unknown turn id for this session |
| 405 | `method_not_allowed` | the route is called with any method other than `POST` |
| 409 | `stale_lease` | the request carries a token that is not the current one (`turn.ErrStaleLease`) |
| 500 | `refused` | any other service refusal; the error text is not passed through |
| 503 | `unavailable` | the handler has no turn service or no proof-of-possession check wired |

The status is chosen before any body byte is written, so a refusal never
half-streams. A client that disconnects mid-stream ends the handler without
cancelling the run: cancel is its own route.

## Cancel

`POST /v1/turn/{id}/cancel` calls `TurnService.Cancel(sessionID, id)`, which
calls `Run.Cancel()`. Cancel closes the run's own context. The model's chunk
channel then closes, the runner emits `runtime.EventCanceled` as the terminal
event and closes the event channel. The claim is that this happens within one
second of the cancel call: `TestG4Exit_CancelUnderOneSecond` measures the
window around the call and around the terminal event with the test's own clock
and fails if either exceeds one second. That measured window is the only wall
clock use in the Gate 4 exit sweep.

Cancelling a turn that already ended is a no-op and still answers `204`. An id
that does not exist in the session's scope answers `404 not_found`.

## Lease fencing

A lease names one holder for one conversation and carries a fencing token. The
rules, as implemented in `internal/node/turn/lease.go`:

- The token starts at 1 for the first grant on a conversation and increases by
  one on every later grant. It is never reused and never reset, even when the
  holder is unchanged.
- `Table.Grant` takes the table lock, saves the new token map through the
  `Store` and only then hands out the lease. When the save fails, the error is
  returned unchanged, no lease is in circulation and the in-memory counter does
  not advance.
- `Table.Check` returns `nil` only when the token equals the current token,
  `turn.ErrNoLease` when no lease was ever granted, and `turn.ErrStaleLease`
  for any other token. A lower token means a newer lease exists; a higher one
  was never granted.
- `Table.Do` runs an operation only while its token is current, holding the
  table lock across the check and the whole of the operation, so a `Grant`
  waits for the operation instead of slipping between the check and the work.
  `op` must not call back into the table.
- Time never enters a lease. A lease ends only by being re-granted.

A lease is local to the serving node. The persisted map is the
conversation-to-token map; the holder is not persisted, so after a restart the
token is restored and the holder of the current lease is unknown until the next
grant. A multi-node hand-over is a later slice. `TestG4Exit_StaleLeaseRefused`
proves both halves: a start with an old token is refused with
`turn.ErrStaleLease`, and a run already going ends `failed` on its next chunk
once a newer lease exists.

## Slots and class switch

`gateway.Slots` maps a `gateway.Class` (a kind plus a principal) to a slot and
asks the backend to erase a slot when the class that last used it differs from
the class asking for it. The kind is `KindInteractive` or `KindBackground`; the
background class is pinned to its own slot.

The rule, proved by `TestG4Exit_SlotEraseOnClassSwitch`:

- the first use of a slot erases it;
- the same kind and the same principal returning does not erase;
- a different principal on the same kind erases;
- the original class returning after a switch erases again;
- the background class erases its own slot once and not on its own return.

Erasure is the only cleanup Gate 4 does. Nothing in this gate keeps a slot warm
for a class that left.

## Admission

`gateway.NewPool(capacity, shares)` is a single-user pool: one node, one
capacity, fixed shares per group. `Pool.Admit(group, tokens)` takes tokens from
the group's own share. `Pool.Release(ticket)` puts them back. `Pool.Load()`
reports capacity, used and the per-group hold.

The rule, proved by `TestG4Exit_AdmissionNoBorrow`: a group past its own share
is refused with `gateway.ErrPoolFull` even when the pool still holds free
tokens. There is no borrowing between groups and no stealing from an idle
group. The refusal holds nothing: capacity, used and the per-group hold are
unchanged across a refused admit, and the same admit succeeds after a release.

## Gateway doctor

`gateway.Check(fsys, spec)` runs the pre-flight checks over a filesystem
interface (`gateway.NewOSFS()` in production, a fake in tests) and returns
findings, each carrying a rule name. `gateway.Rules` and
`gateway.RulesString` turn findings into the strings the operator sees.
`gateway.Gate.Start` and `gateway.Gate.OnRestart` run the check and set
`Gate.Ready`.

What is checked, as implemented:

- the model socket path exists (`RuleSocketMissing`);
- the path is a socket, not a regular file (`RuleSocketNotSocket`);
- the socket is not world-writable (`RuleSocketWorld`);
- the parent directory is not group- or world-writable;
- the model binary and its directory are owned by the serving user and not
  group- or world-writable.

`TestG4Exit_DoctorFailsOpenSocket` proves the socket rules over a real Unix
socket in a temp directory: a world-writable socket is refused with
`RuleSocketWorld`, and the same socket at mode `0o600` in a `0o700` parent
passes the socket permission check and is seen as a socket. The doctor reports;
it does not repair.

## Turn entries

Two conversation-log kinds carry a turn, built by
`internal/node/convlog/turnreq.go`:

- `turn.request` — `TurnRequestEntry` wraps a `TurnRequestBody` (conversation,
  idempotency key, lease token, requester, session, claimed time) in the
  conversation's sealed content, signed by the session key and countersigned by
  the node. `TurnRequestInner`, `SignTurnRequest` and `VerifyTurnRequest` are
  the inner-signature seam; `SealTurnRequest` and `OpenTurnRequest` are the
  content seam.
- `turn.consumed` — `TurnConsumedEntry` records that a request ran, citing the
  request hash and the idempotency key.

Idempotency: `TurnRequestID(conversation, idempotencyKey)` derives the stable
id for a key, so the same key on the same conversation is the same request.
`turn.Queue.Add` refuses a second add of a key already queued with
`turn.ErrDuplicate`, and `turn.Queue.Sweep(facts)` returns the requests that
ended (`turn.Ended`) so the node can write the consumed entry.
`turn.LogFacts.Consumed` is the head-side check the validity pass uses.

`TurnRequestBody.MaxTurnKeyLen` bounds the key. The key is an opaque id, not a
secret, and is never logged with the prompt.

## What Gate 4 does not do

- **No tools.** Tool sets are forced empty. `runtime.ErrToolsNotAllowed` is the
  refusal, and the request route maps it to `400 tools_not_allowed`.
- **No coordinator agent.** There is no agent that plans, delegates or retries
  a turn. One request, one run, one terminal event.
- **No timers that unlock anything.** No `time.After`, `time.Sleep`,
  `time.NewTimer`, `time.NewTicker` or `time.Tick` in the non-test files of the
  turn, runtime or gateway packages. `TestG4Exit_NoTimersInGate4Packages`
  greps for them and fails on a hit. Nothing in this gate expires, unlocks or
  re-admits on a cadence.
- **No prompt in an error.** Every failure path was walked with a prompt that
  carries a marker and no error text or event text carries it:
  `TestG4Exit_NoPromptInErrors`.
- **No cross-node lease hand-over, no sandbox, no egress, no approval card, no
  standing approvals, no updater, no packaging, no off-host backup.** Those are
  later gates.

## Exit list

Every `TestG4Exit_*` function in `internal/node/exittest4/exit_test.go`, and
the one claim each proves.

- `TestG4Exit_CancelUnderOneSecond` — cancelling a run ends it with a canceled
  terminal event and closes the stream within one second of the cancel call.
- `TestG4Exit_StaleLeaseRefused` — a start with a superseded lease token is
  refused with `turn.ErrStaleLease`, and a running turn ends failed once a
  newer lease exists.
- `TestG4Exit_EndedRequestRefused` — a request whose session ended is refused
  at start, and a session ending mid-run stops the run with a failed terminal
  event.
- `TestG4Exit_SlotEraseOnClassSwitch` — a slot is erased when the class that
  last used it differs in kind or principal, and not when the same class
  returns.
- `TestG4Exit_DoctorFailsOpenSocket` — the doctor refuses a world-writable
  model socket and accepts the same socket at mode `0o600` in a `0o700` parent.
- `TestG4Exit_AdmissionNoBorrow` — a group past its own share is refused with
  `gateway.ErrPoolFull` even when free tokens remain, and the refusal holds
  nothing.
- `TestG4Exit_NoPromptInErrors` — no error text and no event text on any
  failure path carries the prompt.
- `TestG4Exit_NoTimersInGate4Packages` — no timer or sleep call exists in the
  non-test files of the turn, runtime and gateway packages.

### The end-to-end exit test

The functions above prove each rule on its own. One more test proves the parts
work together in a running node, and Gate 4 does not pass unless it passes:

- `TestG4Exit_RealNodeTurnAndApproval` (in `cmd/skein-node/e2e_g4_devnode_test.go`,
  build tag `devnode`) — builds the node the way `serve` builds it, over a real
  household, with a real sign-in by a test authenticator, a real Ed25519 session
  key, the real gateway gate over a model server on a Unix socket, and a second
  passkey waiting for approval. Through the node's own socket it runs two
  streamed turns in one conversation (the first turn's log entries do not make
  the second stale), then lists the pending passkey, prepares its approval,
  refuses an assertion without user verification and an assertion over another
  challenge (nothing is written), accepts the real assertion, refuses to reuse
  the prepared entry, and checks that the passkey is active and that the last
  log entry is the prepared `credential.approve`.

Run the sweep with:

```
go test -tags devnode -count=1 -run 'TestG4Exit_' ./internal/node/exittest4 ./cmd/skein-node
```

The turn log (the `turn.request` and `turn.consumed` entries the replay and
stale-lease rules read) lives in the node process and starts empty with it, like
the lease table. The rules hold within one run of the node; they become durable
when the node holds real conversation logs.
