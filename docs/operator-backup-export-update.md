# Operator guide: backup, export and update

Who this is for: the person who runs a `skein-node` instance and looks after its state
directory. Every command here is run by hand or from your own scheduler. The node does
not schedule anything for you.

All commands take `-state <dir>`, the node's state directory. Signatures in this area
are Ed25519 only.

## Common rules

- **No timers.** `skein-node serve` never runs a backup, an export or an update, and it
  has no timer for them. If you want backups to happen on their own, run
  `skein-node backup` from your own scheduler.
- **Exit codes.** `0` means the command did its job. `2` means the command line or the
  setup was refused (a missing flag, no target, no release keys, a signed rollback
  order). `1` means the command ran and failed (a check that did not verify, a refused
  release, a failed write). Warnings do not change the exit code. The reason is printed
  on standard error.
- **Nothing is overwritten silently.** Commands that write a file refuse to replace a
  file that is already there.
- **Secrets.** These commands never print a key, a seed, a token or message content.
  They print file names, counts, versions and warnings.

## Backup targets

A target is one of:

- `dir:/absolute/path`, a directory on this machine;
- `s3://bucket/prefix`.

Nothing else is accepted: a relative path, `..`, an empty part or a doubled `/` is
refused. There is **no default destination**. The owner chooses where backups go.

## `skein-node backup-target`

Stores or shows where backups go.

    skein-node backup-target -state <dir> [-set <target>]

| Flag | Meaning |
| --- | --- |
| `-state <dir>` | State directory. Required. |
| `-set <target>` | Store this target. Omit to show the stored target. |

If the form is not accepted, the command refuses and writes nothing.

Files: reads and writes `<state>/backup-target`.

## `skein-node backup`

Writes one encrypted backup and its node-signed manifest.

    skein-node backup -state <dir> [-target <target>] [-runtime-dir <dir>]

| Flag | Meaning |
| --- | --- |
| `-state <dir>` | State directory. Required. |
| `-target <target>` | Use this target for this run instead of the stored one. |
| `-runtime-dir <dir>` | Where the temporary snapshot goes (default `<state>/backup-runtime`). |

If there is no stored target and no `-target`, the command **refuses**, prints the
no-target warning, and writes nothing. On success it prints the name of the backup it
wrote.

Files:

- reads: the state directory (node key, authority log, recovery sheet state), `<state>/backup-target`;
- writes: the backup file and its manifest (`<backup>.manifest.json`) at the target; a
  temporary snapshot under the runtime directory, removed when the run finishes.

## `skein-node backup-check`

Checks one backup and its manifest. It does **not** need the backupKey, so it can be run
by someone who does not hold the decryption material.

    skein-node backup-check -state <dir> -file <backup> [-manifest <manifest>]

| Flag | Meaning |
| --- | --- |
| `-state <dir>` | State directory. Required. |
| `-file <backup>` | The backup file to check. Required. |
| `-manifest <manifest>` | Manifest file (default `<file>.manifest.json`). |

What it does:

- Verifies the manifest signature against the node key in the state directory, and that
  the backup matches the manifest.
- On success, records the check time in the state directory. On failure it records
  nothing, so a failed check never looks like a passed one.
- Prints warnings when they are due, and still exits `0`: the monthly backup check is
  due, or the yearly restore test is due.

Warnings are advice, not errors, and nothing is unlocked or run by them.

Files: reads `<file>` and its manifest, the state directory; writes the check record in
the state directory, only on success.

## `skein-node export`

Writes a node-signed export of the authority log, for taking history off the node.

    skein-node export -state <dir> -out <file> [-after <head>]

| Flag | Meaning |
| --- | --- |
| `-state <dir>` | State directory. Required. |
| `-out <file>` | Output file. Required. |
| `-after <head>` | Export only entries after this entry hash. Omit for a full export. |

- Without `-after`, writes a full export of the log.
- With `-after <head>`, writes an incremental export: only the entries that follow that
  head. An unknown head is refused.
- Every export is signed with the node's Ed25519 key, so a receiver can check who wrote
  it and that it has not been altered.

Refusals: `-out` inside the state directory is refused, and `-out` on a file that
already exists is refused. The file is created with mode 0600.

## `skein-node update`

    skein-node update status   -state <dir>
    skein-node update stage    -state <dir> -binary <file> -artifact <file> -release <file>
    skein-node update install  -state <dir> -binary <file>
    skein-node update probe    -state <dir> -evidence <file>
    skein-node update rollback -state <dir> -binary <file> [-order <file> -sig <file>]

| Action | Flags |
| --- | --- |
| `status` | `-state`. Prints the update state, the staged version and the floor. |
| `stage` | `-state`, `-binary` (the installed binary), `-artifact` (the new binary), `-release` (the signed release file). Checks the release and copies the artifact to `<state>/update/staged`. |
| `install` | `-state`, `-binary`. Swaps in the staged binary, keeps the old one as `<state>/update/previous`, and snapshots the projection and GUI databases. |
| `probe` | `-state`, `-evidence` (a JSON file of probe events and roles). Commits the new version as the floor only when the evidence is enough; otherwise it stays probing and the floor does not move. |
| `rollback` | `-state`, `-binary`. Restores the previous binary and writes the rebuild marker `<state>/update/rebuild`. |

Release keys:

- Three base64url Ed25519 public keys are built into the app.
- If `<state>/release-keys.json` exists, its three keys replace the built-in set.
  If that file is malformed or unreadable, `stage` refuses with exit `2` and stages nothing.

Rules:

- **Two signatures are needed.** A release signed by fewer than two of the three keys is
  refused at `stage`.
- **Version floor.** A release below the current version floor is refused.
- **Signed rollback orders are refused.** `rollback` with `-order` or `-sig` refuses with
  exit `2` and a fixed sentence; rollback is a local, manual action.

Files under `<state>/update/`: `staged`, `previous`, `snapshots/`, `floor`, `state`,
`rebuild`.

## What `skein-node serve` prints at start

At start, `serve` prints these when they apply, once each:

- **Backup target warning.** If no backup target is stored, the stored one does not
  parse, or it is not append-only, `serve` prints the warning. Backups do not run until
  a target is set with `skein-node backup-target`.
- **Rebuild sentence.** If the rebuild marker from a rollback is present, `serve` says
  the node's state must be rebuilt from the log.

`serve` never runs a backup, never runs an update, and has no timer for them. It only
prints.
