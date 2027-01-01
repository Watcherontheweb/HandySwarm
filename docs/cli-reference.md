# skein-node command line reference

`skein-node` is the binary that runs a household node. Its subcommands are picked by the first argument:

```
skein-node <subcommand> [flags]
```

The usage line lists every subcommand:

```
skein-node <init|join|serve|recover|rotate-sheet|doctor|backup-target|backup|backup-check|export|update> [flags]
```

An unknown subcommand is refused. With no subcommand, the bare command runs the node API server with `-state`, `-socket` and optional repeatable `-allow-uid`.

Backup, export and update are described in full in `docs/operator-backup-export-update.md`. This page only lists their flags.

## Setup

### init

First-run setup on a fresh machine. It creates the household, writes the node's keys into the state directory and shows the backupKey (the recovery sheet) on the terminal.

| Flag | Meaning |
| --- | --- |
| `-state <dir>` | State directory. Required. |
| `-allow-unlisted-terminal` | Allow a terminal that is not in the known list. |
| `-signing-host <host>` | Signing hostname for the passkey ceremony. |
| `-hostname <name>` | Generic tailnet name to join as. Optional. |

In the default build, `init` refuses with exit `2`. The ceremony runs in the development node build.

### join

Enrols this machine into a household that already exists.

| Flag | Meaning |
| --- | --- |
| `-genesis <hash>` | The household's genesis hash, as 256 bits of base32 or a join QR payload. Required. |
| `-peer <peer>` | The peer to pull the log from. Required. |
| `-node <id>` | This machine's node id. Required. |
| `-tier <tier>` | Device tier: `trusted` or `shared`. Empty means a minor-used node. |
| `-minor-used` | This node is used by a minor and needs no auth key. |
| `-from-gui` | Started from the GUI window; the owner's signing request opens as a popup. |
| `-signing-host <host>` | The household's signing hostname. |
| `-scheme <scheme>` | The signing hostname's scheme. |

Positional arguments are refused.

### recover

Adds a credential or re-issues the backupKey for an existing household. It talks to a node that is already serving, over that node's local socket.

| Flag | Meaning |
| --- | --- |
| `-sheet` | Recover using the 34-word backupKey. Required. |
| `-socket <path>` | The serving node's unix socket path. |
| `-allow-unlisted-terminal` | Allow a terminal that is not in the known list. |

### rotate-sheet

Issues a new backupKey and retires the old one.

| Flag | Meaning |
| --- | --- |
| `-state <dir>` | State directory. |
| `-allow-unlisted-terminal` | Allow a terminal that is not in the known list. |
| `-signing-host <host>` | Signing hostname for the passkey ceremony. |

## Running the node

### serve

Runs the node until the process is stopped.

| Flag | Meaning |
| --- | --- |
| `-state <dir>` | State directory. Required. |
| `-socket <path>` | Node API unix socket path. Required. |
| `-signing-host <host>` | Signing hostname on the tailnet. Required. |
| `-hostname <name>` | Generic tailnet name to join as. Optional. |
| `-allow-uid <uid>` | Allowed uid on the socket. Repeatable. |
| `-gateway-socket <path>` | Model gateway unix socket path. Empty turns turns off. |
| `-gateway-model-user <user>` | Account the model server runs as. |
| `-gateway-node-group <group>` | Group shared by the node and the model server. |
| `-pool-tokens <n>` | Model gateway token budget for the whole node. |
| `-share-table <file>` | Share table file: a JSON object of group to tokens. Optional. |

At start, `serve` warns when no backup target is stored, and after a rollback. It never runs a backup, export or update itself.

### doctor

Checks the node's setup and reports problems.

| Flag | Meaning |
| --- | --- |
| `-state <dir>` | State directory. Required. |
| `-signing-host <host>` | Signing host name. |
| `-socket <path>` | Node API socket path. Optional. |
| `-gateway-socket <path>` | Model gateway socket path. Optional. |

## Backup

### backup-target

    skein-node backup-target -state <dir> [-set <target>]

Stores the backup target given by `-set`, or shows the stored target when `-set` is omitted. A target is `dir:/absolute/path` or `s3://bucket/prefix`. There is no default destination.

### backup

    skein-node backup -state <dir> [-target <target>] [-runtime-dir <dir>]

Writes one encrypted backup and its signed manifest to `-target`, or to the stored target when `-target` is omitted. `-runtime-dir` is where the temporary snapshot goes (default `<state>/backup-runtime`).

### backup-check

    skein-node backup-check -state <dir> -file <backup> [-manifest <file>]

Checks a backup file against its manifest. `-manifest` defaults to `<file>.manifest.json`.

## Export

    skein-node export -state <dir> -out <file> [-after <hash>]

Writes a signed export of the node's log entries to `-out`. `-after` exports only entries after the given entry hash. `-out` must not be inside the state directory, and an existing file is not replaced.

## Update

| Command | Flags |
| --- | --- |
| `update stage` | `-state <dir> -binary <path> -artifact <file> -release <file>` |
| `update install` | `-state <dir> -binary <path>` |
| `update probe` | `-state <dir> -evidence <file>` |
| `update rollback` | `-state <dir> -binary <path> [-order <file> -sig <file>]` |
| `update status` | `-state <dir>` |

Release keys are built into the app. If `<state>/release-keys.json` exists, it replaces the built-in keys. Staging is refused if that file is malformed or unreadable.

## Exit codes

For backup, export and update, `0` means the command did its job, `2` means the command line or the setup was refused, and `1` means the command ran and failed. See `docs/operator-backup-export-update.md`.

## Notes

- These commands never print a key, a seed, a token or message content. The backupKey is shown on the terminal only, during `init`, `recover` or `rotate-sheet`.
- Do not point two nodes at the same state directory.
- Signatures use Ed25519 only.
