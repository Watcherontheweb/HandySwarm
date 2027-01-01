# HandySwarm desktop app

A standalone desktop app for HandySwarm: its own window, a system-tray icon, close-to-tray, start-at-login support, and one installer per operating system that carries the app and its node together. It is built with [Wails v3](https://wails.io) (MIT licence), which is Go-native and uses the operating system's built-in web view (WebKitGTK on Linux, WKWebView on macOS, WebView2 on Windows), so no browser is bundled and normal use never opens a web browser. A normal browser can still open the same web UI as a fallback, for example from a phone.

This folder is its own Go module (`desktop/go.mod`). It does not change `backend/go.mod` or the backend build.

## How it fits together

- The window shows the **same web UI that `skein-node` serves** on its loopback GUI listener (`skein-node serve -gui-listen 127.0.0.1:<port> -dist <frontend/dist>`). The app does not carry a second copy of the UI.
- Every request from the window (pages, `/api/...`, websockets) goes through a small in-process proxy to that loopback listener. The proxy rewrites `Host` and `Origin` to the node's loopback address, so the node's loopback host/origin checks pass and the page's same-origin calls work with no CORS setup.
- The node is reached in one of two ways:
  - **Attach**: `node.url` (or `-node-url`) points at a node GUI that is already running. The app never stops a node it attached to.
  - **Start**: when `node.state`, `node.socket` and `node.signing_host` are set, the app starts `skein-node serve` itself on `127.0.0.1` (a free port, or `node.port`), waits until the GUI answers, and stops it on a real Quit (SIGTERM on macOS/Linux, then kill after a timeout). On Linux the kernel also ends the node if the app dies unexpectedly, and on Windows a kill-on-close job object does the same, so no orphan node is left behind.
  - If neither is configured, or the node cannot be reached, the window shows a short "cannot reach the local node" page.
- Only loopback addresses (`127.0.0.1`, `::1`, `localhost`) are accepted.

## Settings

Settings file: `<user config dir>/SkeinWorks/desktop.json` (override with `-config`). See `desktop.example.json`.

| Field | Meaning |
|---|---|
| `node.url` | Attach to a running node GUI, e.g. `http://127.0.0.1:8787/` |
| `node.binary` | Path to `skein-node` (default: beside the app, then on PATH) |
| `node.state`, `node.socket`, `node.signing_host` | Passed to `skein-node serve`; all three are needed for the app to start the node |
| `node.dist` | Built web UI folder passed as `-dist` |
| `node.port` | Loopback GUI port for the started node; `0` picks a free port |
| `node.extra_args` | Extra `skein-node serve` flags |
| `device_tier` | `minor-used`, `personal` or `shared`; decides defaults |
| `background_mode` | ON: closing the window hides it to the tray. OFF: closing quits. Default ON for minor-used, OFF otherwise |
| `quit_policy` | `allowed`, `hidden` (Quit is not offered; quit becomes hide) or `approval`. Default `hidden` for minor-used, `allowed` otherwise |
| `start_hidden` | Start with no window, only the tray (only when background mode is ON) |

Flags: `-tray` (start hidden, used by start-at-login), `-headless` (start the node with no window, for this launch only), `-node-url`, `-config`, `-print-autostart` (prints the start-at-login entry, changes nothing), `-install-autostart`, `-remove-autostart`, `-autostart-status`, `-version`.

`-headless` needs a tray, because the tray is the only way back to the window. When the background policy shows no tray icon, the shell prints a warning and opens the window instead of leaving the user with no way in.

Tray menu: **Open**, **Hide to tray now**, a greyed status line ("Running in background"), and **Quit** unless the quit policy is `hidden`. Clicking the tray icon opens the window. A second launch brings the existing window forward instead of starting twice.

Following the background/tray spec, the authority for `background_mode` and `quit_policy` is the node's authority log. At start, and every 30 seconds after, the app reads `GET /desktop/prefs` from the node's loopback GUI listener. Priority: the authority-log `background_mode` / `quit_policy`, then the node's stored desktop preferences (`close_to_tray`, `start_on_login`, written with `PUT /desktop/prefs`), then the local settings file, which is the fallback when the node is offline or still starting. The desktop routes answer only loopback callers with a loopback Host header, refuse cross-site browser requests, and writes need the `X-Skein-Desktop: 1` header. The authority-log values are read-only there; they change only through signed authority-log entries. `start_on_login` is a local-config fallback field.

## Quit

Tray Quit and a window close that means quit go through a quit guard. The local quit policy decides first (hidden becomes hide; approval waits for one recorded guardian approval). Then the guard asks `GET /desktop/quit-check` on the node, which refuses while the authority-log quit policy is `hidden` or `approval`, or while a training run is recorded as running. If the node cannot be reached, the local policy alone decides. After an allowed quit the shell stops the `skein-node` child it started (SIGTERM, then kill after a timeout) and runs an anti-orphan check that the child process is gone. Forced shutdown (OS shutdown) skips the policy checks but still stops and verifies the child. Note: the approval-gated Quit still has no channel that delivers a guardian's approval to the shell, and training runs are not recorded as `running` while they execute, so the busy check cannot see them yet.

## Signing pages

Signing and sign-in pages are not loaded inside the app window. A document navigation to a signing path is handed to the system browser, and a same-origin script served by the app catches `window.open` signing popups and sends their URL to the app. The launcher accepts either a loopback `http://127.0.0.1:<port>/...` or `http://localhost:<port>/...` signing/auth path on the active node port, or an https URL whose scheme, host and port exactly match the signing origin the local node reports in `GET /desktop/prefs` (`signing_scheme`, `signing_host`, taken from the node's own `-signing-host` configuration). It refuses every other external host, other schemes, other ports, user info, `..` paths and shell metacharacters. It opens with `xdg-open` (Linux), `open` (macOS) or `rundll32 url.dll,FileProtocolHandler` (Windows). Because the signing page then runs in the system browser rather than a popup owned by the app window, the result comes back through the web UI's existing "I finished signing in" check (`GET /api/auth/passkey/result`), not through the popup message.

## Icon

`assets/icon.png` (drawn from `icon.svg`, original artwork) is embedded and used as the application and tray icon.

## Building

You need Go 1.25 or newer and Node/npm for the web UI.

`build.sh` uses plain `go build` and needs no Wails command-line tool.

### Linux

On Linux the app is built with Wails' pure-Go mode (`-tags purego`), which loads the system GTK 3 and WebKitGTK 4.1 libraries at run time. **No development headers are needed to compile.** Running it needs the runtime libraries `libgtk-3-0` and `libwebkit2gtk-4.1-0`, which ship with normal desktop installs.

~~~sh
cd desktop
./build.sh            # builds the web UI and the node, then bin/HandySwarm
./build.sh linux      # the same, plus the tarball and the installer script
~~~

Without `-tags purego`, the default Linux build of Wails needs CGo plus the GTK 4 and WebKitGTK 6.0 development headers. To keep `go build ./...` and `go test ./...` working on machines without those headers, a small stub is built instead when the tag is absent.

### Windows

~~~sh
cd desktop
./build.sh windows    # bin/HandySwarm.exe (no console window) and the Windows installer
~~~

The app needs the Microsoft Edge WebView2 runtime, which is included in current Windows 10 and 11. `build/windows/skeinworks-desktop.manifest` holds the application manifest (as-invoker, per-monitor DPI).

### macOS

Wails v3 on macOS uses pure-Go bindings, so the binary can be cross-compiled from Linux:

~~~sh
cd desktop
./build.sh darwin     # bin/skeinworks-desktop-darwin-arm64 and -darwin-amd64, then the .app and .pkg
~~~

For **public distribution**, macOS builds must be signed with an Apple Developer ID certificate and **notarized by Apple** (`codesign`, `notarytool`, `stapler`). Without that, Gatekeeper warns or blocks the app on other people's Macs. Local builds for your own Macs can run unsigned.

## Installers

One installer per operating system, the same file on every node of a household. Each one installs the app **and** the node together and writes a settings file when the user does not already have one. New installs open a normal window; upgrades keep existing settings. **General Settings > Start hidden every time** changes whether the app starts hidden.

| OS | Installer | Built by |
|---|---|---|
| Windows | `bin/HandySwarm-<version>-windows-x86_64-setup.exe` (NSIS setup, per-user, no admin rights, optional desktop shortcut, Start menu shortcuts, entry in Windows Apps for uninstalling) and `bin/HandySwarm-<version>-windows-x86_64.exe` (self-contained Go installer, per-user) | `makensis` and `go build` |
| macOS | `bin/HandySwarm-<version>-macos-universal.pkg` (productbuild, installs `HandySwarm.app` into `/Applications`, postinstall writes the settings file) | `pkgbuild` + `productbuild` |
| Linux | `bin/HandySwarm-<version>-linux-x86_64-installer.sh` (copies into `~/.local/share/HandySwarm`, includes `uninstall.sh`) and the matching `.tar.gz` | plain `sh` and `tar` |

The installers write `node.binary` and `node.dist` pointing at the copies they installed, plus per-user defaults for `node.state`, `node.socket` and `node.signing_host` (`<settings folder>/node-state`, its `run/node.sock`, and `localhost`), so a fresh install starts its own node on first launch. If the desktop app finds any of those three missing, it fills in the same defaults and saves them. Values that are already set are never changed, and an existing settings file keeps everything it already has. Before replacing or removing files, the installers close a HandySwarm that is running from the install folder, and stop with a message if it cannot be closed.

Linux and Windows packaging need Python 3 on the build machine. Windows installer options include `--silent` and `--dir <directory>`. Linux installer options include `--prefix <directory>`.

## Start at login

The app installs, removes and checks its per-user start-at-login entry (no sudo or admin rights) with `-install-autostart`, `-remove-autostart` and `-autostart-status`:

- macOS: `~/Library/LaunchAgents/org.skeinworks.desktop.plist`
- Windows: the per-user Run key `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, value `SkeinWorks`
- Linux: `~/.config/autostart/skeinworks-desktop.desktop` (honours `$XDG_CONFIG_HOME`)

When the node is reachable at start, the shell also installs or removes the entry to match the node's `start_on_login` preference (and removes it when background mode is off).

Each entry starts the app with `--tray`, so it starts hidden in the tray.

## Tests

~~~sh
cd desktop
go test ./...              # pure-Go lifecycle tests, all platforms
go test -tags purego ./... # also the flag tests, with the real GUI code compiled
~~~

`app_test.go` covers the flags, including `-headless`: the positive cases (flag alone, flag with a loopback `-node-url`, `-headless -version`) and the negative cases (a stray argument after `-headless`, a non-loopback node URL with `-headless`).

## Not done yet

- Not yet opened on a live desktop on any OS.
- Approval-gated Quit: the shell records a guardian quit request with `POST /desktop/quit-request` and polls `GET /desktop/quit-check`; a guardian's decision is recorded with `desktopRoutes.DecideQuitRequest` on the node. No guardian-facing route or UI calls that decision yet, so a guardian cannot approve from their own device until one is added.
- Notifications from the tray, code signing and notarization.
- The installers were written on a Linux machine. The macOS `.pkg` was **not built or tested** here (`pkgbuild` and `productbuild` are not available offline). Windows and Linux packages are unsigned local builds unless separately signed. The Linux AppImage is not built either (`linuxdeploy` is not available).
- The installers fill in per-user defaults for the node fields (`node.state`, `node.socket`, `node.signing_host`), and the desktop app fills in any that are missing on first launch; see above.

## Licence

The desktop app is part of HandySwarm and is licensed under Apache-2.0 + NOCLAUDE (see `../LICENSE`).
Wails v3 keeps its own MIT licence.
