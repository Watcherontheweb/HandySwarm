# SkeinWorks M6 GUI: "Keep running in background" (tray mode) for minor-used devices

Status: feature spec, [household]. Requested by the owner: a simple "always on in the background" setting for the minors' computers, so that closing the window (X) leaves the program running in the notification area (tray). It is a presence and convenience feature only (section 6). Plan references are to remaining-gates plan version 4. Paths are repo-relative or generic.

## 1. What the client is today

- The front end is a React/Vite single-page web app. The Go shim serves the built files (\`backend/internal/server/static.go\`) and the app is opened in an ordinary browser over the tailnet.
- It is not a PWA: no web app manifest, no service worker, no install prompt.
- It is not a desktop wrapper: there is no Tauri, Wails, Electron or native shell in the tree. (A \`@capacitor\` package sits under \`node_modules\` as a transitive dependency only; nothing uses it.)
- Plan v4 keeps this model: two HTTPS origins per machine (GUI origin, signing origin), sessions bound to the client's tailnet node and device tier (3.6, 3.7), and packaging in Gate 6 (7).

**A browser tab cannot do what was asked.** A page cannot cancel the window close button, own a tray icon, add a tray menu, start at login or keep running after its window closes. Background Web Push needs a service worker and a push service, and still gives no tray. So the feature needs a small native client on the minors' Windows machines.

## 2. Behavior

Setting: **Keep running in background** (\`background_mode\`), one value per registered device (\`device_id\` = the device's tailnet node identity, plan 3.7).

| Device tier | Default when unset |
|---|---|
| minor-used [household] | ON |
| personal, shared | OFF |

With it ON, the desktop client on that device behaves as follows:

1. **Close hides.** The window close button, Alt+F4 and the system menu's Close all hide the window to the tray. The process, its websocket and its session stay alive. The window state is not lost; reopening shows the same view.
2. **Tray icon and menu.** Left-click or double-click on the icon opens the window. Right-click menu:
   - **Open**
   - **Quit**, shown only as section 3 allows
   - a status line, greyed out: "Running in background"
3. **Start at login.** The client starts when the Windows user signs in, hidden in the tray, and opens no window.
4. **Notifications while hidden.** New messages and approval results for the signed-in minor raise a Windows toast from the tray process, whether or not the window is visible. Clicking a toast opens the window on that conversation.
   - Toast text is generic by default ("New message", "Your request was approved"), with no message body, because Windows shows toasts on the lock screen.
   - Guardian approval cards are never shown or actionable on a minor-used device; they show "approve from your phone" (plan 6.5). The tray changes nothing about that.
5. **Visible state.** The settings page shows the value and who may change it. On a minor-used device it is read-only and says "Set by a guardian".

With it OFF, close means exit, there is no tray icon, and there is no start at login. That is the current browser behavior.

## 3. Who controls it

- **The authority is the authority log, not the client.** \`background_mode\` and \`quit_policy\` are fields of the device's registration entry (or a later device-settings entry) in the authority log. The client reads them through the node and obeys them. There is no client-local or registry flag that decides the value.
- **Who may write it.** Only an adult guardian of a minor who uses the device, or the owner. It is written with the normal signed path: the node builds the request, and the guardian signs on the signing origin of their own trusted device (plan 3.4). Verifiers reject the entry if:
  - the author is a minor;
  - the countersigned client device is minor-used or unregistered (plan 3.4, 4.8 "never self-grantable");
  - the author is not a guardian of a minor using the device, and is not the owner.
- **Adult sessions on minor-used devices are refused** (plan 3.6), so a guardian cannot change the setting by signing in on the minor's machine. The change always comes from the guardian's own device and reaches the client through sync.
- **Adult devices.** On a personal device the adult user may toggle it for that device from settings; it is still recorded.
- **Quit on a minor-used device.** Proposed default: **hidden**. Quit never appears in the tray menu or anywhere in the window. The client also refuses quit requests from the window (for example a \`window.close()\` call) and turns them into hide. It exits only through an OS shutdown, sign-out or restart, or when a guardian sets \`background_mode\` to OFF, which takes effect at the next sync or start.
  - The alternative is **approval-gated**: Quit is shown, and choosing it sends a request to the guardians. The client keeps running until a guardian approves on their own signing origin, and the approval is valid for one quit. This is open question 2.
- **Audit.** Every change is an authority-log entry, replicated and visible to every adult. Proposed entry and event names (to be aligned with the authority log spec that supersedes the Gate 1 audit journal spec, plan 1F item 12):

| Event | Actor | Detail |
|---|---|---|
| \`device.background_mode_set\` | guardian/adult or owner credential | \`device_id\`, \`tier\`, \`old\`, \`new\` |
| \`device.quit_policy_set\` | guardian/adult or owner credential | \`device_id\`, \`old\`, \`new\` (\`hidden\`/\`approval\`) |
| \`device.client_started\` | device node key | \`device_id\`, \`client_version\`, \`reason\` (\`login\`/\`manual\`/\`relaunch\`) |
| \`device.client_stopped\` | device node key | \`device_id\`, \`reason\` (\`quit\`/\`os_shutdown\`/\`setting_off\`); best effort, sent on clean exit only |
| \`device.presence_lost\` / \`device.presence_restored\` | system | \`device_id\`, \`absent_s\` |

  Presence events are recorded once per transition, never per heartbeat. None of these entries carries content, window titles or activity.

## 4. Implementation path

### 4.1 Recommendation: a small Windows tray shell around the existing web UI

Build one small desktop shell, \`skein-desktop\`, for Windows. It is a window that hosts the existing web UI unchanged in the system WebView2 runtime, plus a tray icon. The front end is the same build the shim serves today.

Why this and not the alternatives:

| Option | Verdict | Reason |
|---|---|---|
| Browser tab | No | cannot intercept close, no tray, no start at login |
| Installed PWA (Edge/Chrome app window) | No, alone | close still exits; no tray icon or menu; start at login is a separate browser feature; notification behavior depends on the browser |
| Installed PWA + tiny tray helper | Workable fallback | the helper owns the tray and relaunches the PWA window when it closes, but "X hides" becomes "X closes, helper reopens hidden", which flickers; two programs to install and update; the helper cannot tell a user close from a crash without polling |
| Tauri tray shell (Rust + WebView2) | Good | mature tray API, single-instance and autostart plugins, small binary; adds a Rust toolchain to the build |
| **Wails-style Go tray shell (WebView2)** | **Recommended** | same Go toolchain as the backend, one module, one signing and update path (plan 0.2 item 5); tray and hide-on-close are supported; no second language |

Keep it simple: the shell adds no features of its own beyond the tray, hide-on-close, start at login, toasts, single instance and the heartbeat. It loads only the GUI origin of the household's node. Signing-origin pages open in the system browser as a top-level navigation, never inside the shell's webview, so the signing surface stays a separate origin (plan 3.2, 3.4).

The shell does not make a minor-used machine trusted. Sessions keep the countersigned device tier of the tailnet node they come from (plan 3.4, 3.7), so a shell on a minor-used device is refused adult sessions and ceremonies exactly as a browser is.

### 4.2 Windows start at login

| Mechanism | Use |
|---|---|
| **Per-user Run key** \`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\`, value = shell path + \`--tray\` | **Recommended.** Needs no admin rights, is per Windows user, and is easy to see and remove. The shell writes it when \`background_mode\` is ON and removes it when OFF. |
| Startup-folder shortcut | Equivalent; use only if the Run key is blocked by policy. |
| Scheduled task (at logon) | Not for start at login. A task with restart-on-failure is the optional watchdog (5.2), and creating one that a standard user cannot delete needs admin rights. |

Windows may delay Run-key programs briefly after sign-in. That is acceptable.

### 4.3 Single instance

- A per-Windows-user named mutex. A second launch (from the Start menu, a shortcut or a second login entry) signals the running instance to show its window, then exits.
- One tray icon per Windows session.

### 4.4 Heartbeat

- While running, the shell sends a heartbeat every 60 s to the node serving it, over the existing websocket or a small authenticated endpoint, bound to the session's proof of possession where a session exists (plan 3.6). With no one signed in, it is bound to the device's registration only and carries \`device_id\`, \`client_version\` and \`state\` (\`visible\`/\`hidden\`).
- The heartbeat carries no content and no activity data.

## 5. Honest limits

This feature keeps the app running for ordinary use. It is not a control a determined minor cannot get around.

### 5.1 What a minor can still do

- End the process in Task Manager, stop it from the command line, or sign out.
- Remove the Run-key entry, if the Windows account can write it.
- Uninstall the shell, if the account has admin rights.
- Use the app in a plain browser instead. The browser session works normally; it simply does not report shell presence.

### 5.2 What helps

- **Standard (non-admin) Windows accounts for the minors. Recommended.** A standard account cannot uninstall a per-machine install, change machine-wide settings, or create or delete admin-owned scheduled tasks. It can still end its own processes and edit its own Run key.
- **Optional watchdog.** A scheduled task owned by an adult administrator account, running as the minor's user, checks every minute and relaunches the shell hidden if it is not running and \`background_mode\` is ON. It never relaunches after an OS shutdown sequence, and it stops when \`background_mode\` is OFF. It narrows accidental or casual exits only. It is optional and off unless a guardian turns it on.

### 5.3 Detecting absence, never punishing it

- Each node serving a minor-used device tracks the last heartbeat per \`device_id\`.
- **Alert condition:** the device is reachable on the tailnet (online) but no shell heartbeat has arrived for the threshold (default 10 minutes), and \`background_mode\` is ON.
  - If the device is offline (powered off, asleep, off the tailnet), no alert is raised. The clock starts when the device is next seen online.
- The guardians get one notice: "The background app on a minor's computer has not reported for N minutes while the computer was on." It repeats at most once per day while the condition lasts, and a "running again" notice follows recovery.
- **Not a lock.** A missing heartbeat never locks the minor out, blocks chat, changes permissions, or pauses anything. It is information for the guardian.
- A minor using the plain browser shows as "no shell heartbeat". The notice says the background app is not reporting; it does not claim the minor did anything wrong.

## 6. Privacy and safety

- **Presence only.** The shell reports only that it is running, its version, and whether its window is visible or hidden.
- **No screen capture, no screenshots, no keystroke or input monitoring, no clipboard access, no window-title or application-usage tracking, no browsing history.** None of these is part of this feature, and none may be added under it.
- Toasts show generic text by default (section 2).
- The setting and presence events are visible to every adult, as authority-log entries are.

## 7. Gate placement

- **Gate 6 (packaging).** The shell is a packaged client binary, installed and updated by the signed updater (plan 7). It depends on:
  - device registration and tiers (Gate 2, plan 3.7);
  - the authority log and household mode (Gate 3, plan 4.8);
  - chat and notifications (Gate 4).
- Add to Gate 6: the \`skein-desktop\` Windows build, the device-settings fields \`background_mode\` and \`quit_policy\` with their verifier rules, the heartbeat and presence notices, and the optional watchdog.
- Nothing in Gates 1F to 5 changes. Until the shell ships, the minors use the browser as today.

### Exit tests

1. On a minor-used Windows device with the default, X, Alt+F4 and Close hide the window; the process stays alive and the websocket stays connected.
2. The tray icon appears; Open restores the same view; left-click opens the window.
3. After sign-out and sign-in to Windows (and after a restart), the shell starts hidden in the tray with no window shown; the Run-key value exists.
4. With the window hidden, a new message and an approval result for the signed-in minor each raise a toast with generic text; clicking it opens the window on that conversation.
5. With the default quit policy, Quit is absent from the tray menu, and a scripted \`window.close()\` hides rather than exits.
6. A second launch shows the existing window and exits; only one tray icon exists.
7. A guardian sets \`background_mode\` OFF from their own trusted device: the entry is signed on the signing origin, the client removes the Run-key value, close exits, and \`device.background_mode_set\` is in the log.
8. A settings change attempted from a minor-used device, or authored by a minor, or from an unregistered device, is rejected by verifiers and changes nothing.
9. Editing any local file, registry value or client setting on the minor's machine does not turn the feature off; the client reapplies the log value at start and on sync.
10. Adult sign-in, session certificate and ceremony from the shell on a minor-used device are refused, as from a browser.
11. Signing-origin pages never load inside the shell's webview; they open as a top-level page in the system browser.
12. Kill the shell while the device stays online: after the threshold the guardians get one notice; it repeats at most once per day; recovery sends "running again"; the minor's chat and permissions are unchanged throughout.
13. Power off or sleep the device: no absence notice is raised.
14. Adult personal device default: OFF, no tray, close exits; the adult can turn it ON for that device and the change is recorded.
15. Code and dependency check: the shell contains no screen-capture, input-hook, clipboard or window-enumeration API.
16. With a standard Windows account, the minor cannot uninstall the per-machine install; with the watchdog on, a killed shell is relaunched hidden within about a minute.

## 8. Open questions for the owner

| # | Question | Proposed default |
|---|---|---|
| 1 | How long without a heartbeat, while the device is online, before guardians are told? | 10 minutes; repeat at most once per day |
| 2 | On a minor-used device, is Quit hidden or approval-gated? | Hidden |
| 3 | Does the minor see that the app is running in the background? | Yes: the tray icon and a "Running in background" status line. It is not hidden from the minor |
| 4 | Install the optional watchdog on minor-used devices? | Off unless a guardian turns it on |
| 5 | Should adult personal devices be able to turn it on for themselves? | Yes, default OFF |
| 6 | Should toasts show message text, or generic text only? | Generic text only |
| 7 | Should shared devices default to ON or OFF? | OFF |
