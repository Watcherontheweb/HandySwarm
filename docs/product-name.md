# Product name

The product name is **HandySwarm** (chosen December 2026). "SkeinWorks" was the working name used before that.

## Where the name lives

The user-facing name is kept in two places, one per language:

| Place | Used for |
|---|---|
| `backend/internal/brand/brand.go`, constant `ProductName` | The setup page title and heading (`skein-node init`), the passkey relying-party name sent by the setup page, the relying-party name in the recovery and peer-recovery browser scripts (replaced when the script is served), and the organisation in the self-signed loopback certificate. |
| `frontend/src/lib/brand.ts`, constant `APP_NAME` | The web app: the sign-in and setup screens, and the browser tab title (`frontend/index.html` carries `%APP_NAME%`, which the build fills in from `APP_NAME`). |

The desktop app's window title, tray tooltip, application name and packaging metadata (`desktop/app.go`, `desktop/wails.json`, `desktop/build/`) spell the product name directly.

A few notices shown to users still spell the product name directly rather than reading the constant: the memory, engines and model-browser notices, the voice licence note, the exported training model card, and the egress-hardening instructions. Search for the product name when renaming.

## Renaming later

1. Change `ProductName` in `backend/internal/brand/brand.go`.
2. Change `APP_NAME` in `frontend/src/lib/brand.ts` (and `APP_INITIAL` if the first letter changes).
3. Update the desktop titles and the directly spelled notices listed above.
4. Rebuild. Run the backend and frontend tests; some tests compare against the current name and will point at anything missed.

## Not covered by these constants

- Code comments, package documentation and specs mention the old working name; they are not shown to users.
- Identifiers, file names, command names (`skein-node`, `skein-shim`, `skeinworks-desktop`), Go module paths (`skeinworks/shim`, `skeinworks/desktop`), bundle and service identifiers (`org.skeinworks.desktop`), storage key prefixes (`skein.`), HTTP header names (`X-Skein-*`) and environment variables (`VITE_SKEIN_BACKEND`) are internal names, not the displayed product name.
- On-disk locations keep their old spelling so existing settings and data are still found: the desktop settings folder `<user config dir>/SkeinWorks/`, the desktop log folder, the autostart file names, and the Windows start-at-login Run value name `SkeinWorks`.
- The passkey relying-party name literal inside the embedded recovery scripts stays spelled `name: "SkeinWorks"`; `brand.Script` swaps it for the current product name when the script is served.
- The seeded sample workspace and its welcome messages are named "SkeinWorks" as sample data (`backend/internal/seed/seed.json`, `frontend/src/mock/data.ts`). That is workspace data a household can rename, not branding.
- A passkey's relying-party name is stored by the authenticator when the passkey is created. Renaming changes it for new passkeys; existing ones keep the name they were created with.
