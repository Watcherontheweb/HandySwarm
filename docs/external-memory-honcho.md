# Optional external memory: connecting your own Honcho server

HandySwarm keeps long-term memory in its own built-in store by default (native
Go + SQLite). If you already run your own [Honcho](https://github.com/plastic-labs/honcho)
server, you can optionally point HandySwarm at it.

## Nothing from Honcho is bundled

HandySwarm ships **no Honcho code, no Honcho client library, and no Honcho
dependencies**. Honcho is licensed AGPL-3.0, so it is never embedded, linked,
or redistributed with HandySwarm. The connector is only a small HTTP client
written for HandySwarm that calls Honcho's documented REST routes on a server
**you** install and run separately. If you never turn it on, nothing changes.

## Connect it from the app

1. Start your Honcho server (see Honcho's own self-hosting guide). By default it
   listens on port 8000.
2. In HandySwarm, open **Models → Memory**.
3. Click **External Honcho Server (Optional)**. The badge shows
   **Connected**, **Honcho offline — using built-in memory**, or **Honcho offline**.
4. Click **Test Connection** to check it.
5. To change details, open **Advanced / Connection Settings**:
   - **Address**: an `http://` address on this computer (for example
     `http://127.0.0.1:8000`) or on a private home-network address. Public
     internet addresses, `https://`, addresses with a username/password, and
     redirects are refused.
   - **Workspace ID**: defaults to `skeinworks`.
   - **API key**: only needed if your Honcho server has authentication turned
     on. It is stored in a separate private file on the node, is never shown
     again after saving, and can be removed with **Clear Key**.
   - **Fall back to built-in memory if Honcho is offline**: on by default, so
     chat keeps working if Honcho is down.

## Routes used

| Purpose | Honcho route |
| --- | --- |
| Connection test | `GET /health` |
| Create workspace / peer / session if missing | `POST /v3/workspaces`, `POST /v3/workspaces/{ws}/peers`, `POST /v3/workspaces/{ws}/sessions` |
| Session or peer context | `GET /v3/workspaces/{ws}/sessions/{id}/context`, `GET /v3/workspaces/{ws}/peers/{id}/context` |
| Record a message | `POST /v3/workspaces/{ws}/sessions/{id}/messages` |

## Node API

- `GET /v1/memory/config` — signed-in users; returns settings, `api_key_set`, and status. Never returns the key.
- `PUT /v1/memory/config` (or `POST`) — admins only; saves settings, sets or clears the key.
- `POST /v1/memory/honcho/test` — admins only; probes the saved server or an address supplied in the request.

Settings live in `<state>/memory/config.json`; the key, if any, lives in
`<state>/memory/honcho.key`. Both are written atomically with 0600 permissions.

## Current limits

- The connector is tested against a local fake Honcho server, not a full
  Docker Honcho deployment.
- Chat turns do not yet read or write memory through this connector; the
  adapter (`FetchContext`, `RecordMessage`) is ready for that wiring.
