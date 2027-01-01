# Bring Your Own Agent (BYOA)

HandySwarm does not lock you into Hermes or OpenClaw. You can write your own
local agent in Python, Node.js, Go, or any other language and plug it straight
into **Agent Dock** under **Swarm Control**.

HandySwarm supplies the local OpenAI-compatible model API for your agent while
keeping hard runtime safety guardrails (immutable enforced hooks and the node
policy proxy) active underneath.

## Two ways to connect your own agent

Open **Swarm Control -> Agent Dock**. Right alongside **Hermes** and
**OpenClaw**, you will see **Bring Your Own Agent**.

### 1. Local HTTP Server

Use this if your agent runs as a small local web service on your machine:

1. Start your agent listening on loopback only (for example,
   `http://127.0.0.1:9100`) with a health route such as `GET /health` that
   returns HTTP 200.
2. In **Bring Your Own Agent**, select **Local HTTP Server**.
3. Enter a **Name**, the **Loopback Endpoint** (`http://127.0.0.1:9100`),
   and your **Health Check Path** (default `/health`).
4. Click **Add Your Own Agent**, then click **Test Connection** to verify it
   responds.

Non-loopback and external URLs are rejected by default so custom agent traffic
stays on your machine.

### 2. Local Script / Program

Use this if your agent is a standalone script or compiled binary:

1. Select **Local Script / Program**.
2. Enter the executable in **Command / Executable** (for example `python3`
   or `/path/to/my-agent`), optional comma-separated **Arguments**, and an
   optional **Working Directory**.
3. Click **Add Your Own Agent**, then click **Test Connection**.

For safety, HandySwarm never wraps custom commands in `sh -c` or `cmd /c`,
and shell interpreters are rejected. **Test Connection** runs a non-executing
dry-run check that verifies the executable and working directory exist.

## Talking to HandySwarm' local model API

Every registered custom agent is shown the node's local OpenAI-compatible
endpoint (for example `http://127.0.0.1:18788/v1`, or whichever loopback
port your node's dock model listener is bound to).

### Minimal 10-line Python agent

```python
import json, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

MODEL_API = "http://127.0.0.1:18788/v1/chat/completions"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/health" else 404)
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        req = urllib.request.Request(MODEL_API, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as resp:
            self.send_response(200); self.end_headers(); self.wfile.write(resp.read())

HTTPServer(("127.0.0.1", 9100), Handler).serve_forever()
```

### Minimal 10-line Node.js agent

```js
import http from 'node:http'

const MODEL_API = 'http://127.0.0.1:18788/v1/chat/completions'

http.createServer(async (req, res) => {
  if (req.method === 'GET' && req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' })
    return res.end(JSON.stringify({ ok: true }))
  }
  const chunks = []
  for await (const c of req) chunks.push(c)
  const upstream = await fetch(MODEL_API, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: Buffer.concat(chunks) })
  res.writeHead(upstream.status, { 'Content-Type': 'application/json' })
  res.end(await upstream.text())
}).listen(9100, '127.0.0.1')
```

## Safety guardrails

- Every Bring Your Own Agent entry is automatically bound to an immutable
  `HarnessSetup` with HandySwarm' default enforced hooks.
- Custom agent registrations are persisted locally under
  `<state>/dock/custom-agents.json` with private file permissions
  (`0600` on Unix, private user ACL on Windows).
- HTTP endpoints must be loopback (`127.0.0.1`, `localhost`, or `[::1]`),
  and health checks never follow redirects.

