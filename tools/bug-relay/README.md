# HandySwarm bug report relay

This separate service receives reports from HandySwarm and creates issues labeled `user-report` in `Watcherontheweb/HandySwarm`. It is not deployed automatically.

Build from the repository:

```sh
cd tools/bug-relay
go build -o bug-relay .
go test ./...
```

Environment:

- `BUG_RELAY_GITHUB_TOKEN`: required GitHub token with permission to create issues in the repository. Never put this token in the app.
- `BUG_RELAY_DATA_DIR`: required private directory for screenshots and optional follow-up email addresses. Keep it private and remove old reports according to your retention policy.
- `BUG_RELAY_ADDR`: listening address, default `127.0.0.1:8788`.
- `BUG_RELAY_TRUST_PROXY`: set to `true` only behind a trusted reverse proxy that appends the client address to `X-Forwarded-For`.

Serve the relay over HTTPS using a reverse proxy. Then set `defaultBugReportEndpoint` in `backend/internal/server/support.go` to `https://your-host/reports`, or set `HANDYSWARM_BUG_REPORT_ENDPOINT` in the app's environment.

## API

`POST /reports` accepts `application/json`, up to 6 MiB:

```json
{
  "schema": 1,
  "type": "bug",
  "what_happened": "The window froze.",
  "trying_to_do": "Start a model.",
  "email": "optional@example.com",
  "log": "cleaned-up log",
  "screenshot": "base64-encoded PNG",
  "app_version": "0.1.0-alpha",
  "os": "Linux (amd64)",
  "gpu": "GPU name"
}
```

`type` is `bug` or `suggestion`. Email, log, and screenshot are optional.

The app can also send these optional diagnostic fields:

- `category`: `install-setup`, `model-connection`, `slow`, `crash`, `ui`, `pairing`, `chat`, `suggestion`, or `other`.
- `screen`: the screen, sub-tab, and app state when the report form opened.
- `environment`: app version, build, operating system, and hardware.
- `machines`: connected computers and model servers and their health.
- `settings`: settings relevant to that screen.
- `recorded_logs`: detailed logs recorded at the user's request.
- `model_diagnostics`: model connection details when the model could not generate follow-up questions.
- `followups`: optional answers, each with `kind`, `question`, and `answer`. `kind` is `steps`, `expected`, `actual`, `frequency`, `started`, `error`, or `other`.

The user can preview every diagnostic field and choose not to send it. Older reports without these fields are still accepted.

## Issues

Each issue uses the sections Summary, Steps, Expected, Actual, Frequency, Environment, and Logs. Answers that do not fit those sections appear under Additional answers. Every issue receives the label `user-report` and a category label such as `category:crash`. If the category is missing, the relay determines it from the description.

Success returns HTTP 201:

```json
{"report_number": 42, "issue_url": "https://github.com/Watcherontheweb/HandySwarm/issues/42"}
```

Errors return `{"error": "..."}` with HTTP 400, 413, 429, or a server error. Each IP can send five reports per ten minutes. The relay removes private details from text again before creating an issue. Screenshots and email addresses are stored privately on the relay, not posted to the public issue. `GET /healthz` reports whether the service is running.
