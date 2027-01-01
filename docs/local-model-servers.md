# Local model servers

Model Library → Downloads & Servers turns a verified GGUF download into a local model server.

## Profile format

Profiles are stored in `<state>/models/servers/profiles.json`:

```json
{
  "version": 1,
  "profiles": {
    "local-0123456789abcdef01234567": {
      "id": "local-0123456789abcdef01234567",
      "download_id": "0123456789abcdef0123456789abcdef",
      "name": "Test model",
      "engine": "llama.cpp",
      "sha256": "<64 lowercase hexadecimal characters>",
      "port": 18090,
      "settings": {
        "context_size": 4096,
        "threads": 4,
        "parallel": 1,
        "batch_size": 512,
        "device": "cpu",
        "flash_attention": "auto",
        "cache_type": "f16"
      },
      "revision": 1
    }
  }
}
```

`version` is 1. `id` is the identifier registered with the existing `ModelLifecycleManager`, the engine identifier used by bots and benchmarks, and the model name served by the engine. `download_id` refers to a verified record in `<state>/models/downloads/index.json`. `revision` increases when the profile changes. Optional `previous_settings` holds settings that can be restored by undoing a tuning change.

The profile never contains an executable path, model path or command-line arguments. The node finds the installed engine. The operator may set `HANDYSWARM_LLAMA_SERVER` to the absolute path of an installed `llama-server`; browsers cannot set this value.

## Lifecycle

On node startup, saved profiles are registered without starting any model. Existing lifecycle calls use the profile `id`:

- `StartModel(ctx, id, ModelRuntimeSettings{})`
- `StopModel(ctx, id)`
- `Status()`

Every start, including one made through the lifecycle manager by another component, checks the sandbox and the model checksum again. The profile cannot be replaced or removed through the generic lifecycle registration API.

## Sandbox

`modelSandbox` is the interface for choosing the sandbox. The current implementation uses `runner.BuildArgv` with bubblewrap. The model and engine are mounted read-only, the network is isolated, and the process receives a clean environment. The only connection is a private Unix socket, exposed by HandySwarm on a loopback port with a restricted set of model endpoints. If the sandbox is unavailable, the model does not start.

## Local API

All routes below require an adult owner or co-owner.

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/v1/models/servers` | Profiles, status, engine and sandbox availability |
| POST | `/v1/models/servers/save` | Save `download_id`, `name`, `engine`, `port` and `settings` |
| POST | `/v1/models/servers/start` | Start `{"id": "..."}` in the background |
| POST | `/v1/models/servers/stop` | Stop `{"id": "..."}` |
| POST | `/v1/models/servers/health` | Check `{"id": "..."}` |
