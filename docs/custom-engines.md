# Adding your own local inference engine

HandySwarm talks to local model engines through the common OpenAI-compatible
HTTP API. It ships with presets for llama.cpp, Magnitude, Ollama, LM Studio,
MLX / mlx-lm, vLLM, SGLang, KoboldCpp, Jan, TabbyAPI / ExLlama, OpenVINO
Model Server, Gufo, and TensorFold, plus a "Custom OpenAI-compatible" slot. If your engine is not
listed, you can still add it. No engine programs or model weights are bundled;
you install and start your own.

## The smallest contract an engine needs

HandySwarm only needs two routes on a local address:

| What | Route (default prefix `/v1`) | Reply |
| --- | --- | --- |
| List models | `GET <prefix>/models` | JSON with a `data` array of objects that each have an `id` |
| Answer a prompt | `POST <prefix>/chat/completions` | JSON with `choices[0].message.content` |

Example model list reply:

```json
{ "object": "list", "data": [ { "id": "my-model", "object": "model" } ] }
```

Example chat request:

```json
{ "model": "my-model", "messages": [ { "role": "user", "content": "Hello" } ] }
```

The engine must listen on this computer only: `http://127.0.0.1:<port>` or
`http://localhost:<port>`. HandySwarm refuses other hosts, `https`, passwords
in the address, redirects, and shell characters.

## Easiest way: the Add Custom Engine form

1. Open **Models**, then the **Engines** tab.
2. Open **Advanced / More Engines**.
3. Under **Your own engines**, fill in **Add Custom Engine**: a name, the
   local address, and optionally the API path prefix (leave `/v1` unless your
   engine uses something else) and notes.
4. Press **Add engine**. The engine appears with **Select**, **Edit**, and
   **Delete** buttons, and its running status is checked like the presets.

## For developers: drop-in JSON files

Put one small JSON file per engine in `<state>/engines/custom/`. The node
picks it up without a restart.

```json
{
  "id": "my-bridge",
  "name": "My local bridge",
  "endpoint": "http://127.0.0.1:9099",
  "api_path_prefix": "/v1",
  "notes": "Wraps my own model server"
}
```

Rules:

- `id`: 1 to 40 lowercase letters, digits, `-` or `_`. If omitted, it is made
  from the name. It cannot be a built-in engine name.
- `name`: up to 80 characters.
- `endpoint`: required, `http://127.0.0.1:<port>` or `http://localhost:<port>`.
- `api_path_prefix`: optional, defaults to `/v1`.
- `notes`: optional, up to 500 characters.
- Unknown fields are rejected. Invalid files are skipped and listed in the
  Engines tab.

Drop-in engines can be selected, tested, and used from the Engines tab, but
they are edited or removed by changing their file.

## Minimal starter bridge

If your model server speaks a different API, a tiny local bridge that answers
the two routes above is enough. Any language works. The bridge should listen
only on `127.0.0.1`, answer `GET /v1/models` with the list format above, and
answer `POST /v1/chat/completions` by calling your server and returning the
reply in the OpenAI chat format. Then add it with the form or a drop-in file.

## Shared ports

Some engines use the same default port (llama.cpp, MLX, Gufo, and TensorFold
all use 8080;
vLLM and OpenVINO Model Server both use 8000). When two engines share an
address, HandySwarm checks it once and notes that a reply does not prove
which engine is running. Give one of them a different port under
**Advanced / More Engines** if you run both.
