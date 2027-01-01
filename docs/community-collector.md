# HandySwarm Community Collector Operator Guide

`skein-collector` is the lightweight server that receives anonymous, coarsened benchmark batches from opt-in HandySwarm nodes and serves offline-signed daily recommendation feeds and versioned benchmark standards back out.

## Security and Privacy Guarantees

- **Strict zero-IP-logging:** The HTTP handler never reads, stores, or logs `RemoteAddr`, `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `User-Agent`, `Cookie`, or any other identifying request header. Go's `net/http` transport error log is discarded so even TLS or malformed-request errors cannot leak client IP addresses.
- **No private signing keys on the server:** `skein-collector` never holds a private signing key and never signs anything. It exports canonical unsigned JSON files plus SHA-256 digests so you can sign them offline on an air-gapped machine with Ed25519.
- **Fail-closed feed distribution:** `GET /v1/feed/recommendations` and `GET /v1/feed/standards` return `503 Service Unavailable` until a validly Ed25519-signed bundle is verified and loaded.
- **De-identified compact aggregation only:** Persisted state (`buckets.json.gz`, mode `0600`) stores only fixed-size running statistics per `(suite_version, category, subtype, hardware_class)`, coarse UTC day strings (`YYYY-MM-DD`), and a bounded ring buffer of truncated one-way SHA-256 hashes of per-batch random IDs.
- **Outlier and Sybil protection:** Every published aggregate requires at least 5 distinct batches (`MinBatches`) and drops statistical outliers beyond 3 MAD from the median. Any recommendation option that widens permissions, caps, or cloud use is dropped before export and refused on load.

## Minimal Storage Footprint

`skein-collector` never stores raw per-submission logs or unbounded sample arrays. Every incoming batch is folded immediately into fixed-size, O(1) running statistics per `(suite_version, category, subtype, hardware_class)` bucket and persisted atomically as gzip-compressed JSON (`buckets.json.gz`, mode `0600`):

- **Per-bucket structure (fixed O(1) size):** Welford online `mean` / `m2`, `min`, `max`, `count`, `batch_count`, coarse UTC `day` (`YYYY-MM-DD`), and a fixed-size Algorithm R reservoir capped at **64 samples** (`MaxReservoirSamples = 64`) for MAD outlier trimming and median estimation.
- **Bounded deduplication:** Duplicate batch rejection uses a fixed ring buffer of at most **10,000** truncated 128-bit SHA-256 batch digests (`DefaultMaxSeenBatches = 10000`, ~180 KiB gzipped at full capacity), so replay protection never grows linearly with submission volume.
- **Hard bucket cap with stale eviction:** Total buckets are hard-capped at **20,000** (`DefaultMaxBuckets = 20000`). When full, the stalest bucket (oldest `day`, tie-broken by lowest `batch_count`) is evicted automatically.
- **Measured disk footprint:**
  - **~200–210 bytes per full steady-state bucket** on disk (gzip-compressed; ~520 bytes uncompressed JSON).
  - **10,000 buckets** (e.g., across hardware classes, models/subtypes, categories, and suite versions) after **millions of community reports**: **~2.0 MiB** on disk (plus ~180 KiB for the full dedup ring buffer, **~2.2 MiB total**).
  - **Hard-cap worst case (20,000 full buckets + full dedup ring):** **~4.2 MiB** total on disk — zero risk of gigabyte or terabyte storage bills.

## Rich Telemetry and Queries

Rows may carry optional, strictly de-identified telemetry alongside the legacy `suite_version`, `category`, `subtype`, `hardware_class`, `day` and `value` fields. Legacy batches without these fields validate and aggregate exactly as before.

- **Model and quant:** `model_id`, `quant`.
- **Hardware class/SKU (never a serial, UUID or hostname):** `card_model`, `card_count`, `vram_total_gb`, `ram_tier_gb`, `cpu_arch` (`x86_64`, `arm64`), `os_family` (`linux`, `windows`, `macos`).
- **Runtime:** `backend`, `backend_version`, and a nested `setup` object limited to `context_len`, `kv_quant`, `flash_attn`, `mtp_draft_tokens`, `gpu_layers`, `batch_size`, `ubatch_size`, `spec_type`, `moe_cache_mib`, `threads_tier`, `np_slots`, `extra_flags`. Labels are short safe tokens; paths, addresses and secrets are refused.
- **Core speed/memory metrics:** `decode_tok_s`, `prefill_tok_s`, `ttft_ms`, `vram_used_mib`, `ram_used_mib`.
- **Benchmark score dimensions:** an extensible `scores` map. Keys must match `[a-z0-9_]{2,40}`, may not be a forbidden identity name, and are capped at 32 per row. Honesty is only one dimension: `quality`, `honesty`, `coding`, `tool_calling`, `instruction_following`, `reasoning`, `long_context`, `abstention`, `sycophancy_resistance`, `math`, `writing`, `safety_calibration` and any future dimension named by a new signed standards manifest all flow through without changing the collector. The optional `quality_score` and `honesty_score` fields are aliases folded into `scores.quality` and `scores.honesty`.

Forbidden identity field names are still refused at any depth, including inside `setup` and `scores`.

**What is kept when folding.** Each bucket is keyed by `(suite_version, category, subtype, model_id, quant, card_model, card_count, hardware_class, backend, setup_profile_id)`. Unique setups are stored once in a deduplicated `setup_profiles` table keyed by `sp_<12hex>`. Each bucket keeps, for `value`, every core metric and every score dimension, a fixed-size summary: count, mean, variance, min, max, and a 128-sample reservoir for median, p10, p90 and MAD-trimmed median. It also keeps distinct-batch count, first/last UTC day, and coarse monthly (`YYYY-MM`) rollups (samples, batches, mean decode, mean prefill, mean per score dimension). No raw submissions are stored.

**Bounds.** Defaults: 250,000 buckets, 50,000 setup profiles, 50,000 recent batch digests for duplicate rejection, 128 reservoir samples, 120 months per bucket. State is gzip-compressed JSON written atomically with mode `0600`; stale buckets are evicted at the cap, and unreferenced setup profiles are garbage-collected. The v2 state file is migrated on load.

### Query examples

```bash
# Most common card used to run a model, with speeds, score dimensions, setups and trend
skein-collector query -state /var/lib/skein/collector -model qwen4-35b-a3b

# Include buckets below the 5-batch quorum (local operator only)
skein-collector query -state /var/lib/skein/collector -model qwen4-35b-a3b --include-low-n

# Most popular models and quants on a card
skein-collector query -state /var/lib/skein/collector -card RTX-3060-12GB -card-count 2

# Public read-only HTTP (always Sybil-gated: buckets backed by fewer than 5 batches are excluded)
curl -s 'http://127.0.0.1:8790/v1/stats/model?model=qwen4-35b-a3b'
curl -s 'http://127.0.0.1:8790/v1/stats/card?card=RTX-3060-12GB&count=2'
```

### Measured rich footprint

Measured with 500 rich buckets, each carrying `value`, four core metrics, 12 score dimensions and 6 monthly rollups (about 84 samples per metric, so reservoirs are not yet full): **372,520 bytes gzip-compressed, about 745 bytes per bucket**, with 3 deduplicated setup profiles.

| Rich buckets | Projected gzip-compressed state |
|---|---|
| 10,000 | about 7 MB |
| 50,000 | about 36 MB |
| 250,000 (hard cap) | about 178 MB |

Full 128-sample reservoirs raise this somewhat, but the hard caps keep worst-case state in the low hundreds of megabytes, never raw-log terabytes. Legacy rows without rich fields stay far smaller (about 163 bytes per bucket).

## HTTP Endpoints

- `POST /v1/collect/batch` — Accepts a bounded JSON batch (max 256 KiB), validates it against strict allowlist/forbidden-field rules, updates aggregated buckets, and returns `202 Accepted` with an aggregate-only receipt.
- `GET /v1/feed/recommendations` — Serves the Ed25519-verified daily `DailyFeed` (containing the aggregated `Issue` and filtered `OptFile`) with `X-Skein-Signature` and `X-Skein-SHA256` headers.
- `GET /v1/feed/standards` — Serves the Ed25519-verified versioned `SuiteManifest` (per-category weights, saturation/drift thresholds, and the extensible `honesty_battery` section).
- `GET /v1/health` — Minimal liveness status (`status`, `feed_loaded`, `standards_loaded`, `buckets`).
- `GET /v1/stats/model?model=MODEL_ID` — Read-only, Sybil-gated model summary (most common cards, speeds, setups, score dimensions, monthly trend).
- `GET /v1/stats/card?card=CARD_MODEL&count=N` — Read-only, Sybil-gated card summary (popular models and quants on that card).

## Running on a Small VPS

### 1. Install the binary and hardened systemd unit

1. Build `skein-collector` (`CGO_ENABLED=0 go build -o skein-collector ./cmd/skein-collector`) and install it to `/usr/bin/skein-collector`.
2. Create the dedicated non-root service account:
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin skein-collector
   ```
3. Copy `packaging/systemd/skein-collector.service` to `/etc/systemd/system/skein-collector.service`, place your Ed25519 public key at `/var/lib/skein/collector/feed.pub`, and enable the service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now skein-collector.service
   ```

### 2. Zero-IP-logging HTTPS reverse proxy

Terminate TLS at a reverse proxy listening on port 443 and proxy to `127.0.0.1:8790` with **access logs disabled** and **forwarding headers stripped**.

**nginx example:**
```nginx
server {
    listen 443 ssl http2;
    server_name collector.example;

    # Strict zero-IP-logging policy: disable access logs and keep error logs minimal.
    access_log off;
    error_log /dev/null crit;

    ssl_certificate     /etc/ssl/collector/fullchain.pem;
    ssl_certificate_key /etc/ssl/collector/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8790;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For "";
        proxy_set_header X-Real-IP "";
        proxy_set_header Forwarded "";
        proxy_set_header User-Agent "";
        proxy_set_header Cookie "";
        client_max_body_size 256k;
    }
}
```

**Caddy example:**
```caddyfile
collector.example {
    # Omit the log directive so Caddy writes no HTTP access logs.
    reverse_proxy 127.0.0.1:8790 {
        header_up -X-Forwarded-For
        header_up -X-Real-IP
        header_up -Forwarded
        header_up -User-Agent
        header_up -Cookie
    }
}
```

You can also run `skein-collector serve` directly with `-tls-cert` and `-tls-key` if you prefer direct HTTPS without a reverse proxy.

## Daily Offline Ed25519 Signing Workflow

1. **Export unsigned bundles on the collector host:**
   ```bash
   sudo -u skein-collector skein-collector export-unsigned \
     -state /var/lib/skein/collector \
     -out /var/lib/skein/collector/export
   ```
   This writes `feed.unsigned.json`, `standards.unsigned.json`, and `manifest.sha256.json` (mode `0600`).

2. **Carry the unsigned files to your air-gapped signing machine:**
   Verify the SHA-256 digests against `manifest.sha256.json`, inspect the diff, and sign each canonical JSON file with your offline Ed25519 signing key to produce `feed.signed.json.sig` and `standards.signed.json.sig` (raw 64-byte, hex, or base64 Ed25519 signature over the exact payload bytes).

3. **Verify before deploying:**
   ```bash
   skein-collector verify-signed \
     -pub-key /var/lib/skein/collector/feed.pub \
     -in feed.unsigned.json \
     -sig feed.signed.json.sig \
     -kind feed

   skein-collector verify-signed \
     -pub-key /var/lib/skein/collector/feed.pub \
     -in standards.unsigned.json \
     -sig standards.signed.json.sig \
     -kind standards
   ```

4. **Publish:**
   Atomically move the verified payload and `.sig` files into `/var/lib/skein/collector/` (`feed.signed.json`, `feed.signed.json.sig`, `standards.signed.json`, `standards.signed.json.sig`) and restart `skein-collector.service`.

## Benchmark Standards & Honesty Battery

`standards.unsigned.json` carries the versioned `SuiteManifest`:
- `suite_version` and `category_list_version` separate scores cleanly across suite revisions.
- Each category defines metric weights, `saturation_threshold` (default `0.90`), and `drift_alert_delta` (default `0.15`) so saturated or contaminated suites can be rotated predictably.
- `honesty_battery` provides an extensible multi-test specification (`hard_gate: true`) ready for the multi-test honesty evaluation battery.
