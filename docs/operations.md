# Operations

What Carrack gives an operator: health and readiness probes, graceful shutdown, Prometheus metrics, OpenTelemetry
traces, and limits that keep one client from taking a replica down. Every setting here is in
[configuration.md](configuration.md) under **Server**, **Limits**, and **Observability**. A Grafana dashboard and
Prometheus alert rules are in [deploy/observability](../deploy/observability). The runbook of the hosted Carrack Cloud
platform is [operations/cloud-production.md](operations/cloud-production.md).

| Listener | Serves | Setting |
| --- | --- | --- |
| Main | registries, `/api`, `/auth`, `/healthz`, `/readyz` | `CARRACK_LISTEN` |
| Metrics (optional) | `/metrics`, `/healthz`, `/readyz` | `CARRACK_METRICS_LISTEN` |

The metrics listener is off unless `CARRACK_METRICS_LISTEN` is set, and is a listener of its own so metrics are not
public along with the registry: bind it to an address only Prometheus reaches. With it unset, nothing is recorded.

## Health and readiness

- `GET /healthz` is liveness: 200 `ok` whenever the process serves HTTP. Restart on it.
- `GET /readyz` is readiness: 200 when the replica can serve, 503 otherwise. Route traffic on it.

`/readyz` runs its checks on every call, each with a 5 second timeout, and answers with what it found:

```json
{ "status": "not ready",
  "checks": { "metadata": "ok", "storage": "failing", "cloud": null, "shutdown": "running" } }
```

| Check | Ready when |
| --- | --- |
| `metadata` | the metadata store answers a query (an org lookup by id) |
| `storage` | the bucket answers a `HEAD` of the marker object `carrack-ready` under the storage prefix (an answer that it is missing counts: the bucket is reachable). Carrack writes the marker at startup, which also shows the bucket takes writes. |
| `cloud` | in cloud mode, the server has registered with Carrack Cloud; `null` otherwise |
| `shutdown` | the server is not shutting down |

Failures are logged at `warn` with the error; the response says only `failing`, since `/readyz` is public on the
main listener.

`carrack-cloud` answers `/healthz` the same way, and `/readyz` with 200 `ready` when its Postgres database answers a
query within 5 seconds (503 `database unavailable` otherwise). The dashboard's `/readyz` answers 200
`{"status":"ready","mode":…}` when the request's host resolves to a Carrack server (for Carrack Cloud, the cloud answered
the lookup), and 503 with the reason otherwise.

## Graceful shutdown

On SIGTERM (or Ctrl-C) Carrack drains instead of dropping connections:

```mermaid
sequenceDiagram
  participant O as Orchestrator
  participant G as Carrack
  participant L as Load balancer
  O->>G: SIGTERM
  G->>G: /readyz answers 503 (shutdown: draining)
  L->>G: health check fails, stop routing new requests
  Note over G: keeps serving for CARRACK_SHUTDOWN_DELAY (a second signal ends it early)
  G->>G: close the listener
  Note over G: requests in flight (uploads, downloads) finish, up to CARRACK_SHUTDOWN_TIMEOUT
  G->>G: final metadata snapshot (bucket log), flush traces, exit 0
```

- `CARRACK_SHUTDOWN_DELAY` (default `0`): how long to keep accepting requests while `/readyz` fails. Set it to the
  load balancer's check interval times its unhealthy threshold, so it stops routing here before the listener
  closes. Kubernetes users can use it instead of a `preStop` sleep.
- `CARRACK_SHUTDOWN_TIMEOUT` (default `30s`): once the listener is closed, how long requests in flight may run.
  A docker push is many requests: a blob upload that is streaming finishes, and the client's next request goes to
  another replica (upload sessions and parts live in the shared database and bucket, so any replica continues
  them). Requests still running at the timeout are cut off and the process exits.
- Background workers stop taking work when the drain starts: the webhook worker claims no new deliveries and
  records the batch it is sending, and the audit exporter finishes its pass and releases the `audit-export` lease,
  so another replica takes over at once. Both count against `CARRACK_SHUTDOWN_TIMEOUT`; a delivery cut off by it is
  sent again once its claim expires.
- The metrics listener keeps answering through the drain, so `/readyz` there reports `draining`.
- A server fenced from its bucket log (see [architecture.md](architecture.md#bucket-change-log)) skips the delay,
  drains for the timeout, and exits with an error.

Give the orchestrator's grace period (`terminationGracePeriodSeconds`) room for both:

```yaml
env:
  - { name: CARRACK_SHUTDOWN_DELAY, value: 10s }
  - { name: CARRACK_SHUTDOWN_TIMEOUT, value: 5m }
terminationGracePeriodSeconds: 330
readinessProbe: { httpGet: { path: /readyz, port: 9090 }, periodSeconds: 5, failureThreshold: 1 }
livenessProbe: { httpGet: { path: /healthz, port: 9090 }, periodSeconds: 10 }
```

## Metrics

`/metrics` serves the Prometheus text format. Labels are bounded: a route is the template that matched
(`/v2/{name}/blobs/{digest}`, `/api/v1/orgs/{org}/tokens`), a path no route matched is `unmatched`, and no label ever
carries an org, registry, package or image name, version, digest, token, user, or IP. `format` on HTTP series is
the part of the server: `oci`, `npm`, `cargo`, `maven`, `api`, `auth`, `setup`, `cloud`, `health`, or `other`.
Histograms (`*_duration_seconds`) have buckets from 1 ms to 300 s.

| Series | Type | Labels | What |
| --- | --- | --- | --- |
| `carrack_build_info` | gauge | `version` | always 1 |
| `carrack_http_requests_total` | counter | `format`, `route`, `method`, `status` | requests answered |
| `carrack_http_request_duration_seconds` | histogram | `format`, `route`, `method`, `status` | time to response headers (a download's streaming is not included) |
| `carrack_http_requests_in_flight` | gauge | `format` | requests whose responses have not finished streaming |
| `carrack_http_request_bytes_total` | counter | `format` | request body bytes read |
| `carrack_http_response_bytes_total` | counter | `format` | response body bytes sent |
| `carrack_http_timeouts_total` | counter | `format` | requests cut off by `CARRACK_REQUEST_TIMEOUT` |
| `carrack_auth_failures_total` | counter | `format` | 401s to requests that carried credentials |
| `carrack_rate_limited_total` | counter | `format`, `limit` (`api`, `auth_failures`) | requests refused with 429 |
| `carrack_uploads_in_flight` | gauge | `format` | uploads holding a slot: OCI blob upload requests, npm document PUTs, cargo publishes, Maven file PUTs |
| `carrack_uploads_refused_total` | counter | `format` | uploads refused because every slot was taken |
| `carrack_meta_query_duration_seconds` | histogram | `backend` (`turso`, `postgres`), `op` (the `MetaStore` method), `outcome` (`ok`, `error`) | metadata store calls; `error` is a database failure, not a domain answer like a conflict |
| `carrack_storage_operation_duration_seconds` | histogram | `op` (`put`, `get`, `head`, `multipart_*`, `copy`, `rename`, `list_with_delimiter`, `get_ranges`), `outcome` (`ok`, `not_found`, `precondition`, `error`) | bucket calls (blobs, upload parts, the metadata log) |
| `carrack_storage_operations_total` | counter | `op` (`list`, `delete`), `outcome` | items listed and deleted |
| `carrack_proxy_cache_total` | counter | `format`, `result` (`hit`, `miss`, `revalidated`, `stale`) | pull-through cache answers, from the `x-carrack-cache` header |
| `carrack_upstream_request_duration_seconds` | histogram | `format`, `outcome` (`2xx`, `3xx`, `4xx`, `5xx`, `error`) | requests to pull-through caches' upstreams, to response headers |
| `carrack_webhook_request_duration_seconds` | histogram | `outcome` (`2xx`, `3xx`, `4xx`, `5xx`, `error`) | webhook deliveries, to response headers (no URL label: the span names the webhook) |
| `carrack_audit_export_request_duration_seconds` | histogram | `format` (`jsonl`, `splunk`, `datadog`), `outcome` (`2xx`, `4xx`, `5xx`, `error`) | batches sent to `CARRACK_AUDIT_EXPORT_URL` |
| `carrack_audit_exported_events_total` | counter | `sink` (`bucket`, `http`) | audit events exported (bucket objects themselves are in the storage series) |
| `carrack_gc_runs_total` | counter | `kind` (`full`, `retention`), `trigger` (`schedule`, `api`), `status` (`succeeded`, `failed`), `mode` (`delete`, `dry_run`) | finished garbage collection and retention runs |
| `carrack_gc_run_duration_seconds` | histogram | `kind` | how long runs took |
| `carrack_gc_last_run_timestamp_seconds` | gauge | `kind`, `status` | when the last run of each outcome finished |
| `carrack_gc_deleted_total` | counter | `kind`, `object` (`versions`, `blobs`, `orphans`, `uploads`) | what runs deleted |
| `carrack_gc_freed_bytes_total` | counter | `kind` | bytes runs freed |

Series appear once something records them. Every replica counts its own; aggregate with `sum by (...)`. A
garbage collection run is counted by the replica that held the lease.

```yaml
scrape_configs:
  - job_name: carrack
    static_configs: [{ targets: ["carrack:9090"] }]
```

## Tracing

Set `CARRACK_OTEL_ENDPOINT` to an OTLP collector (Jaeger, Tempo, the OpenTelemetry Collector) to export traces;
tracing is off without it. `CARRACK_OTEL_PROTOCOL` picks `grpc` (`http://collector:4317`) or `http/protobuf`
(`http://collector:4318`, to which `/v1/traces` is added when the URL has no path); unset, it follows
`OTEL_EXPORTER_OTLP_PROTOCOL`, then `grpc`. The standard variables apply: `OTEL_SERVICE_NAME` (default
`carrack`), `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_SAMPLER` and `OTEL_TRACES_SAMPLER_ARG` (default: every
trace), `OTEL_EXPORTER_OTLP_HEADERS`, and `OTEL_EXPORTER_OTLP_TIMEOUT`.

| Span | Name | Attributes |
| --- | --- | --- |
| Request | `GET /v2/{name}/manifests/{reference}` (method and route) | `http.route`, `http.response.status_code`, `path` (no query: SSO callbacks carry codes there), `trace_id` |
| Metadata call | `meta.<method>`, like `meta.publish` | `db.system`, `db.operation` |
| Bucket call | `storage.<op>`, like `storage.put` | `op` |
| Upstream fetch | `upstream` | `format`, `method`, `host`, `status` |
| Webhook delivery | `webhook` | `webhook` (its id), `event`, `delivery`, `status` |

A request with a W3C `traceparent` header continues the caller's trace. With tracing on, every log line written
inside a request carries the request span, `trace_id` included; with `CARRACK_LOG_JSON=true` it is
`.span.trace_id`, which you can look up in the tracing backend. `RUST_LOG=info,tower_http=debug` adds a
`finished processing request` line per request with its latency and status.

## Limits

| Setting | Default | Applies to |
| --- | --- | --- |
| `CARRACK_API_BODY_LIMIT` | `1MiB` | bodies of `/api`, `/auth`, and `/setup`; larger ones get 413 |
| `CARRACK_MANIFEST_BODY_LIMIT` | `4MiB` | OCI manifests and indexes pushed; 413 `SIZE_INVALID` |
| `CARRACK_NPM_DOCUMENT_BODY_LIMIT` | `256MiB` | npm package documents (`npm publish` inlines the tarball in base64); 413 |
| `CARRACK_MAVEN_FILE_LIMIT` | `2GiB` | One Maven file, checked as it streams: a deploy's `PUT` (413), or a file a Maven cache fetches (502) |
| `CARRACK_UPLOAD_CONCURRENCY` | `64` | OCI blob upload requests, npm document PUTs, cargo publishes, and Maven file PUTs streaming at once, per replica |
| `CARRACK_REQUEST_TIMEOUT` | `2m` | time to response headers; 503 after it |
| `CARRACK_BODY_IDLE_TIMEOUT` | `1m` | how long a request body may send nothing; the request then fails |
| `CARRACK_API_RATE_LIMIT` | `1200/1m` | management API requests per credential, or per client IP without one |
| `CARRACK_AUTH_FAILURE_RATE_LIMIT` | `20/1m` | failed authentications per client IP and per credential |

- **Timeouts never cut off a stream.** `CARRACK_REQUEST_TIMEOUT` stops counting once response headers are sent, so a
  long blob download runs to the end. Uploads and publishes (format `POST`, `PUT`, and `PATCH` requests) and the
  API's jobs (`POST /api/v1/gc`, retention runs, key rotation) are exempt; uploads are held to
  `CARRACK_BODY_IDLE_TIMEOUT` instead, which only fails a body that stops sending. `0` disables either.
- **Upload slots.** When every slot is taken, an upload gets **503 with `Retry-After: 1`** rather than 429: docker
  treats 429 `TOOMANYREQUESTS` as final and fails the push, while it retries a 503 (as npm and cargo do). A slot is
  held while the request streams; it bounds the memory and bucket bandwidth one replica commits to uploads.
- **Rate limits** are token buckets: `1200/1m` allows a burst of 1200 and refills 20 a second. `off` disables one.
  A credential is identified by a keyed hash of its `Authorization` header, kept only in memory.
  - Failed authentication: each 401 to a request that carried credentials costs one token from its client IP's
    bucket and its credential's. Once either is empty, requests carrying credentials from that IP, or that
    credential, get 429 until it refills. Anonymous requests are not limited, so public pulls keep working.
  - The management API: each request costs one token from its credential's bucket (its IP's without one).
- **Buckets are per replica**, in memory. N replicas allow up to N times each rate, and a restart refills them. Put
  a shared limit at the load balancer if you need a global one.
- **Client IPs** come from one place for rate limits, token CIDRs, and audit events (`CARRACK_CLIENT_IP_HEADER`): a
  header the proxy in front sets itself (`Fly-Client-IP`, the default on Fly.io; `CF-Connecting-IP`; `X-Real-IP`),
  the last `X-Forwarded-For` entry (the one that proxy added; also what `CARRACK_TRUST_PROXY_HEADERS=true` selects), or
  the connection. Entries a client writes into `X-Forwarded-For` itself are never used, so they cannot reset its
  limits or change what the audit log records. Behind a proxy with neither set, every client shares the proxy's IP
  and one client's failures limit everyone's. Carrack Cloud takes the same settings for its audit events and sign-in
  link limits.

Refusals come in the shape each client prints, with `Retry-After` in seconds:

| Format | 429 body | Client |
| --- | --- | --- |
| OCI | `{"errors":[{"code":"TOOMANYREQUESTS","message":"too many failed authentication attempts; retry in 3s ..."}]}` | docker prints `toomanyrequests: ...` and stops |
| npm | `{"error":"too many failed authentication attempts; ..."}` | npm retries 429 (`fetch-retries`), then prints `npm error 429 Too Many Requests - GET ... - too many failed ...` |
| cargo | `{"errors":[{"detail":"too many failed authentication attempts; ..."}]}` | cargo prints the detail |
| Maven | `too many failed authentication attempts; ...` (plain text) | mvn and Gradle print the status code |
| API, `/auth` | `{"error":{"code":"rate_limited","message":"..."}}` | |

## Verification

`crates/server/tests/operations.rs` covers metric names and labels (and that no label carries a name, digest, or
token), `/readyz` with the bucket and Postgres failing, 429s per format, body limits, and upload slots;
`crates/server/tests/shutdown.rs` drains an upload in flight under the real binary.
`scripts/operations-e2e.sh` runs docker and npm against Postgres, MinIO, and Jaeger: docker retrying a push through
one upload slot, npm and docker printing the 429, `/readyz` with Postgres and MinIO stopped and restarted, a push
trace in Jaeger matched to its log line, and SIGTERM during a docker push that still lands.
