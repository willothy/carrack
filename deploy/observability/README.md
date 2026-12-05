# Observability

- `grafana-dashboard.json`: a Grafana dashboard over Carrack's Prometheus metrics (HTTP by format and route, uploads
  and limits, the metadata store, the bucket, pull-through caches, garbage collection). Import it and pick the
  Prometheus data source; the instance and format variables filter every panel.
- `prometheus-alerts.yml`: example alerting rules. Thresholds are starting points.

Both expect Carrack scraped as `job="carrack"` from `CARRACK_METRICS_LISTEN`:

```yaml
scrape_configs:
  - job_name: carrack
    static_configs: [{ targets: ["carrack:9090"] }]
rule_files: [prometheus-alerts.yml]
```

See [docs/operations.md](../../docs/operations.md) for every series, tracing, health checks, shutdown, and limits.
