# Observability

- `grafana-dashboard.json`: a Grafana dashboard over Gantry's Prometheus metrics (HTTP by format and route, uploads
  and limits, the metadata store, the bucket, pull-through caches, garbage collection). Import it and pick the
  Prometheus data source; the instance and format variables filter every panel.
- `prometheus-alerts.yml`: example alerting rules. Thresholds are starting points.

Both expect Gantry scraped as `job="gantry"` from `GANTRY_METRICS_LISTEN`:

```yaml
scrape_configs:
  - job_name: gantry
    static_configs: [{ targets: ["gantry:9090"] }]
rule_files: [prometheus-alerts.yml]
```

See [docs/operations.md](../../docs/operations.md) for every series, tracing, health checks, shutdown, and limits.
