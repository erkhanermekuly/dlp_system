# Monitoring

Deploy Prometheus and blackbox_exporter inside the university monitoring network. Substitute the actual TLS hostname in prometheus.yml. Mount the same DLP_METRICS_TOKEN as a read-only secret file at /run/secrets/dlp_metrics_token in Prometheus. Do not put the token in Git. Supply the university CA to both services if certificates are privately issued.

Use alerts.yml with your existing Alertmanager routing. No outbound notifications are activated by this repository. Add host disk, PostgreSQL, certificate expiry and backup-age monitoring through existing node/postgres exporters. Alert delivery recipients and escalation must be configured by the university.
