# `dd2vm` — Datadog-to-VictoriaMetrics AST Compiler & 1-Line Non-Blocking Shadow Deterrent

[![CI](https://github.com/pjrpjr/dd2vm/actions/workflows/ci.yml/badge.svg)](https://github.com/pjrpjr/dd2vm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f.svg)](./LICENSE)
[![Live Playground](https://img.shields.io/badge/Live%20Playground-pjrpjr.github.io%2Fdd2vm-0ea5e9.svg)](https://pjrpjr.github.io/dd2vm/)

> **Try it now in your browser (zero install, 100% client-side):**
> **[Live Interactive Playground -> `https://pjrpjr.github.io/dd2vm/`](https://pjrpjr.github.io/dd2vm/)** — Live Datadog-to-MetricsQL AST Compiler with `[RED FLAG]` quarantine, CFO Renewal vs. BYOC ROI Calculator, and 1-Line `"is_reliable": false` Shadow Config Generator.

> **Break Datadog renewal lock-in in 7 days without touching production reliability.**
> Single-file Python 3 stdlib CLI · Zero pip dependencies · MIT licensed · 100% offline.

Datadog account reps call your bluff at renewal for one reason: **they know engineering cannot safely migrate hundreds of monitors, dashboards, and log pipelines in under 6 months.**

`dd2vm` eliminates that asymmetry in two steps:
1. **Deterministic AST Compiler (`Datadog -> MetricsQL`)**: A real brace-aware lexer + recursive-descent AST compiler that translates Datadog Monitors & Dashboards into `vmalert` YAML + Grafana JSON — with **zero silent drops** (proprietary ML/log functions like `anomalies()`, `forecast()`, `outliers()`, and `logs()` are explicitly quarantined into a red-flag audit).
2. **1-Line Non-Blocking Shadow Stack**: Generates a BYOC VPC shadow pipeline (`Vector` -> `VictoriaLogs` + `VictoriaMetrics` + `vmalert`) with a hard production safety gate (`"is_reliable": false` + `buffer.when_full: drop_newest`) so shadow congestion or downtime **never stalls primary Datadog production intake**.

---

## 3-Second Quickstart

No `pip install`. No API keys. Runs completely offline on Python 3.10+:

```bash
python3 dd2vm.py translate --monitors examples/sample_datadog_monitors.json
```

Exact output:

```json
{
  "coverage": {
    "total_queries": 7,
    "mapped_queries": 5,
    "unmapped_queries": 2,
    "coverage_pct": 71.43,
    "total_monitors": 7,
    "mapped_monitors": 5,
    "unmapped_monitors": 2,
    "monitor_coverage_pct": 71.43,
    "total_dashboards": 0,
    "total_dashboard_queries": 0,
    "mapped_dashboard_queries": 0,
    "unmapped_dashboard_queries": 0,
    "dashboard_coverage_pct": 100.0
  },
  "mapped_monitors": [
    {
      "id": 100401,
      "name": "[Prod] Host CPU Saturation (Non-Canary)",
      "metricsql": "avg_over_time((avg by (host) (avg_over_time(system.cpu.user{env=\"prod\",role!=\"canary\"}[60s])))[5m]) > 85"
    },
    {
      "id": 100402,
      "name": "[Prod] Web Trace Error Rate",
      "metricsql": "sum_over_time((sum by (service) (increase(trace.web.request.errors{env=\"prod\",role!=\"canary\"}[1m])) / sum by (service) (increase(trace.web.request.hits{env=\"prod\",role!=\"canary\"}[1m])) * 100)[15m]) >= 2.5"
    },
    {
      "id": 100403,
      "name": "[Prod] Checkout p99 HTTP Latency",
      "metricsql": "avg_over_time((quantile by (region) (0.99, http.latency{env=\"prod\",service=\"checkout\"}))[5m]) > 1.2"
    },
    {
      "id": 100404,
      "name": "[Prod] Edge API Request Rate Spike",
      "metricsql": "avg_over_time((sum by (service) (rate(http.requests{env=\"prod\",region=~\"us-east-1|us-west-2\"}[1m])))[10m]) > 5000"
    },
    {
      "id": 100405,
      "name": "[Prod] Kafka Consumer Throughput Rate (EWMA-5)",
      "metricsql": "avg_over_time((smooth_exponential(rate((sum by (topic) (kafka.consumer.messages{env=\"prod\"}))[1m]), 0.3333))[5m]) < 250"
    }
  ],
  "quarantined_red_flags": [
    {
      "kind": "monitor",
      "id": 100406,
      "name": "[Prod] CPU ML Anomaly Watch (Red-Flag Quarantine)",
      "query": "avg(last_1h):anomalies(avg:system.cpu.user{env:prod,!role:canary} by {host}, 'agile', 2, direction='both', interval=60) >= 1",
      "warning": "UNMAPPED FUNCTION 'anomalies': Datadog ML anomaly detection (basic/agile/robust seasonal bands) has no exact stateless MetricsQL equivalent; review base series or deploy VictoriaMetrics vmanomaly / static threshold.",
      "unmapped_functions": [
        "anomalies"
      ]
    },
    {
      "kind": "monitor",
      "id": 100407,
      "name": "[Prod] Payments Error Log Burst (VictoriaLogs Route)",
      "query": "logs(\"service:payments status:error\").index(\"main\").rollup(\"count\").last(\"5m\") > 250",
      "warning": "UNMAPPED MONITOR TYPE 'log alert' on monitor '[Prod] Payments Error Log Burst (VictoriaLogs Route)': non-metric Datadog monitor requires VictoriaLogs LogsQL or manual migration.",
      "unmapped_functions": [
        "log alert"
      ]
    }
  ]
}
```

### Generate the Non-Blocking Shadow Stack & Launch Locally

```bash
# 1. Generate vector.yaml, shadow_env.sh, and datadog_shadow.yaml (enforces "is_reliable":false)
python3 dd2vm.py shadow-config --vpc-host 10.0.10.50 --out-dir .

# 2. Emit vmalert_rules.yml for shadow alert evaluation
python3 dd2vm.py translate --monitors examples/sample_datadog_monitors.json --out-dir ./rules

# 3. Boot Vector + VictoriaLogs + VictoriaMetrics + vmalert (localhost-bound by default)
docker compose -f docker-compose.shadow.yml up -d
```

1-line non-blocking Datadog Agent attach printed by `shadow-config`:

```bash
export DD_LOGS_CONFIG_ADDITIONAL_ENDPOINTS='[{"api_key":"shadow-deterrent-vpc-only","host":"10.0.10.50","port":10518,"use_ssl":false,"is_reliable":false}]' DD_ADDITIONAL_ENDPOINTS='{"http://10.0.10.50:8282":["shadow-deterrent-vpc-only"]}'
```

---

## Architecture: Non-Blocking Circuit Breaker (`"is_reliable": false`)

Why most DIY shadow tests scare SREs: attaching a secondary log destination to `datadog-agent` without `"is_reliable": false` lets a stalled shadow host backpressure the agent's log tailer and freeze primary Datadog telemetry.

`dd2vm` enforces a **two-layer circuit breaker** verified programmatically before emitting any config:

```text
+-----------------------------------------------------------------------------+
|  Production Host / K8s DaemonSet (Existing Datadog Agent — 0 App Changes)   |
|                                                                             |
|  Primary Path (Unchanged) ----------> Datadog SaaS (Production SLA Intact)  |
|                                                                             |
|  Shadow Dual-Ship Circuit Breaker:                                          |
|    DD_LOGS_CONFIG_ADDITIONAL_ENDPOINTS -> "is_reliable": false  <-- GATE 1  |
|    DD_ADDITIONAL_ENDPOINTS             -> http://<VPC>:8282                 |
+-------------------------------------+---------------------------------------+
                                      | (Best-effort async copy; shed on lag)
                                      v
+-----------------------------------------------------------------------------+
|  Single-Host BYOC VPC Shadow Stack (docker-compose.shadow.yml)              |
|                                                                             |
|  +-----------------------------------------------------------------------+  |
|  | Vector Router (:10518 logs / :8282 metrics)                           |  |
|  |   acknowledgements.enabled: false                                     |  |
|  |   buffer.when_full: drop_newest   <-- GATE 2 (Zero Backpressure)      |  |
|  |   request.timeout_secs: 5 | retry_attempts: 1                         |  |
|  +-------------------+---------------------------------+-----------------+  |
|                      |                                 |                    |
|                      v                                 v                    |
|  +----------------------------------+  +---------------------------------+  |
|  | VictoriaLogs (:9428)             |  | VictoriaMetrics (:8428)         |  |
|  | POST /insert/datadog/api/v2/logs |  | POST /datadog/api/v1/series     |  |
|  +----------------------------------+  +----------------+----------------+  |
|                                                         ^                   |
|                                                         | MetricsQL         |
|                                        +----------------+----------------+  |
|                                        | vmalert (:8880)                 |  |
|                                        | ./rules/vmalert_rules.yml       |  |
|                                        +---------------------------------+  |
+-----------------------------------------------------------------------------+
```

---

## Comparison: Renewal Options

| Dimension | Datadog Auto-Renewal | 6-Month DIY Rewrite | `dd2vm` 7-Day Shadow Deterrent |
|---|---|---|---|
| **Time to Credible Walkaway** | Never (lock-in persists) | 3–6 months of SRE roadmap | **<= 7 days** (shadow stack live in 1–2 days) |
| **Production Reliability Risk** | Low (status quo) | High (dual-agent bugs / silent alert drops) | **Near-zero** (`"is_reliable": false` + `drop_newest` + 0 app code changes) |
| **Unmapped Query Handling** | N/A | Regex scripts silently drop or corrupt rules | **Zero silent drops** — explicit `[RED FLAG]` quarantine |
| **Renewal Negotiation Leverage** | 5%–15% token discount | None until cutover finishes | **45%–50% renewal cut** OR **~85% Logs+Metrics BYOC cutover** |
| **Data Residency** | Third-party SaaS | Self-hosted | **100% inside your VPC (BYOC)** |

---

## CLI Reference

```bash
# Compile a single Datadog metric or monitor query to MetricsQL + AST JSON
python3 dd2vm.py compile "avg(last_5m):avg:system.cpu.user{env:prod,!role:canary} by {host}.rollup(avg, 60) > 85"

# Convert dots to underscores if your metrics ingestion sanitizes names
python3 dd2vm.py compile --sanitize-names "p99:http.latency{env:prod} by {service}"

# Translate bulk Datadog Monitors (+ optional Dashboards JSON) into vmalert YAML + Grafana JSON
python3 dd2vm.py translate \
  --monitors examples/sample_datadog_monitors.json \
  --out-dir ./compiled

# Print vmalert_rules.yml directly to stdout
python3 dd2vm.py translate --monitors examples/sample_datadog_monitors.json --print-yaml

# Generate verified non-blocking vector.yaml + shadow_env.sh + datadog_shadow.yaml
python3 dd2vm.py shadow-config --vpc-host 10.0.10.50 --out-dir ./shadow_deploy

# Offline CFO renewal hardball vs. BYOC cutover math (zero vendor/MSA disclosure)
python3 dd2vm.py roi --annual-dd-usd 840000 --logs-metrics-share 0.82
```

### Supported Datadog Syntax & Honest Quarantine Policy
- **Losslessly compiled**: Space aggregators (`avg`, `sum`, `min`, `max`, `count`, `p50`/`p75`/`p90`/`p95`/`p99`), time-before-space modifiers (`.rollup()`, `.as_rate()`, `.as_count()`, `.fill()`, `.extrapolate()`), monitor wrappers (`avg(last_5m):...`, `change()`, `pct_change()`), boolean tag scopes (`!tag`, `NOT`, `key IN (...)`, `key NOT IN (...)`, globs, `$var`), `ewma_<N>()`, `median_<N>()`, `moving_rollup()`, `per_second()`/`per_minute()`/`per_hour()`, `timeshift()`/`hour_before()`/`day_before()`/`week_before()`, `top()`, arithmetic, and Datadog v2 dashboard formulas.
- **Explicitly quarantined (NEVER silently dropped)**: `anomalies()`, `forecast()`, `outliers()`, `robust_trend()`, `trend_line()`, `autosmooth()`, `calendar_shift()`, `logs()`, `events()`, and non-metric monitor types (`log alert`, `apm`, `rum`). Every quarantined item is logged with its exact monitor ID, reason, and original Datadog query in `vmalert_rules.yml` and `translation_report.json`.

---

## Run Standalone Tests

```bash
python3 -W error::ResourceWarning -m unittest test_standalone.py -v
```

---

## Enterprise 7-Day Fixed-Fee BYOC Readiness Pack (Zero % of Savings · MSA Safe)

Facing a **$150k–$3M+/yr Datadog renewal** in the next 30–120 days and want a live, board-ready walkaway posture without pulling your SRE team off product roadmap?

We deliver a **7-Day Fixed-Fee BYOC Observability Readiness & Deterrence Sprint**:

- **Flat Fixed Engineering Fee (`$5,000–$15,000` one-time)** — **0% of savings / zero contingency share**.
- **100% Datadog MSA Confidentiality Safe**: Because we never charge a percentage of your discount, you are **never required to disclose your Datadog MSA, order form, or unit rate card** to us.
- **What You Receive on Day 7**:
  1. Hardened single-host or HA **BYOC VPC shadow stack** (`Vector` + `VictoriaLogs` + `VictoriaMetrics` + `vmalert` + Grafana) running inside your own AWS/GCP/Azure VPC with verified `>=99%` live intake parity.
  2. Full AST compilation of your production Monitors & Dashboards + engineering remediation plan for every quarantined `anomalies()`/`forecast()`/`logs()` rule.
  3. **Ed25519 cryptographically signed 1-page CFO Walkaway Readiness Dossier** (offline OpenSSL verifiable) quantifying Option A (45–50% renewal discount target) vs. Option B (~85% Logs+Metrics BYOC cutover).

**Book a 15-minute technical scoping call or request a signed sample CFO dossier:**
- Open a private inquiry or technical issue at [github.com/pjrpjr/dd2vm/issues](https://github.com/pjrpjr/dd2vm/issues) (tag: `7-day-readiness-pack`), or reach out via the GitHub profile contact at [@pjrpjr](https://github.com/pjrpjr).
- Independent FinOps & SaaS renewal advisors: white-label technical partner track available (fixed-fee engineering only; we never compete with your commercial advisory).

---

## License

MIT License — see [LICENSE](./LICENSE).
