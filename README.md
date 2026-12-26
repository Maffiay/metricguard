# MetricGuard

**Stop a 1-line `user_id` or `req.originalUrl` metric label from causing a $45,000/month Datadog / CloudWatch bill or OOM-killing Prometheus.**

[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-blue.svg)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)
[![Live Playground](https://img.shields.io/badge/live%20playground-interactive%20demo-0ea5e9.svg)](https://maffiay.github.io/metricguard/)

> **Try it live in 3 seconds (no install, 100% client-side):** [**MetricGuard Interactive Playground & Cardinality Bill Explosion Calculator**](https://maffiay.github.io/metricguard/) — simulate exact Prometheus `combos × (buckets + 2)` / Datadog / AWS CloudWatch / Grafana Cloud bills, lint JS/TS/Python/Go snippets in-browser, and copy-paste `--guardrails` YAML.

**MetricGuard** is a **zero-dependency, 100% offline** static analysis & observability FinOps CLI linter that scans your source code *before merge* to catch high-cardinality metric explosions across:

- **OpenTelemetry** (`@opentelemetry/api`, `@opentelemetry/sdk-metrics`, Python `opentelemetry.metrics`, Go `otel/metric`)
- **Prometheus** (`prom-client`, `@prometheus-io/client`, `express-prom-bundle`, Python `prometheus_client`, Go `client_golang`)
- **Datadog** (`hot-shots`, `dd-trace`, `datadog-metrics`, DogStatsD)
- **AWS CloudWatch** (`aws-embedded-metrics`, `PutMetricDataCommand`, Python `boto3`)
- **Sentry Metrics** (`@sentry/node` `Sentry.metrics.*`)

No code leaves your machine. Zero telemetry. Zero runtime dependencies.

---

## Why MetricGuard?

Every observability platform bills (or runs out of RAM) on **unique active time series** (`metric_name × host × every unique label value`):

| Vendor | 2026 Public Overage Rate | 1 Rogue `user_id` Tag (10k users × 10 routes × 3 statuses × 3 hosts = 900k series) |
|---|---|---|
| **Datadog Custom Metrics** | `$5 / 100 metrics / mo` (`$0.05/series`) | **$45,000 / month** |
| **AWS CloudWatch Metrics** | `$0.30` (first 10k), `$0.10` (10k–250k), `$0.05` (250k–1M) | **$59,500 / month** |
| **Grafana Cloud Metrics** | `$6.50 / 1,000 active series / mo` | **$5,850 / month** |
| **Self-Hosted Prometheus** | `~3 KB RAM / active series` (head block) | **~2.6 GB RAM spike -> OOM kill** |
| **OpenTelemetry Metrics SDK** | Default `cardinalityLimit: 2,000` | **Silent `otel.metric.overflow=true` blinding alerts** |

General security SAST tools look for SQL injection and secrets — not cardinality bombs. Vendor dashboards only warn you *after* the surprise invoice arrives. **MetricGuard stops the PR before it merges.**

---

## Quickstart (Free MIT Core — v1.1.0)

```bash
# Scan current repository (zero install)
npx metricguard scan .

# Day-1 legacy repo adoption: gate ONLY files changed in Git diff (no pre-existing debt noise!)
npx metricguard --diff origin/main --fail-on critical

# Scan + emit ready-to-paste Prometheus labeldrop, OTel View & scrape alert guardrails
npx metricguard scan ./examples --guardrails

# Scan with Growth scale model (50k MAU) and fail CI on medium+ hazards
npx metricguard scan ./src --scale growth --fail-on medium

# Machine-readable JSON output (includes boundedSubstitute, histogramMath & guardrails)
npx metricguard scan ./src --format json --guardrails --out metricguard-report.json

# Instant Cardinality Cost Blast-Radius Calculator (with exact classic Histogram buckets + 2 math!)
npx metricguard estimate --users 10000 --routes 10 --statuses 3 --hosts 3
npx metricguard estimate --users 1000 --routes 10 --statuses 3 --hosts 2 --buckets 12

# View all 16 rules
npx metricguard rules
```

### What's New in v1.1.0

1. **Exact Classic Prometheus Histogram Math (`combos × (buckets + 2)`)**: Auditing Prometheus `Histogram` constructors/observations and running `estimate --buckets <N>` computes exact time-series blast radius including the mandatory `+2` companion `_sum` and `_count` series per label combination (`_bucket` + `_sum` + `_count`) rather than naive `combos × buckets`.
2. **Tailored Bounded-Substitute Fix Hints**: Every unbounded-label finding prints a concrete copy-paste bounded replacement tailored to the detected label (`user_id` -> tenant/plan tier bucket; `url`/`path` -> `req.route?.path` or `\d+`/UUID normalization; `error`/`message` -> fixed error code enum; `user_agent` -> parsed UA family; `ip`/`email` -> drop or hash-off-metric to structured logs).
3. **Runtime Guardrails Export (`--guardrails`)**: Generates copy-paste production runtime safety configs for detected offending labels in both terminal and JSON output: (a) Prometheus `metric_relabel_configs` `action: labeldrop`, (b) OpenTelemetry SDK `View` `attributeKeys` allowlist, and (c) Prometheus `scrape_samples_scraped` cardinality alert rules.
4. **Native Git Diff Gating (`--diff [git-ref]`)**: Zero-dependency `git diff --name-only` gating (defaults to `HEAD` with `origin/main` fallback) so legacy repos can run `metricguard --diff origin/main --fail-on critical` on day 1 without triggering pre-existing debt.

---

## 16 Built-in Deterministic Rules (`MG001`–`MG016`)

| ID | Severity | Hazard Detected |
|---|---|---|
| `MG001` | CRITICAL | Unbounded identifier (`user_id`, `request_id`, `order_id`, `tenant_id`, `uuid`, `ip`, `trace_id`, etc.) used as metric label |
| `MG002` | CRITICAL | Raw un-normalized HTTP URL (`req.url`, `req.originalUrl`, `r.URL.Path`, `request.full_path`) in metric label |
| `MG003` | CRITICAL | Dynamic string interpolation (template literal / f-string / concat / `fmt.Sprintf`) inside metric name |
| `MG004` | HIGH | Unbounded exception message (`err.message`, `e.stack`, `str(e)`, `err.Error()`) in metric label |
| `MG005` | HIGH | Unvalidated object spread (`{ ...req.query }`, `{ ...metadata }`, `**kwargs`) into metric labels |
| `MG006` | HIGH | Metric instrument (`new Counter()`, `meter.createHistogram()`) instantiated inside HTTP handler or loop |
| `MG007` | HIGH | Datadog DogStatsD legacy `.histogram()` (5×–6× custom metric multiplier) instead of `.distribution()` |
| `MG008` | HIGH | Excessive label dimensions (`>= 6` labels on one metric — Cartesian explosion risk) |
| `MG009` | MEDIUM | Histogram configured with `> 20` buckets (`combos × (buckets + 2)` `_bucket` + `_sum` + `_count`) |
| `MG010` | MEDIUM | OpenTelemetry `new MeterProvider()` missing explicit `views` or `cardinalityLimit` guard |
| `MG011` | HIGH | AWS CloudWatch EMF `putDimensions` / `PutMetricData` using unbounded dimensions (`$0.30/metric/mo`) |
| `MG012` | HIGH | Untrusted client input (`User-Agent`, `X-Forwarded-For`, `req.query`, `req.ip`) in metric label (Cardinality DoS) |
| `MG013` | MEDIUM | Timestamp / `Date.now()` / `toISOString()` / `time.time()` used as metric label |
| `MG014` | MEDIUM | `express-prom-bundle` enabled with `includePath: true` without `normalizePath` |
| `MG015` | MEDIUM | PII / sensitive data (`email`, `phone`, `ssn`, `credit_card`, `authorization`) leaked into immutable TSDB labels |
| `MG016` | LOW | Prometheus metric naming convention violation (camelCase/hyphens or missing `_total` on Counter) |

### Inline Suppression

```ts
// metricguard-ignore MG001
dogstatsd.increment('custom.metric', 1, { tenant_id: boundedEnterpriseEnum });
```

---

## GitHub Actions CI Integration

```yaml
name: MetricGuard FinOps Gate
on: [pull_request]
jobs:
  cardinality-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Run MetricGuard
        env:
          METRICGUARD_LICENSE: ${{ secrets.METRICGUARD_LICENSE }} # Optional Pro key
        run: |
          npx metricguard@latest scan . --scale growth --fail-on high --format sarif --out metricguard.sarif --budget-max-usd 500
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: metricguard.sarif
```

---

## Free MIT Core vs. MetricGuard Pro (Offline ES256 License)

MetricGuard uses **100% offline ES256 (ECDSA P-256) license verification** — no license server phone-home, works inside air-gapped CI runners and regulated VPCs.

| Capability | Free MIT Core | Single Tool Pro (`¥108` / ~$15 one-time) | All-5 DevOps Suite (`¥198` / ~$27 one-time) |
|---|:---:|:---:|:---:|
| All 16 cardinality & FinOps rules across 5 SDKs / 6 languages | Yes | Yes | Yes |
| Terminal & JSON reports + exact `buckets + 2` Histogram `estimate` | Yes | Yes | Yes |
| Tailored bounded-substitute hints + `--guardrails` runtime safety export | Yes | Yes | Yes |
| Native Git diff gating (`--diff [git-ref]`) + `--fail-on <severity>` CI exit codes | Yes | Yes | Yes |
| **SARIF 2.1.0 Export** (GitHub Code Scanning + GitLab SAST PR annotations) | — | **Yes** | **Yes** |
| **Executive PDF-Ready FinOps HTML Audit Report** (with SVG vendor cost chart) | — | **Yes** | **Yes** |
| **Org Policy Engine (`.metricguard.json`)** — custom `allowLabels`, `blockLabels`, `customScale` | — | **Yes** | **Yes** |
| **Legacy Debt Baseline (`--baseline` / `--write-baseline`)** — block ONLY new regressions | — | **Yes** | **Yes** |
| **CI Budget Gate (`--budget-max-usd <N>`)** — fail PR if monthly bill risk exceeds `$N` | — | **Yes** | **Yes** |
| Seat / Repo Scope | Unlimited | 1 Team / MetricGuard Pro | All 5 DevOps Pro Tools (BackupGrid + MetricGuard v1.1 + PayPageGuard + RunnerBillGuard + ChronoLedger) |

### Get Your Offline ES256 Pro License (One-Time, Zero Subscriptions)

- **[Single Tool Lifetime Pro License (`¥108` / ~$15 USD one-time — WeChat Pay / Alipay via mbd.pub)](https://mbd.pub/o/bread/YZaZmZ1ubQ==)** — enter your team name & email in the pre-checkout form to receive your signed offline `ES256` key for MetricGuard v1.1 (zero subscriptions, zero telemetry).
- **[All-5 Full-Stack DevOps Pro Suite (`¥198` / ~$27 USD one-time — Save 63%)](https://mbd.pub/o/bread/YZaZmZ1vZA==)** — unlocks **BackupGrid + MetricGuard v1.1 + PayPageGuard + RunnerBillGuard + ChronoLedger** with lifetime offline ES256 keys.
- **Global USD / PayPal / Invoice Buyers**: Prefer USD PayPal or a direct company invoice? Email [`yao542223031@gmail.com`](mailto:yao542223031@gmail.com) with your team name and selected license for direct offline `ES256` key fulfillment.
- *(Optional Companion)*: Pair with the **[3-in-1 Engineering Audit AI Skills Pack (`¥79`)](https://mbd.pub/o/bread/YZaZmZ1rZw==)** (API Sunset Auditor + PR Security Gate + Unit-Test Scaffolder).

Verify your offline license locally:
```bash
npx metricguard verify-license --license "$METRICGUARD_LICENSE"
```

---

## Programmatic API

```js
import { scanPath, renderSarifReport } from 'metricguard';

const report = scanPath('./src', { scale: 'growth' });
console.log(report.summary.monthlyRiskUsd);
```

## License

Licensed under the [MIT License](./LICENSE).

**Commercial Pro Features Note:** The open-source CLI scanner, all 16 detection rules, terminal/JSON reporting, and FinOps blast-radius estimator are MIT-licensed and free forever. Optional Pro Team / Org automation features (SARIF 2.1.0 CI Code Scanning export, Executive PDF-ready FinOps HTML reports, and Org CI baseline/budget policy gates) are unlocked locally offline with a signed ES256 commercial license key.
