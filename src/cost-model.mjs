/**
 * Transparent, documented Observability FinOps Blast-Radius Estimator.
 *
 * Verified 2026 public list-price anchors:
 * - Datadog Custom Metrics: $5.00 per 100 custom metrics/month ($0.05/series/mo)
 *   Source: https://www.datadoghq.com/pricing/list/ & https://docs.datadoghq.com/metrics/custom_metrics/
 * - AWS CloudWatch Custom Metrics: $0.30/metric/mo (first 10k), $0.10 (10k-250k),
 *   $0.05 (250k-1M), $0.02 (>1M)
 *   Source: https://aws.amazon.com/cloudwatch/pricing/
 * - Grafana Cloud Active Series: $6.50 per 1,000 active series/month (overage above 10k plan allowance)
 *   Source: https://grafana.com/pricing/
 * - Prometheus TSDB Head Block RAM: ~3.0 KB per active series in memory
 *   Source: https://prometheus.io/docs/practices/naming/
 * - OpenTelemetry Metrics SDK default cardinalityLimit: 2,000 unique attribute sets per instrument
 *   before collapsing metrics into otel.metric.overflow=true
 *   Source: https://opentelemetry.io/docs/specs/otel/metrics/sdk/
 */

export const SCALE_PROFILES = Object.freeze({
  startup: {
    name: 'startup',
    label: 'Startup (5k MAU, 20 routes, 5 hosts)',
    activeUsers: 5000,
    dailyRequests: 100000,
    uniqueUrls: 8000,
    routes: 20,
    hosts: 5,
    errorVariants: 500,
  },
  growth: {
    name: 'growth',
    label: 'Growth (50k MAU, 40 routes, 20 hosts)',
    activeUsers: 50000,
    dailyRequests: 1500000,
    uniqueUrls: 50000,
    routes: 40,
    hosts: 20,
    errorVariants: 2500,
  },
  enterprise: {
    name: 'enterprise',
    label: 'Enterprise (250k MAU, 80 routes, 50 hosts)',
    activeUsers: 250000,
    dailyRequests: 10000000,
    uniqueUrls: 250000,
    routes: 80,
    hosts: 50,
    errorVariants: 10000,
  },
});

export const VENDOR_RATES = Object.freeze({
  datadogPerSeriesUsd: 0.05, // $5 per 100 custom metrics / month
  grafanaPerSeriesUsd: 0.0065, // $6.50 per 1,000 active series / month
  prometheusRamKbPerSeries: 3.0, // ~3 KB RAM per active series in TSDB head block
  otelDefaultCardinalityCap: 2000,
});

/**
 * Computes AWS CloudWatch tiered monthly USD cost for N custom metrics.
 */
export function calcCloudWatchMonthlyUsd(seriesCount) {
  let remaining = Math.max(0, Math.floor(seriesCount));
  let cost = 0;
  const tiers = [
    { limit: 10000, rate: 0.30 },
    { limit: 240000, rate: 0.10 },
    { limit: 750000, rate: 0.05 },
    { limit: Infinity, rate: 0.02 },
  ];
  for (const tier of tiers) {
    if (remaining <= 0) break;
    const take = Math.min(remaining, tier.limit);
    cost += take * tier.rate;
    remaining -= take;
  }
  return roundUsd(cost);
}

export function roundUsd(n) {
  return Math.round(n * 100) / 100;
}

/**
 * Estimates additional active time-series & monthly vendor exposure for a single finding.
 */
export function estimateFindingImpact(finding, profileName = 'startup', overrides = {}) {
  const base = SCALE_PROFILES[profileName] || SCALE_PROFILES.startup;
  const profile = { ...base, ...overrides };

  let estimatedSeries = 500;
  switch (finding.ruleId) {
    case 'MG001': // Unbounded identifier (userId, requestId, orderId, etc.)
      estimatedSeries = profile.activeUsers * 3; // e.g., user_id * 3 status codes
      break;
    case 'MG002': // Raw URL / originalUrl / path
      estimatedSeries = profile.uniqueUrls * 3;
      break;
    case 'MG003': // Dynamic interpolated metric name
      estimatedSeries = profile.activeUsers * 2;
      break;
    case 'MG004': // Error message / stack string
      estimatedSeries = profile.errorVariants * 4;
      break;
    case 'MG005': // Spread / unvalidated object into labels
      estimatedSeries = profile.activeUsers * 4;
      break;
    case 'MG006': // Instrument created inside handler/loop
      estimatedSeries = Math.min(profile.dailyRequests, 50000);
      break;
    case 'MG007': // Datadog legacy histogram (5x-6x multiplier per host)
      estimatedSeries = profile.routes * 3 * profile.hosts * 5;
      break;
    case 'MG008': // >= 6 label dimensions Cartesian product
      estimatedSeries = Math.min(Math.pow(5, Math.max(6, finding.meta?.labelCount || 6)), 250000);
      break;
    case 'MG009': // Excessive histogram buckets (> 20)
      estimatedSeries = (finding.meta?.bucketCount || 30) * profile.routes * 3;
      break;
    case 'MG010': // Missing OTel MeterProvider cardinalityLimit / views
      estimatedSeries = 2000; // Threshold at which OTel silently overflows
      break;
    case 'MG011': // AWS CloudWatch EMF unbounded dimension
      estimatedSeries = profile.activeUsers * 2;
      break;
    case 'MG012': // Untrusted client input (headers / query / IP) — Cardinality DoS
      estimatedSeries = Math.min(profile.dailyRequests, 100000);
      break;
    case 'MG013': // Timestamp / Date.now() in label
      estimatedSeries = 86400; // 1 new series/second/day
      break;
    case 'MG014': // Un-normalized express-prom-bundle / serverless prom leak
      estimatedSeries = profile.uniqueUrls * 2;
      break;
    case 'MG015': // PII in metric label (email, phone, ssn, etc.)
      estimatedSeries = profile.activeUsers * 2;
      break;
    case 'MG016': // Metric naming convention issue (no direct explosion)
      estimatedSeries = 0;
      break;
    default:
      estimatedSeries = 1000;
  }

  const datadogMonthlyUsd = roundUsd(estimatedSeries * VENDOR_RATES.datadogPerSeriesUsd);
  const cloudwatchMonthlyUsd = calcCloudWatchMonthlyUsd(estimatedSeries);
  const grafanaMonthlyUsd = roundUsd(estimatedSeries * VENDOR_RATES.grafanaPerSeriesUsd);
  const prometheusRamMb = Math.round(((estimatedSeries * VENDOR_RATES.prometheusRamKbPerSeries) / 1024) * 10) / 10;
  const triggersOtelOverflow = estimatedSeries > VENDOR_RATES.otelDefaultCardinalityCap;

  return {
    profile: profile.name,
    estimatedSeries,
    datadogMonthlyUsd,
    cloudwatchMonthlyUsd,
    grafanaMonthlyUsd,
    prometheusRamMb,
    triggersOtelOverflow,
  };
}

/**
 * Aggregates portfolio-level monthly observability FinOps risk across all findings.
 */
export function aggregateCostSummary(findings, profileName = 'startup', overrides = {}) {
  const enriched = findings.map((f) => {
    const impact = f.impact || estimateFindingImpact(f, profileName, overrides);
    return { ...f, impact };
  });

  const totalEstimatedSeries = enriched.reduce((sum, f) => sum + f.impact.estimatedSeries, 0);
  const totalDatadogMonthlyUsd = roundUsd(totalEstimatedSeries * VENDOR_RATES.datadogPerSeriesUsd);
  const totalCloudWatchMonthlyUsd = calcCloudWatchMonthlyUsd(totalEstimatedSeries);
  const totalGrafanaMonthlyUsd = roundUsd(totalEstimatedSeries * VENDOR_RATES.grafanaPerSeriesUsd);
  const totalPrometheusRamMb = Math.round(((totalEstimatedSeries * VENDOR_RATES.prometheusRamKbPerSeries) / 1024) * 10) / 10;
  const otelOverflowFindings = enriched.filter((f) => f.impact.triggersOtelOverflow).length;

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const bySdk = {};
  for (const f of enriched) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    const sdk = f.sdk || 'generic';
    bySdk[sdk] = (bySdk[sdk] || 0) + 1;
  }

  return {
    profile: SCALE_PROFILES[profileName]?.name || 'startup',
    profileLabel: SCALE_PROFILES[profileName]?.label || SCALE_PROFILES.startup.label,
    totalFindings: enriched.length,
    bySeverity,
    bySdk,
    totalEstimatedSeries,
    monthlyRiskUsd: {
      datadog: totalDatadogMonthlyUsd,
      cloudwatch: totalCloudWatchMonthlyUsd,
      grafana: totalGrafanaMonthlyUsd,
    },
    annualizedRiskUsd: {
      datadog: roundUsd(totalDatadogMonthlyUsd * 12),
      cloudwatch: roundUsd(totalCloudWatchMonthlyUsd * 12),
      grafana: roundUsd(totalGrafanaMonthlyUsd * 12),
    },
    totalPrometheusRamMb,
    otelOverflowFindings,
    findings: enriched,
  };
}
