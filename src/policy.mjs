import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_POLICY_FILENAME = '.metricguard.json';

export function getDefaultPolicyTemplate() {
  return {
    scale: 'startup',
    vendor: 'all',
    failOn: 'high',
    budgetMaxUsd: 500,
    ignore: [
      '**/__tests__/**',
      '**/*.test.*',
      '**/*.spec.*',
      '**/fixtures/**',
    ],
    allowLabels: [
      'service',
      'env',
      'region',
      'method',
      'route',
      'status_code',
      'status_class',
      'tier',
    ],
    blockLabels: [
      'customer_slug',
      'stripe_customer_id',
      'checkout_session_id',
    ],
    disableRules: [],
    customScale: {
      activeUsers: 5000,
      uniqueUrls: 8000,
      routes: 20,
      hosts: 5,
    },
  };
}

export function loadPolicyFile(policyPath) {
  const abs = path.resolve(policyPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Policy file not found: ${policyPath}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in policy file ${policyPath}: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Policy file must contain a JSON object: ${policyPath}`);
  }
  return {
    scale: typeof parsed.scale === 'string' ? parsed.scale : undefined,
    vendor: typeof parsed.vendor === 'string' ? parsed.vendor : undefined,
    failOn: typeof parsed.failOn === 'string' ? parsed.failOn : undefined,
    budgetMaxUsd: typeof parsed.budgetMaxUsd === 'number' ? parsed.budgetMaxUsd : undefined,
    ignore: Array.isArray(parsed.ignore) ? parsed.ignore.map(String) : [],
    allowLabels: new Set((Array.isArray(parsed.allowLabels) ? parsed.allowLabels : []).map((s) => String(s).toLowerCase())),
    blockLabels: new Set((Array.isArray(parsed.blockLabels) ? parsed.blockLabels : []).map((s) => String(s).toLowerCase())),
    disableRules: new Set((Array.isArray(parsed.disableRules) ? parsed.disableRules : []).map((s) => String(s).toUpperCase())),
    customScale: parsed.customScale && typeof parsed.customScale === 'object' ? parsed.customScale : {},
    sourcePath: abs,
  };
}

export function loadBaselineFile(baselinePath) {
  const abs = path.resolve(baselinePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Baseline file not found: ${baselinePath}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in baseline file ${baselinePath}: ${err.message}`);
  }
  const fps = Array.isArray(parsed?.fingerprints)
    ? parsed.fingerprints
    : Array.isArray(parsed?.entries)
      ? parsed.entries.map((e) => e.fingerprint)
      : [];
  return {
    fingerprints: new Set(fps.filter((x) => typeof x === 'string')),
    sourcePath: abs,
  };
}

export function writeBaselineFile(baselinePath, findings) {
  const abs = path.resolve(baselinePath);
  const payload = {
    schema: 'metricguard-baseline/v1',
    generatedAt: new Date().toISOString(),
    count: findings.length,
    fingerprints: [...new Set(findings.map((f) => f.fingerprint))].sort(),
    entries: findings.map((f) => ({
      fingerprint: f.fingerprint,
      ruleId: f.ruleId,
      severity: f.severity,
      file: f.file,
      line: f.line,
      evidence: f.evidence,
    })),
  };
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  return abs;
}

const SAFE_LABEL_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const DEFAULT_DEFENSIVE_LABELS = Object.freeze([
  'user_id',
  'request_id',
  'session_id',
  'email',
  'url',
  'user_agent',
]);
const DEFAULT_SAFE_ALLOWLIST = Object.freeze([
  'service',
  'env',
  'method',
  'route',
  'status_class',
  'tier',
]);

function escapeRegexLiteral(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function extractSanitizedLabelName(finding) {
  const candidates = [];
  if (finding?.labelKey) candidates.push(String(finding.labelKey));
  if (finding?.meta?.labelKey) candidates.push(String(finding.meta.labelKey));
  if (finding?.evidence) {
    const raw = String(finding.evidence).trim();
    const beforeSep = raw.split(/[=:]/)[0].trim();
    if (beforeSep) candidates.push(beforeSep);
  }
  for (const cand of candidates) {
    const cleaned = cand.replace(/^['"`]|['"`]$/g, '').trim();
    if (!cleaned || /^arg\d+$/i.test(cleaned)) continue;
    if (SAFE_LABEL_NAME_RE.test(cleaned)) return cleaned;
  }
  return null;
}

/**
 * Generates ready-to-paste production runtime safety configs for detected offending labels:
 * (a) Prometheus metric_relabel_configs action: labeldrop snippet
 * (b) OpenTelemetry SDK View attributeKeys allowlist snippet
 * (c) Prometheus scrape_samples_scraped cardinality alert rule
 */
export function buildRuntimeGuardrails(findings = [], options = {}) {
  const labelRules = new Set(['MG001', 'MG002', 'MG004', 'MG011', 'MG012', 'MG013', 'MG015']);
  const detectedSet = new Set();

  for (const f of findings) {
    if (!labelRules.has(f.ruleId)) continue;
    const label = extractSanitizedLabelName(f);
    if (label) detectedSet.add(label);
  }

  const usedFallbackDefaults = detectedSet.size === 0;
  const offendingLabels = usedFallbackDefaults
    ? [...DEFAULT_DEFENSIVE_LABELS]
    : [...detectedSet].sort((a, b) => a.localeCompare(b));

  const offendingLower = new Set(offendingLabels.map((l) => l.toLowerCase()));
  const baseAllowlist = Array.isArray(options.allowlistKeys) && options.allowlistKeys.length > 0
    ? options.allowlistKeys.map(String)
    : (options.policy?.allowLabels && options.policy.allowLabels.size > 0
      ? [...options.policy.allowLabels]
      : [...DEFAULT_SAFE_ALLOWLIST]);
  const allowlistKeys = [...new Set(baseAllowlist.filter((k) => SAFE_LABEL_NAME_RE.test(k) && !offendingLower.has(k.toLowerCase())))];
  if (allowlistKeys.length === 0) {
    allowlistKeys.push('service', 'env', 'status_class');
  }

  const scrapeAlertThreshold = Number.isFinite(Number(options.scrapeAlertThreshold))
    ? Math.max(1000, Math.floor(Number(options.scrapeAlertThreshold)))
    : 10000;

  const labelDropRegex = `^(${offendingLabels.map(escapeRegexLiteral).join('|')})$`;
  const suspectList = offendingLabels.join(', ');

  const prometheusRelabelConfig = [
    `# Prometheus scrape_configs -> metric_relabel_configs`,
    `# Drops ${usedFallbackDefaults ? 'common high-cardinality' : 'detected offending'} labels before TSDB ingestion (${suspectList})`,
    `metric_relabel_configs:`,
    `  - action: labeldrop`,
    `    regex: '${labelDropRegex}'`,
  ].join('\n');

  const allowlistJs = allowlistKeys.map((k) => `'${k}'`).join(', ');
  const otelViewConfig = [
    `// OpenTelemetry Metrics SDK View — strict attributeKeys allowlist`,
    `// Automatically strips offending labels (${suspectList}) at SDK aggregation time`,
    `import { MeterProvider, View } from '@opentelemetry/sdk-metrics';`,
    ``,
    `export const meterProvider = new MeterProvider({`,
    `  views: [`,
    `    new View({`,
    `      instrumentName: '*',`,
    `      attributeKeys: [${allowlistJs}],`,
    `      aggregationCardinalityLimit: 2000, // OTel spec cardinalityLimit`,
    `    }),`,
    `  ],`,
    `});`,
  ].join('\n');

  const prometheusAlertRule = [
    `# Prometheus Alerting Rules — scrape-target cardinality guardrails`,
    `groups:`,
    `  - name: metricguard-cardinality-guardrails`,
    `    rules:`,
    `      - alert: HighScrapeTargetCardinality`,
    `        expr: scrape_samples_scraped > ${scrapeAlertThreshold}`,
    `        for: 5m`,
    `        labels:`,
    `          severity: warning`,
    `          team: observability-finops`,
    `        annotations:`,
    `          summary: "Scrape target {{ $labels.job }} ({{ $labels.instance }}) exceeded ${scrapeAlertThreshold} samples"`,
    `          description: "Target is exposing {{ $value }} samples per scrape. Audit offending labels (${suspectList}) before TSDB OOM or billing spike."`,
    `      - alert: ScrapeCardinalitySpike`,
    `        expr: (scrape_samples_scraped / (scrape_samples_scraped offset 1h > 0)) > 2 and scrape_samples_scraped > 2000`,
    `        for: 5m`,
    `        labels:`,
    `          severity: critical`,
    `          team: observability-finops`,
    `        annotations:`,
    `          summary: "Scrape target {{ $labels.job }} cardinality doubled in 1h"`,
    `          description: "scrape_samples_scraped jumped >2x vs 1h ago (now {{ $value }} samples). Apply metric_relabel_configs labeldrop or roll back recent metric labels."`,
  ].join('\n');

  return {
    offendingLabels,
    usedFallbackDefaults,
    allowlistKeys,
    scrapeAlertThreshold,
    labelDropRegex,
    prometheusRelabelConfig,
    otelViewConfig,
    prometheusAlertRule,
  };
}

export function renderGuardrailsText(guardrails, options = {}) {
  if (!guardrails) return '';
  const useColor = options.color !== false && !process.env.NO_COLOR;
  const c = useColor
    ? { reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m', cyan: '\x1b[36m' }
    : { reset: '', bold: '', dim: '', cyan: '' };

  const sourceNote = guardrails.usedFallbackDefaults
    ? 'No offending labels detected in scan; showing defensive starter guardrails'
    : `Tailored to ${guardrails.offendingLabels.length} detected offending label(s): ${guardrails.offendingLabels.join(', ')}`;

  return [
    `${c.bold}================ RUNTIME GUARDRAILS (--guardrails) ================${c.reset}`,
    `${c.dim}${sourceNote}${c.reset}`,
    '',
    `${c.cyan}${c.bold}[1/3] Prometheus metric_relabel_configs (action: labeldrop)${c.reset}`,
    guardrails.prometheusRelabelConfig,
    '',
    `${c.cyan}${c.bold}[2/3] OpenTelemetry SDK View (attributeKeys allowlist)${c.reset}`,
    guardrails.otelViewConfig,
    '',
    `${c.cyan}${c.bold}[3/3] Prometheus Scrape-Target Cardinality Alert Rule (scrape_samples_scraped)${c.reset}`,
    guardrails.prometheusAlertRule,
    '',
  ].join('\n');
}
