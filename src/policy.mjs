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
