import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  RULES,
  scanPath,
  scanSourceText,
  calcCloudWatchMonthlyUsd,
  estimateFindingImpact,
  verifyLicense,
  OFFICIAL_PUBLIC_KEY_PEM,
  renderSarifReport,
  renderHtmlReport,
  loadPolicyFile,
  writeBaselineFile,
  loadBaselineFile,
} from '../src/index.mjs';
import { stripCommentsPreserveLines } from '../src/utils.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.join(PKG_ROOT, 'bin', 'metricguard.mjs');
const EXAMPLES_DIR = path.join(PKG_ROOT, 'examples');

function signEphemeral(claims, privPem) {
  const b64u = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const payloadB64 = b64u(Buffer.from(JSON.stringify(claims), 'utf8'));
  const sig = crypto.sign('sha256', Buffer.from(`MG1.${payloadB64}`, 'utf8'), {
    key: privPem,
    dsaEncoding: 'ieee-p1363',
  });
  return `MG1.${payloadB64}.${b64u(sig)}`;
}

test('1. Detects all 16 rules (MG001-MG016) accurately across multi-language examples', () => {
  const report = scanPath(EXAMPLES_DIR, { scale: 'startup' });
  const ruleIds = new Set(report.findings.map((f) => f.ruleId));

  for (const expected of [
    'MG001', 'MG002', 'MG003', 'MG004', 'MG005', 'MG006', 'MG007', 'MG008',
    'MG009', 'MG010', 'MG011', 'MG012', 'MG013', 'MG014', 'MG015', 'MG016',
  ]) {
    assert.ok(ruleIds.has(expected), `Expected ${expected} to be detected in examples/ (found: ${[...ruleIds].sort().join(', ')})`);
  }

  assert.equal(Object.keys(RULES).length, 16);
  assert.ok(report.detectedSdks.includes('datadog'));
  assert.ok(report.detectedSdks.includes('prometheus'));
  assert.ok(report.detectedSdks.includes('opentelemetry'));
  assert.ok(report.detectedSdks.includes('cloudwatch'));
  assert.ok(report.detectedSdks.includes('sentry'));
  assert.ok(report.summary.monthlyRiskUsd.datadog > 5000);
});

test('2. Produces ZERO false positives on compliant multi-SDK service and non-metric code', () => {
  const cleanFile = path.join(EXAMPLES_DIR, 'clean-compliant-service.ts');
  const cleanReport = scanPath(cleanFile);
  assert.equal(cleanReport.filesWithMetricSdks, 1);
  assert.equal(cleanReport.findings.length, 0, `Unexpected findings: ${JSON.stringify(cleanReport.findings)}`);

  // Plain app code without metric SDK imports must never trigger
  const nonMetricCode = `
    export function createUser(req, res) {
      const payload = { user_id: req.user.id, email: req.body.email, url: req.originalUrl };
      const set = new Set();
      set.add(payload);
      return res.json(payload);
    }
  `;
  const res = scanSourceText(nonMetricCode, 'src/users.js');
  assert.equal(res.scanned, false);
  assert.equal(res.findings.length, 0);
});

test('3. Comment stripper preserves line numbers, strings with URLs, and inline suppressions', () => {
  const src = [
    'import StatsD from "hot-shots";',
    'const statsd = new StatsD();',
    '// statsd.increment("bad", 1, { user_id: uid });',
    '/* multi-line',
    '   statsd.histogram("bad.hist", 1, ["email:a@b.com"]);',
    '*/',
    'const docs = "https://example.com//not-a-comment";',
    '// metricguard-ignore MG001',
    'statsd.increment("suppressed", 1, { user_id: boundedTier });',
    'statsd.increment("real.bug", 1, { order_id: oid });',
  ].join('\n');

  const stripped = stripCommentsPreserveLines(src, 'javascript');
  assert.equal(stripped.split('\n').length, src.split('\n').length);
  assert.ok(stripped.includes('https://example.com//not-a-comment'));

  const res = scanSourceText(src, 'src/orders.js');
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].ruleId, 'MG001');
  assert.equal(res.findings[0].line, 10);
  assert.equal(res.findings[0].evidence, 'order_id');
});

test('4. FinOps Cost Model accurately computes Datadog, tiered CloudWatch, Grafana, Prom RAM & OTel cap', () => {
  // AWS CloudWatch tiered pricing verification:
  // 10,000 * $0.30 = $3,000
  assert.equal(calcCloudWatchMonthlyUsd(10000), 3000);
  // 10,000 * $0.30 + 10,000 * $0.10 = $4,000
  assert.equal(calcCloudWatchMonthlyUsd(20000), 4000);
  // 10,000 * $0.30 ($3,000) + 240,000 * $0.10 ($24,000) + 650,000 * $0.05 ($32,500) = $59,500 for 900k series
  assert.equal(calcCloudWatchMonthlyUsd(900000), 59500);

  const impact = estimateFindingImpact({ ruleId: 'MG001' }, 'startup');
  // Startup profile: 5,000 activeUsers * 3 = 15,000 series
  assert.equal(impact.estimatedSeries, 15000);
  assert.equal(impact.datadogMonthlyUsd, 750); // 15,000 * $0.05
  assert.equal(impact.cloudwatchMonthlyUsd, 3500); // 10k*0.30 + 5k*0.10
  assert.equal(impact.grafanaMonthlyUsd, 97.5); // 15,000 * $0.0065
  assert.equal(impact.triggersOtelOverflow, true);
});

test('5. Offline ES256 license verification accepts valid tokens and rejects tampered/expired/wrong-key tokens', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const now = Math.floor(Date.now() / 1000);
  const validTeam = signEphemeral({ v: 1, tier: 'team', id: 'MG-TEST-01', org: 'Acme', seats: 10, iat: now, exp: null }, privateKey);
  const resValid = verifyLicense(validTeam, { publicKeyPem: publicKey });
  assert.equal(resValid.valid, true);
  assert.equal(resValid.tier, 'team');
  assert.ok(resValid.features.includes('sarif'));
  assert.ok(resValid.features.includes('html'));

  // Production embedded key MUST reject tokens signed by ephemeral key!
  const resWrongKey = verifyLicense(validTeam, { publicKeyPem: OFFICIAL_PUBLIC_KEY_PEM });
  assert.equal(resWrongKey.valid, false);

  // Tampered payload rejected
  const parts = validTeam.split('.');
  const fakePayload = Buffer.from(JSON.stringify({ v: 1, tier: 'org', id: 'HACKED', exp: null })).toString('base64url');
  assert.equal(verifyLicense(`MG1.${fakePayload}.${parts[2]}`, { publicKeyPem: publicKey }).valid, false);

  // Expired token rejected
  const expiredTok = signEphemeral({ v: 1, tier: 'org', id: 'MG-EXP-01', iat: now - 7200, exp: now - 60 }, privateKey);
  const resExp = verifyLicense(expiredTok, { publicKeyPem: publicKey, nowSec: now });
  assert.equal(resExp.valid, false);
  assert.match(resExp.reason, /expired/i);

  // Malformed token rejected
  assert.equal(verifyLicense('INVALID_TOKEN').valid, false);
});

test('6. Pro SARIF 2.1.0 reporter emits strict GitHub Code Scanning compliant schema', () => {
  const report = scanPath(EXAMPLES_DIR);
  const sarifStr = renderSarifReport(report, { tier: 'org', id: 'MG-ORG-TEST' });
  const sarif = JSON.parse(sarifStr);

  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, 'MetricGuard');
  assert.ok(sarif.runs[0].tool.driver.rules.length >= 16);
  assert.equal(sarif.runs[0].results.length, report.findings.length);
  for (const r of sarif.runs[0].results) {
    assert.ok(['error', 'warning', 'note'].includes(r.level));
    assert.ok(r.partialFingerprints.primaryLocationLineHash.length === 24);
    assert.ok(!r.locations[0].physicalLocation.artifactLocation.uri.includes('\\'));
  }
});

test('7. Pro Executive HTML reporter is zero-CDN, print-ready, SVG-charted, and XSS-safe', () => {
  const report = scanPath(EXAMPLES_DIR);
  // Inject a malicious snippet payload to verify strict HTML escaping
  const xssReport = {
    ...report,
    findings: [
      {
        ...report.findings[0],
        snippet: `<script>alert("xss")</script> & "'`,
      },
      ...report.findings.slice(1),
    ],
  };
  const html = renderHtmlReport(xssReport, { tier: 'team', id: 'MG-TEAM-TEST', org: '<b>Acme & Co</b>' });
  assert.ok(html.startsWith('<!DOCTYPE html>'));
  assert.ok(html.includes('<svg viewBox='));
  assert.ok(html.includes('@media print'));
  assert.ok(!/<script[^>]+src=/i.test(html), 'HTML report must not load external script CDNs');
  assert.ok(!/<link[^>]+href=["']https?:/i.test(html), 'HTML report must not load external stylesheet CDNs');
  assert.ok(!html.includes('<script>alert("xss")</script>'), 'Must escape HTML in snippets');
  assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  assert.ok(html.includes('&lt;b&gt;Acme &amp; Co&lt;/b&gt;'));
});

test('8. Policy allowLabels/blockLabels and Baseline suppression work deterministically', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-policy-'));
  try {
    const policyFile = path.join(tmpDir, '.metricguard.json');
    fs.writeFileSync(
      policyFile,
      JSON.stringify({
        allowLabels: ['tenant_id'],
        blockLabels: ['shop_slug'],
        disableRules: ['MG016'],
      }),
    );
    const policy = loadPolicyFile(policyFile);

    const code = `
      import StatsD from 'hot-shots';
      const statsd = new StatsD();
      statsd.increment('orders', 1, { tenant_id: 'enterprise-5', shop_slug: req.slug });
    `;
    const scan1 = scanSourceText(code, 'src/shop.js', { policy });
    // tenant_id allowed by policy, shop_slug blocked by custom policy
    assert.equal(scan1.findings.length, 1);
    assert.equal(scan1.findings[0].ruleId, 'MG001');
    assert.equal(scan1.findings[0].evidence, 'shop_slug');

    // Baseline suppression test
    const baseFile = path.join(tmpDir, 'baseline.json');
    const fullBefore = scanPath(EXAMPLES_DIR);
    writeBaselineFile(baseFile, fullBefore.findings);
    const loadedBase = loadBaselineFile(baseFile);
    const afterBaseline = scanPath(EXAMPLES_DIR, { baseline: loadedBase });
    assert.equal(afterBaseline.findings.length, 0);
    assert.equal(afterBaseline.suppressedByBaseline, fullBefore.findings.length);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('9. CLI E2E handles free commands, exit codes, and Pro gating cleanly', () => {
  // --version
  const ver = execFileSync(process.execPath, [BIN_PATH, '--version'], { encoding: 'utf8' }).trim();
  assert.equal(ver, '1.0.0');

  // estimate
  const estJson = execFileSync(process.execPath, [BIN_PATH, 'estimate', '--users', '10000', '--routes', '10', '--statuses', '3', '--hosts', '3', '--json'], { encoding: 'utf8' });
  const est = JSON.parse(estJson);
  assert.equal(est.activeSeries, 900000);
  assert.equal(est.monthlyUsd.datadog, 45000);

  // clean file exits 0
  execFileSync(process.execPath, [BIN_PATH, 'scan', path.join(EXAMPLES_DIR, 'clean-compliant-service.ts'), '--no-color'], { encoding: 'utf8' });

  // vulnerable dir exits 1 on default --fail-on high
  let exit1 = 0;
  try {
    execFileSync(process.execPath, [BIN_PATH, 'scan', EXAMPLES_DIR, '--format', 'json'], { encoding: 'utf8' });
  } catch (err) {
    exit1 = err.status;
    const parsed = JSON.parse(err.stdout);
    assert.ok(parsed.summary.totalFindings >= 16);
  }
  assert.equal(exit1, 1);

  // Pro SARIF without license exits 3
  let exit3 = 0;
  try {
    execFileSync(process.execPath, [BIN_PATH, 'scan', EXAMPLES_DIR, '--format', 'sarif'], {
      encoding: 'utf8',
      env: { ...process.env, METRICGUARD_LICENSE: '' },
    });
  } catch (err) {
    exit3 = err.status;
    assert.match(err.stderr, /MetricGuard Pro Required/);
  }
  assert.equal(exit3, 3);
});

test('10. Public package hygiene audit: zero dependencies, zero private keys, zero launch keys, zero local paths', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies, {});

  const walk = (dir) => {
    let list = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) list.push(...walk(full));
      else list.push(full);
    }
    return list;
  };

  const privKeyRe = new RegExp(`BEGIN (?:EC |RSA )?PRIVATE ${'KEY'}`);
  const vaultRe = new RegExp(`${'private'}-${'vault'}|verified-launch-${'keys'}`, 'i');
  const winDriveRe = new RegExp(`[A-Za-z]:\\\\Users\\\\|[dDcC]:\\\\`);

  for (const file of walk(PKG_ROOT)) {
    const content = fs.readFileSync(file, 'utf8');
    const rel = path.relative(PKG_ROOT, file);
    assert.ok(!privKeyRe.test(content), `Private key leaked in ${rel}`);
    assert.ok(!/MG1\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}/.test(content), `Real license token leaked in ${rel}`);
    assert.ok(!vaultRe.test(content), `Vault reference leaked in ${rel}`);
    assert.ok(!winDriveRe.test(content), `Local Windows path leaked in ${rel}`);
  }
});
