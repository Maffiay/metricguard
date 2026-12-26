import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  METRICGUARD_VERSION,
  RULES,
  scanPath,
  scanSourceText,
  calcClassicHistogramSeries,
  calcCloudWatchMonthlyUsd,
  estimateFindingImpact,
  getBoundedSubstituteHint,
  buildRuntimeGuardrails,
  getGitDiffFiles,
  verifyLicense,
  OFFICIAL_PUBLIC_KEY_PEM,
  renderTerminalReport,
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
  assert.equal(ver, '1.1.0');
  assert.equal(METRICGUARD_VERSION, '1.1.0');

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

test('11. Feature 1: Exact Classic Prometheus Histogram math combos x (buckets + 2) in scanner, cost model & CLI', () => {
  // Unit helper verification: 60 combos x (30 buckets + 2 [_sum, _count]) = 1,920 (not naive 1,800)
  const h = calcClassicHistogramSeries(60, 30);
  assert.equal(h.totalSeries, 1920);
  assert.equal(h.naiveSeries, 1800);
  assert.equal(h.overheadSeries, 120);
  assert.equal(h.extraSeriesPerCombo, 2);
  assert.deepEqual(h.extraSeriesNames, ['_sum', '_count']);
  assert.match(h.formula, /30 buckets \+ 2 \[_sum, _count\]/);
  assert.match(h.explanation, /_sum and _count/);

  // MG009 impact uses exact combos x (buckets + 2)
  const mg009Impact = estimateFindingImpact({ ruleId: 'MG009', meta: { isHistogram: true, bucketCount: 30 } }, 'startup');
  // startup: 20 routes x 3 statuses = 60 combos -> 60 x (30 + 2) = 1,920
  assert.equal(mg009Impact.estimatedSeries, 1920);
  assert.ok(mg009Impact.histogramMath);
  assert.equal(mg009Impact.histogramMath.totalSeries, 1920);

  // Scanner tracks Prometheus Histogram constructors + .observe() calls and applies combos x (buckets + 2)
  const report = scanPath(path.join(EXAMPLES_DIR, 'vulnerable-prom-otel.mjs'), { scale: 'startup' });
  const mg009 = report.findings.find((f) => f.ruleId === 'MG009');
  assert.ok(mg009, 'Expected MG009 finding in vulnerable-prom-otel.mjs');
  assert.equal(mg009.impact.estimatedSeries, 1920);
  assert.equal(mg009.impact.histogramMath.perComboSeries, 32);

  const histObserveFindings = report.findings.filter((f) => f.ruleId === 'MG001' && f.evidence === 'request_id');
  assert.equal(histObserveFindings.length, 2, 'Expected MG001 on both Histogram constructor and .observe()');
  for (const f of histObserveFindings) {
    assert.ok(f.impact.histogramMath, 'Histogram MG001 finding must include histogramMath');
    assert.equal(f.impact.histogramMath.buckets, 30);
    // 15,000 combos x (30 + 2) = 480,000 series
    assert.equal(f.impact.estimatedSeries, 480000);
  }
  assert.ok(report.summary.histogramFindings >= 3);

  // Terminal report clearly explains +2 _sum/_count overhead
  const term = renderTerminalReport(report, { color: false });
  assert.match(term, /Histogram Math:.*30 buckets \+ 2 \[_sum, _count\]/);
  assert.match(term, /\+2 _sum\/_count overhead per label combo/);

  // CLI `estimate --buckets 12` computes exact combos x (12 + 2) = combos x 14
  const estHistJson = execFileSync(
    process.execPath,
    [BIN_PATH, 'estimate', '--users', '100', '--routes', '5', '--statuses', '2', '--hosts', '1', '--buckets', '12', '--json'],
    { encoding: 'utf8' },
  );
  const estHist = JSON.parse(estHistJson);
  assert.equal(estHist.labelCombos, 1000);
  assert.equal(estHist.activeSeries, 14000); // 1,000 x (12 + 2)
  assert.equal(estHist.histogramMath.perComboSeries, 14);
  assert.equal(estHist.histogramMath.overheadSeries, 2000);

  // CLI `estimate --buckets 12` text mode explains +2 _sum/_count
  const estHistTxt = execFileSync(
    process.execPath,
    [BIN_PATH, 'estimate', '--users', '100', '--routes', '5', '--statuses', '2', '--hosts', '1', '--buckets', '12'],
    { encoding: 'utf8' },
  );
  assert.match(estHistTxt, /12 buckets \+ 2 \[_sum, _count\]/);
  assert.match(estHistTxt, /14,000/);
});

test('12. Feature 2: Every unbounded-label finding emits tailored copy-paste bounded-substitute fix hints', () => {
  const sampleSrc = `
    import StatsD from 'hot-shots';
    const statsd = new StatsD();
    export function handler(req, err) {
      statsd.increment('orders', 1, {
        user_id: req.user.id,
        path: req.originalUrl,
        error: err.message,
        user_agent: req.headers['user-agent'],
        client_ip: req.ip,
        email: req.user.email,
      });
    }
  `;
  const res = scanSourceText(sampleSrc, 'src/orders.js');
  const byLabel = new Map(res.findings.map((f) => [f.labelKey, f]));

  // user_id -> tenant/tier bucket
  const uidF = byLabel.get('user_id');
  assert.ok(uidF?.boundedSubstitute, 'Missing boundedSubstitute for user_id');
  assert.match(uidF.boundedSubstitute.summary, /tier|tenant/i);
  assert.match(uidF.boundedSubstitute.snippet, /plan_tier|planTier/i);

  // url/path -> req.route?.path or \d+ normalization
  const pathF = byLabel.get('path');
  assert.ok(pathF?.boundedSubstitute, 'Missing boundedSubstitute for path');
  assert.match(pathF.boundedSubstitute.snippet, /req\.route\?\.path/);
  assert.match(pathF.boundedSubstitute.snippet, /\\d\+/);

  // error/message -> fixed error code enum
  const errF = byLabel.get('error');
  assert.ok(errF?.boundedSubstitute, 'Missing boundedSubstitute for error');
  assert.match(errF.boundedSubstitute.summary, /error code enum/i);
  assert.match(errF.boundedSubstitute.snippet, /ERROR_CODES/);

  // user_agent -> parsed UA family
  const uaF = byLabel.get('user_agent');
  assert.ok(uaF?.boundedSubstitute, 'Missing boundedSubstitute for user_agent');
  assert.match(uaF.boundedSubstitute.replacementLabel, /ua_family/i);
  assert.match(uaF.boundedSubstitute.snippet, /uaFamily/);

  // ip -> drop or hash-off-metric to structured logs
  const ipF = byLabel.get('client_ip');
  assert.ok(ipF?.boundedSubstitute, 'Missing boundedSubstitute for client_ip');
  assert.match(ipF.boundedSubstitute.summary, /hash-off-metric|structured logs/i);
  assert.match(ipF.boundedSubstitute.snippet, /sha256|Drop IP/i);

  // email -> drop or hash-off-metric to structured logs
  const emailF = byLabel.get('email');
  assert.ok(emailF?.boundedSubstitute, 'Missing boundedSubstitute for email');
  assert.match(emailF.boundedSubstitute.summary, /hash-off-metric|structured logs/i);
  assert.match(emailF.boundedSubstitute.snippet, /Drop/i);

  // Non-label structural rules return null
  assert.equal(getBoundedSubstituteHint({ ruleId: 'MG007' }), null);

  // Terminal reporter renders Bounded Substitute lines for examples
  const exReport = scanPath(EXAMPLES_DIR);
  const term = renderTerminalReport(exReport, { color: false });
  assert.match(term, /Bounded Substitute \(user_id -> plan_tier\):/);
  assert.match(term, /Bounded Substitute \(path -> route\):/);
});

test('13. Feature 3: --guardrails exports Prometheus labeldrop, OTel View allowlist & scrape_samples_scraped alert rule', () => {
  const report = scanPath(EXAMPLES_DIR, { guardrails: true });
  assert.ok(report.guardrails, 'Expected report.guardrails when guardrails: true');
  assert.equal(report.guardrails.usedFallbackDefaults, false);
  assert.ok(report.guardrails.offendingLabels.includes('user_id'));
  assert.ok(report.guardrails.offendingLabels.includes('request_id'));
  assert.ok(report.guardrails.offendingLabels.includes('email'));

  // (a) Prometheus metric_relabel_configs action: labeldrop
  assert.match(report.guardrails.prometheusRelabelConfig, /metric_relabel_configs:/);
  assert.match(report.guardrails.prometheusRelabelConfig, /action:\s*labeldrop/);
  assert.match(report.guardrails.prometheusRelabelConfig, /user_id/);

  // (b) OpenTelemetry SDK View attributeKeys allowlist
  assert.match(report.guardrails.otelViewConfig, /new View\(/);
  assert.match(report.guardrails.otelViewConfig, /attributeKeys:\s*\[/);
  // Offending labels must not leak into safe allowlistKeys
  for (const bad of report.guardrails.offendingLabels) {
    assert.ok(!report.guardrails.allowlistKeys.includes(bad), `Offending label ${bad} leaked into OTel allowlist`);
  }

  // (c) Scrape-target scrape_samples_scraped cardinality alert rule
  assert.match(report.guardrails.prometheusAlertRule, /scrape_samples_scraped/);
  assert.match(report.guardrails.prometheusAlertRule, /HighScrapeTargetCardinality/);

  // CLI --guardrails works in both terminal and JSON modes
  const cliJsonRaw = execFileSync(
    process.execPath,
    [BIN_PATH, 'scan', EXAMPLES_DIR, '--format', 'json', '--guardrails', '--fail-on', 'none'],
    { encoding: 'utf8' },
  );
  const cliJson = JSON.parse(cliJsonRaw);
  assert.ok(cliJson.guardrails);
  assert.match(cliJson.guardrails.prometheusRelabelConfig, /action: labeldrop/);
  assert.match(cliJson.guardrails.otelViewConfig, /attributeKeys:/);
  assert.match(cliJson.guardrails.prometheusAlertRule, /scrape_samples_scraped/);

  const cliTerm = execFileSync(
    process.execPath,
    [BIN_PATH, 'scan', EXAMPLES_DIR, '--guardrails', '--no-color', '--fail-on', 'none'],
    { encoding: 'utf8' },
  );
  assert.match(cliTerm, /RUNTIME GUARDRAILS/);
  assert.match(cliTerm, /metric_relabel_configs:/);
  assert.match(cliTerm, /attributeKeys:/);
  assert.match(cliTerm, /scrape_samples_scraped/);

  // Clean scan with --guardrails falls back cleanly to defensive defaults
  const cleanGuard = buildRuntimeGuardrails([]);
  assert.equal(cleanGuard.usedFallbackDefaults, true);
  assert.ok(cleanGuard.offendingLabels.includes('user_id'));
});

test('14. Feature 4: Native Git Diff Gating --diff [git-ref] ignores pre-existing legacy debt and gates only changed files', () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-gitdiff-'));
  const git = (args) => execFileSync('git', args, { cwd: tmpRepo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

  try {
    git(['init']);
    git(['config', 'user.email', 'test@metricguard.local']);
    git(['config', 'user.name', 'MetricGuard Test']);

    // Commit 1 (baseline main branch): pre-existing legacy cardinality debt!
    fs.mkdirSync(path.join(tmpRepo, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRepo, 'src', 'legacy-debt.js'),
      [
        'import StatsD from "hot-shots";',
        'const statsd = new StatsD();',
        'statsd.increment("legacy.req", 1, { user_id: req.user.id, path: req.originalUrl });',
      ].join('\n') + '\n',
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpRepo, 'src', 'clean-service.js'),
      [
        'import StatsD from "hot-shots";',
        'const statsd = new StatsD();',
        'statsd.distribution("clean.req", 1, { route: "/health", status_class: "2xx" });',
      ].join('\n') + '\n',
      'utf8',
    );
    git(['add', '.']);
    git(['commit', '-m', 'Initial legacy commit']);
    const baseBranch = git(['rev-parse', '--abbrev-ref', 'HEAD']).trim();

    // Create a PR branch with ONLY a clean change -> MUST PASS (exit 0) despite legacy-debt.js!
    git(['checkout', '-b', 'feat/clean-pr']);
    fs.writeFileSync(
      path.join(tmpRepo, 'src', 'clean-service.js'),
      [
        'import StatsD from "hot-shots";',
        'const statsd = new StatsD();',
        'statsd.distribution("clean.req", 2, { route: "/ready", status_class: "2xx" });',
      ].join('\n') + '\n',
      'utf8',
    );
    git(['add', 'src/clean-service.js']);
    git(['commit', '-m', 'Clean PR touching only clean-service.js']);

    // Run shorthand `metricguard --diff <baseBranch> --fail-on critical` from repo cwd -> exits 0!
    const cleanDiffOut = execFileSync(
      process.execPath,
      [BIN_PATH, '--diff', baseBranch, '--fail-on', 'critical', '--format', 'json'],
      { cwd: tmpRepo, encoding: 'utf8' },
    );
    const cleanDiffJson = JSON.parse(cleanDiffOut);
    assert.equal(cleanDiffJson.findings.length, 0);
    assert.equal(cleanDiffJson.filesInspected, 1);
    assert.equal(cleanDiffJson.diff.resolvedRef, baseBranch);

    // Now introduce a brand-new critical bug in a new file on the PR branch -> MUST FAIL (exit 1) ONLY for new file!
    fs.writeFileSync(
      path.join(tmpRepo, 'src', 'new-feature.js'),
      [
        'import StatsD from "hot-shots";',
        'const statsd = new StatsD();',
        'statsd.increment("new.checkout", 1, { order_id: req.orderId });',
      ].join('\n') + '\n',
      'utf8',
    );

    let failedExit = 0;
    let failedParsed = null;
    try {
      execFileSync(
        process.execPath,
        [BIN_PATH, '--diff', baseBranch, '--fail-on', 'critical', '--format', 'json'],
        { cwd: tmpRepo, encoding: 'utf8' },
      );
    } catch (err) {
      failedExit = err.status;
      failedParsed = JSON.parse(err.stdout);
    }
    assert.equal(failedExit, 1);
    assert.equal(failedParsed.findings.length, 1);
    assert.equal(failedParsed.findings[0].file, 'src/new-feature.js');
    assert.equal(failedParsed.findings[0].evidence, 'order_id');
    assert.ok(!failedParsed.findings.some((f) => f.file === 'src/legacy-debt.js'), 'Legacy debt must not be reported');

    // Default `--diff` (no explicit ref -> HEAD) catches untracked/unstaged new-feature.js
    const defaultDiff = getGitDiffFiles(tmpRepo);
    assert.equal(defaultDiff.resolvedRef, 'HEAD');
    assert.ok(defaultDiff.files.some((p) => p.endsWith('new-feature.js')));
    assert.ok(!defaultDiff.files.some((p) => p.endsWith('legacy-debt.js')));

    // Security: option/shell-injection ref values MUST be rejected safely without executing anything
    assert.throws(() => getGitDiffFiles(tmpRepo, { baseRef: '--output=pwned' }), /must not start with "-"/);
    assert.throws(() => getGitDiffFiles(tmpRepo, { baseRef: 'HEAD; echo pwned' }), /disallowed characters/);
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('15. Combined v1.1.0 E2E (--diff + --guardrails + histogram math + bounded substitutes) & pure 21-line MIT LICENSE', () => {
  // Verify pure 21-line SPDX MIT LICENSE untouched
  const licText = fs.readFileSync(path.join(PKG_ROOT, 'LICENSE'), 'utf8');
  const licLines = licText.trimEnd().split(/\r?\n/);
  assert.equal(licLines.length, 21, `Expected pure 21-line SPDX MIT LICENSE, got ${licLines.length} lines`);
  assert.equal(licLines[0], 'MIT License');
  assert.match(licText, /Permission is hereby granted, free of charge/);
  assert.ok(!/Commercial Pro/i.test(licText), 'LICENSE must remain pure SPDX MIT text');

  // Verify combined v1.1.0 flow in a temp git repo
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-v11-e2e-'));
  const git = (args) => execFileSync('git', args, { cwd: tmpRepo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    git(['init']);
    git(['config', 'user.email', 'test@metricguard.local']);
    git(['config', 'user.name', 'MetricGuard Test']);
    fs.writeFileSync(path.join(tmpRepo, 'base.js'), 'export const ok = 1;\n', 'utf8');
    git(['add', '.']);
    git(['commit', '-m', 'base']);

    fs.writeFileSync(
      path.join(tmpRepo, 'prom-hist.js'),
      [
        'import promClient from "prom-client";',
        'const latency = new promClient.Histogram({',
        '  name: "api_latency_seconds",',
        '  help: "API latency",',
        '  labelNames: ["user_id"],',
        '  buckets: promClient.linearBuckets(0.05, 0.05, 25),',
        '});',
        'latency.observe({ user_id: req.user.id }, 0.2);',
      ].join('\n') + '\n',
      'utf8',
    );

    const jsonOut = execFileSync(
      process.execPath,
      [BIN_PATH, '--diff', '--guardrails', '--format', 'json', '--fail-on', 'none'],
      { cwd: tmpRepo, encoding: 'utf8' },
    );
    const parsed = JSON.parse(jsonOut);
    assert.equal(parsed.version, '1.1.0');
    assert.equal(parsed.diff.resolvedRef, 'HEAD');
    assert.ok(parsed.guardrails.offendingLabels.includes('user_id'));
    assert.match(parsed.guardrails.prometheusRelabelConfig, /action: labeldrop/);
    assert.match(parsed.guardrails.otelViewConfig, /attributeKeys:/);
    assert.match(parsed.guardrails.prometheusAlertRule, /scrape_samples_scraped/);
    const mg009 = parsed.findings.find((f) => f.ruleId === 'MG009');
    assert.ok(mg009);
    // 60 combos x (25 + 2) = 1,620
    assert.equal(mg009.impact.estimatedSeries, 1620);
    const uid = parsed.findings.find((f) => f.ruleId === 'MG001');
    assert.ok(uid?.boundedSubstitute);
    assert.equal(uid.boundedSubstitute.replacementLabel, 'plan_tier');
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('16. Go & Python Prometheus Histograms apply exact combos x (buckets + 2) math', () => {
  const pySrc = [
    'from prometheus_client import Histogram',
    'latency = Histogram("py_latency_seconds", "Latency", ["user_id"], buckets=[0.01,0.02,0.03,0.04,0.05,0.06,0.07,0.08,0.09,0.1,0.2,0.3,0.4,0.5,0.6,0.7,0.8,0.9,1.0,2.0,3.0,4.0])',
  ].join('\n');
  const pyRes = scanSourceText(pySrc, 'metrics.py');
  const pyMg009 = pyRes.findings.find((f) => f.ruleId === 'MG009');
  assert.ok(pyMg009, 'Expected Python Histogram MG009 for 22 buckets');
  assert.equal(pyMg009.meta.bucketCount, 22);
  const pyImpact = estimateFindingImpact(pyMg009, 'startup');
  assert.equal(pyImpact.estimatedSeries, 60 * (22 + 2)); // 1,440

  const goSrc = [
    'package main',
    'import "github.com/prometheus/client_golang/prometheus"',
    'var h = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "go_latency", Buckets: prometheus.LinearBuckets(0.1, 0.1, 24)}, []string{"user_id"})',
  ].join('\n');
  const goRes = scanSourceText(goSrc, 'metrics.go');
  const goMg009 = goRes.findings.find((f) => f.ruleId === 'MG009');
  assert.ok(goMg009, 'Expected Go Histogram MG009 for 24 buckets');
  assert.equal(goMg009.meta.bucketCount, 24);
  const goImpact = estimateFindingImpact(goMg009, 'startup');
  assert.equal(goImpact.estimatedSeries, 60 * (24 + 2)); // 1,560
});

test('17. GitHub Pages playground (docs/index.html) is zero-CDN, leak-free, checkout-wired, and excluded from npm pack', () => {
  const docsDir = path.join(PKG_ROOT, 'docs');
  const indexPath = path.join(docsDir, 'index.html');
  const nojekyllPath = path.join(docsDir, '.nojekyll');

  assert.equal(fs.existsSync(indexPath), true, 'Missing docs/index.html');
  assert.equal(fs.existsSync(nojekyllPath), true, 'Missing docs/.nojekyll');

  // Ensure package.json "files" NEVER includes docs/ (preserves Pack 68 20-file npm parity)
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.ok(!pkg.files.some((f) => /^docs\b/i.test(f)), 'docs/ must NOT be in package.json "files"');

  const html = fs.readFileSync(indexPath, 'utf8');
  assert.ok(html.startsWith('<!DOCTYPE html>'), 'docs/index.html must start with <!DOCTYPE html>');
  assert.ok(html.includes('href="data:image/svg+xml,'), 'docs/index.html must include inline SVG favicon');

  // Zero external CDNs or network asset dependencies
  assert.ok(!/<script[^>]+src=/i.test(html), 'Zero external script tags allowed in docs/index.html');
  assert.ok(!/<link[^>]+href=["']https?:/i.test(html), 'Zero external stylesheet/font links allowed in docs/index.html');
  assert.ok(!/fonts\.googleapis|cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare|tailwindcss\.com/i.test(html), 'Zero external CDN URLs allowed');
  assert.ok(!/url\(\s*['"]?https?:/i.test(html), 'Zero external CSS url() allowed');
  assert.ok(!/\.\.\/src\//.test(html), 'Zero ../src/ path escapes allowed in docs/index.html');

  // Zero secrets, placeholders, or local paths
  const privKeyRe = new RegExp(`BEGIN (?:EC |RSA )?PRIVATE ${'KEY'}`);
  assert.ok(!privKeyRe.test(html), 'Private key leaked in docs/index.html');
  assert.ok(!/MG1\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}/.test(html), 'Signed license token leaked in docs/index.html');
  assert.ok(!/[A-Za-z]:\\\\Users\\\\|[dDcC]:\\\\/.test(html), 'Local Windows path leaked in docs/index.html');
  assert.ok(!/\b(?:TODO|FIXME|PLACEHOLDER|lorem ipsum)\b/i.test(html), 'Unfinished placeholder found in docs/index.html');

  // Exact v1.1.0 interactive math, guardrails, and live Pro checkout links
  assert.ok(html.includes('https://github.com/Maffiay/metricguard'), 'Missing GitHub repo link');
  assert.ok(html.includes('https://mbd.pub/o/bread/YZaZmZ1ubQ=='), 'Missing Single Tool Pro ¥108 checkout link');
  assert.ok(html.includes('https://mbd.pub/o/bread/YZaZmZ1vZA=='), 'Missing All-5 DevOps Suite ¥198 checkout link');
  assert.ok(html.includes('yao542223031@gmail.com'), 'Missing PayPal/invoice email');
  assert.ok(html.includes('otel.metric.overflow=true'), 'Missing OTel overflow warning');
  assert.ok(html.includes('metric_relabel_configs:'), 'Missing Prometheus labeldrop guardrail');
  assert.ok(html.includes('action: labeldrop'), 'Missing action: labeldrop');
  assert.ok(html.includes('attributeKeys:'), 'Missing OTel View attributeKeys guardrail');
  assert.ok(html.includes('scrape_samples_scraped'), 'Missing scrape_samples_scraped alert rule');
});
