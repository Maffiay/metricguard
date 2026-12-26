#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { RULES, SEVERITY_ORDER } from '../src/rules.mjs';
import { scanPath } from '../src/scanner.mjs';
import {
  VENDOR_RATES,
  calcClassicHistogramSeries,
  calcCloudWatchMonthlyUsd,
  roundUsd,
} from '../src/cost-model.mjs';
import { METRICGUARD_VERSION } from '../src/utils.mjs';
import {
  hasProFeature,
  resolveLicenseToken,
  verifyLicense,
} from '../src/license.mjs';
import {
  DEFAULT_POLICY_FILENAME,
  getDefaultPolicyTemplate,
  loadBaselineFile,
  loadPolicyFile,
  writeBaselineFile,
} from '../src/policy.mjs';
import { renderTerminalReport } from '../src/reporters/terminal.mjs';
import { renderJsonReport } from '../src/reporters/json.mjs';
import { renderSarifReport } from '../src/reporters/sarif.mjs';
import { renderHtmlReport } from '../src/reporters/html.mjs';

const VERSION = METRICGUARD_VERSION;

const BOOLEAN_FLAGS = new Set(['help', 'version', 'no-color', 'json', 'guardrails', 'force', 'histogram']);

function printHelp() {
  console.log(`
MetricGuard v${VERSION} — Observability FinOps & Cardinality Static Linter CLI
Catches high-cardinality metric explosions BEFORE merge (OpenTelemetry, Prometheus, Datadog, AWS CloudWatch, Sentry).

USAGE:
  metricguard scan [path] [options]
  metricguard --diff [git-ref] [--fail-on <severity>] [--guardrails]
  metricguard estimate --users <N> --routes <N> [--hosts <N>] [--statuses <N>] [--buckets <N>]
  metricguard rules [--json]
  metricguard init [--out .metricguard.json]
  metricguard verify-license [--license <token-or-file>]

SCAN OPTIONS (FREE MIT CORE):
  --format <terminal|json|sarif|html>   Output format (default: terminal; sarif & html require Pro)
  --out <file>                          Write report output to a file
  --diff [git-ref]                      Git diff gate: scan only files changed vs <git-ref> (default: HEAD / origin/main)
  --guardrails                          Emit ready-to-paste Prometheus labeldrop, OTel View & scrape alert guardrails
  --scale <startup|growth|enterprise>   FinOps blast-radius scale profile (default: startup)
  --vendor <all|datadog|cloudwatch|grafana|prometheus>
                                        Focus vendor for budget gate (default: all)
  --fail-on <critical|high|medium|low|none>
                                        Exit code 1 if findings >= severity (default: high)
  --ignore <glob>                       Ignore path glob (repeatable)
  --no-color                            Disable ANSI colors

PRO TEAM ($29) / ORG ($79) OFFLINE ES256 OPTIONS:
  --license <token-or-file>             Offline ES256 license key (or env METRICGUARD_LICENSE / .metricguard.license)
  --policy <file>                       Org policy JSON (allowLabels, blockLabels, disableRules, customScale)
  --baseline <file>                     Suppress grandfathered finding fingerprints (block only NEW regressions)
  --write-baseline <file>               Write current findings to baseline JSON file
  --budget-max-usd <number>             Exit code 2 if estimated monthly bill exceeds $<N>

EXAMPLES:
  npx metricguard scan .
  npx metricguard --diff origin/main --fail-on critical
  npx metricguard scan ./src --guardrails --scale growth --fail-on medium
  npx metricguard estimate --users 10000 --routes 10 --statuses 3 --hosts 3
  npx metricguard estimate --users 1000 --routes 10 --statuses 3 --hosts 2 --buckets 12
  METRICGUARD_LICENSE=MG1.... npx metricguard scan . --format sarif --out metricguard.sarif
  METRICGUARD_LICENSE=MG1.... npx metricguard scan . --format html --out finops-audit.html --budget-max-usd 500
`.trim());
}

function isLikelyPathToken(tok) {
  return (
    tok === '.' ||
    tok === '..' ||
    tok.startsWith('./') ||
    tok.startsWith('../') ||
    tok.includes('\\')
  );
}

function parseArgs(argv) {
  const positionals = [];
  const flags = { ignore: [] };
  let i = 0;
  while (i < argv.length) {
    const tok = argv[i];
    if (tok === '-h' || tok === '--help') {
      flags.help = true;
      i += 1;
    } else if (tok === '-v' || tok === '--version') {
      flags.version = true;
      i += 1;
    } else if (tok === '--no-color') {
      flags.noColor = true;
      i += 1;
    } else if (tok === '--json') {
      flags.json = true;
      i += 1;
    } else if (tok.startsWith('--')) {
      const eqIdx = tok.indexOf('=');
      let key;
      let val;
      if (eqIdx !== -1) {
        key = tok.slice(2, eqIdx);
        val = tok.slice(eqIdx + 1);
        i += 1;
      } else {
        key = tok.slice(2);
        if (BOOLEAN_FLAGS.has(key)) {
          val = true;
          i += 1;
        } else if (key === 'diff') {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('-') || isLikelyPathToken(next)) {
            val = true;
            i += 1;
          } else {
            val = next;
            i += 2;
          }
        } else {
          val = argv[i + 1];
          if (val === undefined || val.startsWith('--')) {
            val = true;
            i += 1;
          } else {
            i += 2;
          }
        }
      }
      if (key === 'ignore' && typeof val === 'string') {
        flags.ignore.push(val);
      } else {
        flags[key] = val;
      }
    } else {
      positionals.push(tok);
      i += 1;
    }
  }
  return { positionals, flags };
}

function requirePro(licenseResult, feature, flagDesc) {
  if (!hasProFeature(licenseResult, feature)) {
    console.error(`[MetricGuard Pro Required] ${flagDesc} requires a valid offline ES256 MetricGuard Pro Team ($29) or Org ($79) license.`);
    if (licenseResult.reason && licenseResult.reason !== 'No license key provided') {
      console.error(`License status: ${licenseResult.reason}`);
    }
    console.error('Pass --license <MG1...>, set METRICGUARD_LICENSE, or place key in .metricguard.license.');
    process.exit(3);
  }
}

function runEstimate(flags) {
  const users = Math.max(1, Number(flags.users ?? 10000));
  const routes = Math.max(1, Number(flags.routes ?? 10));
  const statuses = Math.max(1, Number(flags.statuses ?? 3));
  const hosts = Math.max(1, Number(flags.hosts ?? 3));
  const hasBuckets = flags.buckets !== undefined || Boolean(flags.histogram);
  const buckets = hasBuckets ? Math.max(1, Number(flags.buckets ?? 11)) : 1;

  const combos = users * routes * statuses * hosts;
  const histogramMath = hasBuckets ? calcClassicHistogramSeries(combos, buckets) : null;
  const series = histogramMath ? histogramMath.totalSeries : combos;
  const dd = roundUsd(series * VENDOR_RATES.datadogPerSeriesUsd);
  const cw = calcCloudWatchMonthlyUsd(series);
  const gf = roundUsd(series * VENDOR_RATES.grafanaPerSeriesUsd);
  const ramMb = Math.round(((series * VENDOR_RATES.prometheusRamKbPerSeries) / 1024) * 10) / 10;
  const otelOverflow = series > VENDOR_RATES.otelDefaultCardinalityCap;

  const out = {
    inputs: { users, routes, statuses, hosts, buckets: hasBuckets ? buckets : 1, isClassicHistogram: hasBuckets },
    labelCombos: combos,
    activeSeries: series,
    ...(histogramMath ? { histogramMath } : {}),
    monthlyUsd: { datadog: dd, cloudwatch: cw, grafana: gf },
    annualUsd: { datadog: roundUsd(dd * 12), cloudwatch: roundUsd(cw * 12), grafana: roundUsd(gf * 12) },
    prometheusHeadRamMb: ramMb,
    triggersOtelOverflow: otelOverflow,
  };

  if (flags.json) {
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  console.log('\nMetricGuard Cardinality Cost Blast-Radius Calculator');
  if (histogramMath) {
    console.log(`Formula: ${users.toLocaleString('en-US')} users x ${routes} routes x ${statuses} statuses x ${hosts} hosts = ${combos.toLocaleString('en-US')} combos x (${buckets} buckets + 2 [_sum, _count])`);
    console.log(`Histogram Overhead        : ${histogramMath.explanation}`);
  } else {
    console.log(`Formula: ${users.toLocaleString('en-US')} users x ${routes} routes x ${statuses} statuses x ${hosts} hosts`);
  }
  console.log(`Active Time Series        : ${series.toLocaleString('en-US')}`);
  console.log(`Datadog Custom Metrics    : $${dd.toLocaleString('en-US', { minimumFractionDigits: 2 })}/mo ($${(dd * 12).toLocaleString('en-US', { minimumFractionDigits: 2 })}/yr @ $5/100)`);
  console.log(`AWS CloudWatch Metrics    : $${cw.toLocaleString('en-US', { minimumFractionDigits: 2 })}/mo (tiered $0.30-$0.02/metric)`);
  console.log(`Grafana Cloud Active Ser. : $${gf.toLocaleString('en-US', { minimumFractionDigits: 2 })}/mo (@ $6.50/1k series)`);
  console.log(`Prometheus TSDB Head RAM  : ~${ramMb.toLocaleString('en-US')} MB (~3 KB/series)`);
  console.log(`OpenTelemetry >2,000 Cap  : ${otelOverflow ? 'EXCEEDED (silent otel.metric.overflow=true data loss!)' : 'Within default 2,000 cap'}\n`);
}

function runRules(flags) {
  const list = Object.values(RULES);
  if (flags.json) {
    console.log(JSON.stringify(list, null, 2));
    return;
  }
  console.log(`\nMetricGuard Rule Catalog (${list.length} rules):\n`);
  for (const r of list) {
    console.log(`  ${r.id}  [${r.severity.toUpperCase().padEnd(8)}]  ${r.name} (${r.cwe})`);
    console.log(`         ${r.title}`);
  }
  console.log('');
}

function runInit(flags) {
  const outFile = path.resolve(typeof flags.out === 'string' ? flags.out : DEFAULT_POLICY_FILENAME);
  if (fs.existsSync(outFile) && !flags.force) {
    console.error(`Refusing to overwrite existing ${outFile}. Pass --force to overwrite.`);
    process.exit(1);
  }
  const tpl = getDefaultPolicyTemplate();
  fs.writeFileSync(outFile, JSON.stringify(tpl, null, 2) + '\n', 'utf8');
  console.log(`Created MetricGuard policy template at ${outFile}`);
}

function runVerifyLicense(flags) {
  const token = resolveLicenseToken(typeof flags.license === 'string' ? flags.license : '');
  const res = verifyLicense(token);
  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.valid ? 0 : 1);
  }
  if (!res.valid) {
    console.error(`INVALID LICENSE: ${res.reason}`);
    process.exit(1);
  }
  console.log(`VALID METRICGUARD PRO LICENSE`);
  console.log(`  Tier     : ${res.tier.toUpperCase()}`);
  console.log(`  ID       : ${res.id}`);
  console.log(`  Org      : ${res.org}`);
  console.log(`  Seats    : ${res.seats}`);
  console.log(`  Expires  : ${res.exp ? new Date(res.exp * 1000).toISOString() : 'Perpetual'}`);
  console.log(`  Features : ${res.features.join(', ')}`);
}

function runScan(positionals, flags) {
  const target = positionals[0] || '.';
  const format = String(flags.format || 'terminal').toLowerCase();
  if (!['terminal', 'json', 'sarif', 'html'].includes(format)) {
    console.error(`Unsupported --format "${format}". Expected terminal, json, sarif, or html.`);
    process.exit(1);
  }

  const token = resolveLicenseToken(typeof flags.license === 'string' ? flags.license : '');
  const lic = verifyLicense(token);

  if (format === 'sarif') requirePro(lic, 'sarif', '--format sarif (SARIF 2.1.0 CI Code Scanning)');
  if (format === 'html') requirePro(lic, 'html', '--format html (Executive PDF-ready FinOps HTML Report)');
  if (flags.policy) requirePro(lic, 'policy', '--policy (Org Custom Policy Engine)');
  if (flags.baseline) requirePro(lic, 'baseline', '--baseline (Legacy Debt Baseline Suppression)');
  if (flags['write-baseline']) requirePro(lic, 'baseline', '--write-baseline (Baseline Generator)');
  if (flags['budget-max-usd'] !== undefined) requirePro(lic, 'budget', '--budget-max-usd (CI FinOps Budget Gate)');

  let policy = null;
  if (typeof flags.policy === 'string') {
    policy = loadPolicyFile(flags.policy);
  } else if (hasProFeature(lic, 'policy')) {
    const autoPolicy = path.resolve(DEFAULT_POLICY_FILENAME);
    if (fs.existsSync(autoPolicy)) {
      policy = loadPolicyFile(autoPolicy);
    }
  }

  let baseline = null;
  if (typeof flags.baseline === 'string') {
    baseline = loadBaselineFile(flags.baseline);
  }

  const report = scanPath(target, {
    policy,
    baseline,
    ignore: flags.ignore,
    scale: typeof flags.scale === 'string' ? flags.scale : undefined,
    diff: flags.diff !== undefined ? flags.diff : undefined,
    guardrails: Boolean(flags.guardrails),
  });

  if (typeof flags['write-baseline'] === 'string') {
    const saved = writeBaselineFile(flags['write-baseline'], report.findings);
    console.error(`Wrote MetricGuard baseline (${report.findings.length} entries) to ${saved}`);
  }

  let output;
  if (format === 'json') {
    output = renderJsonReport(report);
  } else if (format === 'sarif') {
    output = renderSarifReport(report, lic);
  } else if (format === 'html') {
    output = renderHtmlReport(report, lic);
  } else {
    output = renderTerminalReport(report, { color: !flags.noColor && !flags.out, licenseValid: lic.valid });
  }

  if (typeof flags.out === 'string') {
    const absOut = path.resolve(flags.out);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, output, 'utf8');
    console.error(`Report written to ${absOut}`);
  } else {
    process.stdout.write(output);
  }

  // Pro FinOps Budget Gate
  const budgetCap = flags['budget-max-usd'] !== undefined
    ? Number(flags['budget-max-usd'])
    : (hasProFeature(lic, 'budget') && policy?.budgetMaxUsd !== undefined ? policy.budgetMaxUsd : undefined);

  if (budgetCap !== undefined && !Number.isNaN(budgetCap)) {
    const vendor = String(flags.vendor || policy?.vendor || 'datadog').toLowerCase();
    const vendorCost = vendor === 'cloudwatch'
      ? report.summary.monthlyRiskUsd.cloudwatch
      : vendor === 'grafana'
        ? report.summary.monthlyRiskUsd.grafana
        : report.summary.monthlyRiskUsd.datadog;
    if (vendorCost > budgetCap) {
      console.error(`[MetricGuard Budget Gate FAILED] Estimated monthly ${vendor} risk ($${vendorCost.toFixed(2)}/mo) exceeds budget cap ($${budgetCap.toFixed(2)}/mo).`);
      process.exit(2);
    }
  }

  // Severity exit gate
  const failOn = String(flags['fail-on'] || policy?.failOn || 'high').toLowerCase();
  if (failOn !== 'none') {
    const minRank = SEVERITY_ORDER[failOn] || SEVERITY_ORDER.high;
    const triggered = report.findings.some((f) => (SEVERITY_ORDER[f.severity] || 0) >= minRank);
    if (triggered) process.exit(1);
  }
}

function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(VERSION);
    return;
  }
  if (flags.help) {
    printHelp();
    return;
  }
  if (positionals.length === 0) {
    if (flags.diff !== undefined || flags.guardrails) {
      try {
        runScan(['.'], flags);
      } catch (err) {
        console.error(`Error: ${err.message}`);
        process.exit(1);
      }
      return;
    }
    printHelp();
    return;
  }

  const cmd = positionals[0];
  try {
    if (cmd === 'scan') {
      runScan(positionals.slice(1), flags);
    } else if (cmd === 'estimate') {
      runEstimate(flags);
    } else if (cmd === 'rules') {
      runRules(flags);
    } else if (cmd === 'init') {
      runInit(flags);
    } else if (cmd === 'verify-license') {
      runVerifyLicense(flags);
    } else {
      // Allow shorthand `metricguard ./src`
      runScan(positionals, flags);
    }
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}

main();
