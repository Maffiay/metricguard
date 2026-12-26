function fmtUsd(n) {
  return '$' + Number(n || 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function fmtInt(n) {
  return Number(n || 0).toLocaleString('en-US');
}

export function renderTerminalReport(report, options = {}) {
  const useColor = options.color !== false && !process.env.NO_COLOR;
  const c = useColor
    ? {
        reset: '\x1b[0m',
        bold: '\x1b[1m',
        dim: '\x1b[2m',
        red: '\x1b[31m',
        yellow: '\x1b[33m',
        cyan: '\x1b[36m',
        green: '\x1b[32m',
        magenta: '\x1b[35m',
      }
    : { reset: '', bold: '', dim: '', red: '', yellow: '', cyan: '', green: '', magenta: '' };

  const sevBadge = (sev) => {
    if (sev === 'critical') return `${c.red}${c.bold}[CRITICAL]${c.reset}`;
    if (sev === 'high') return `${c.red}[HIGH]${c.reset}`;
    if (sev === 'medium') return `${c.yellow}[MEDIUM]${c.reset}`;
    return `${c.cyan}[LOW]${c.reset}`;
  };

  const s = report.summary;
  const lines = [];
  lines.push('');
  lines.push(`${c.bold}MetricGuard v${report.version}${c.reset} — Observability FinOps & Cardinality Static Auditor`);
  lines.push(`${c.dim}Scanned ${report.filesInspected} files (${report.filesWithMetricSdks} with metric SDKs: ${report.detectedSdks.join(', ') || 'none'}) | Profile: ${s.profileLabel}${c.reset}`);
  if (report.suppressedByBaseline > 0) {
    lines.push(`${c.dim}Baseline suppressed: ${report.suppressedByBaseline} legacy finding(s)${c.reset}`);
  }
  lines.push('');

  if (report.findings.length === 0) {
    lines.push(`${c.green}${c.bold}PASS${c.reset} — 0 cardinality explosion or FinOps metric hazards detected.`);
    lines.push('');
    return lines.join('\n');
  }

  for (const f of report.findings) {
    lines.push(`${sevBadge(f.severity)} ${c.bold}${f.ruleId}${c.reset} ${c.dim}(${f.sdk})${c.reset} ${f.file}:${f.line}:${f.column}`);
    lines.push(`  ${f.message}`);
    if (f.snippet) {
      lines.push(`  ${c.dim}> ${f.snippet}${c.reset}`);
    }
    if (f.impact.estimatedSeries > 0) {
      lines.push(
        `  ${c.magenta}Est. Blast Radius:${c.reset} ~${fmtInt(f.impact.estimatedSeries)} series | ` +
        `Datadog ${fmtUsd(f.impact.datadogMonthlyUsd)}/mo | ` +
        `CloudWatch ${fmtUsd(f.impact.cloudwatchMonthlyUsd)}/mo | ` +
        `Grafana ${fmtUsd(f.impact.grafanaMonthlyUsd)}/mo | ` +
        `Prom RAM ~${f.impact.prometheusRamMb} MB` +
        (f.impact.triggersOtelOverflow ? ` | ${c.yellow}OTel >2k overflow${c.reset}` : ''),
      );
    }
    lines.push(`  ${c.green}Fix:${c.reset} ${f.remediation}`);
    lines.push('');
  }

  lines.push(`${c.bold}================ FINOPS RISK SUMMARY ================${c.reset}`);
  lines.push(
    `Findings: ${s.totalFindings} total (` +
    `${c.red}Critical: ${s.bySeverity.critical}${c.reset}, ` +
    `${c.red}High: ${s.bySeverity.high}${c.reset}, ` +
    `${c.yellow}Medium: ${s.bySeverity.medium}${c.reset}, ` +
    `${c.cyan}Low: ${s.bySeverity.low}${c.reset})`,
  );
  lines.push(`Est. Unbounded Active Series : ~${fmtInt(s.totalEstimatedSeries)} series`);
  lines.push(`Est. Datadog Custom Metrics  : ${c.bold}${fmtUsd(s.monthlyRiskUsd.datadog)}/mo${c.reset} (${fmtUsd(s.annualizedRiskUsd.datadog)}/yr @ $5/100 metrics)`);
  lines.push(`Est. AWS CloudWatch Metrics  : ${c.bold}${fmtUsd(s.monthlyRiskUsd.cloudwatch)}/mo${c.reset} (${fmtUsd(s.annualizedRiskUsd.cloudwatch)}/yr tiered $0.30-$0.02)`);
  lines.push(`Est. Grafana Cloud Series    : ${c.bold}${fmtUsd(s.monthlyRiskUsd.grafana)}/mo${c.reset} (${fmtUsd(s.annualizedRiskUsd.grafana)}/yr @ $6.50/1k series)`);
  lines.push(`Est. Prometheus TSDB Head RAM: ~${s.totalPrometheusRamMb} MB | OTel >2k overflow findings: ${s.otelOverflowFindings}`);
  lines.push('');
  if (!options.licenseValid) {
    lines.push(`${c.dim}Tip: Unlock SARIF 2.1.0 GitHub Code Scanning, Executive PDF-ready HTML FinOps Reports,${c.reset}`);
    lines.push(`${c.dim}and CI Budget/Baseline Policy Gates with an offline MetricGuard Pro Team ($29) or Org ($79) key.${c.reset}`);
    lines.push('');
  }
  return lines.join('\n');
}
