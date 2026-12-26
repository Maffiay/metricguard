import { RULES } from '../rules.mjs';

function mapSarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function mapSecuritySeverityScore(severity) {
  if (severity === 'critical') return '9.0';
  if (severity === 'high') return '7.5';
  if (severity === 'medium') return '5.0';
  return '2.5';
}

/**
 * Generates a strict SARIF 2.1.0 document compatible with GitHub Code Scanning & GitLab SAST.
 * Pro-licensed feature.
 */
export function renderSarifReport(report, licenseInfo = null) {
  const usedRuleIds = new Set(report.findings.map((f) => f.ruleId));
  const rulesList = Object.values(RULES)
    .filter((r) => usedRuleIds.size === 0 || usedRuleIds.has(r.id))
    .map((r) => ({
      id: r.id,
      name: r.name,
      shortDescription: { text: r.title },
      fullDescription: { text: r.description },
      helpUri: r.docsUrl,
      help: {
        text: `${r.description}\n\nRemediation: ${r.remediation}`,
        markdown: `**${r.title}**\n\n${r.description}\n\n**Remediation:** ${r.remediation}`,
      },
      defaultConfiguration: {
        level: mapSarifLevel(r.severity),
      },
      properties: {
        tags: ['finops', 'observability', 'cardinality', r.category, r.cwe],
        precision: 'high',
        'security-severity': mapSecuritySeverityScore(r.severity),
      },
    }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: mapSarifLevel(f.severity),
    message: {
      text: `${f.message} [Est. ~${f.impact.estimatedSeries.toLocaleString('en-US')} series${f.impact.histogramMath ? ` (${f.impact.histogramMath.formula})` : ''} | Datadog $${f.impact.datadogMonthlyUsd.toFixed(2)}/mo | CloudWatch $${f.impact.cloudwatchMonthlyUsd.toFixed(2)}/mo]. Fix: ${f.remediation}${f.boundedSubstitute ? ` Example: ${f.boundedSubstitute.snippet}` : ''}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file,
            uriBaseId: '%SRCROOT%',
          },
          region: {
            startLine: Math.max(1, f.line),
            startColumn: Math.max(1, f.column),
            snippet: { text: f.snippet || '' },
          },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: f.fingerprint,
    },
    properties: {
      sdk: f.sdk,
      severity: f.severity,
      cwe: f.cwe,
      estimatedSeries: f.impact.estimatedSeries,
      datadogMonthlyUsd: f.impact.datadogMonthlyUsd,
      cloudwatchMonthlyUsd: f.impact.cloudwatchMonthlyUsd,
      grafanaMonthlyUsd: f.impact.grafanaMonthlyUsd,
      prometheusRamMb: f.impact.prometheusRamMb,
      triggersOtelOverflow: f.impact.triggersOtelOverflow,
      ...(f.impact.histogramMath ? { histogramMath: f.impact.histogramMath } : {}),
      ...(f.boundedSubstitute ? { boundedSubstitute: f.boundedSubstitute } : {}),
    },
  }));

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'MetricGuard',
            version: report.version,
            semanticVersion: report.version,
            informationUri: 'https://github.com/Maffiay/metricguard',
            rules: rulesList,
          },
        },
        properties: {
          licenseTier: licenseInfo?.tier || 'pro',
          licenseId: licenseInfo?.id || 'verified',
          scaleProfile: report.summary.profile,
          estimatedMonthlyRiskUsd: report.summary.monthlyRiskUsd,
          totalEstimatedSeries: report.summary.totalEstimatedSeries,
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}
