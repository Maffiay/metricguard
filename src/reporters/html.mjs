function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtUsd(n) {
  return '$' + Number(n || 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function fmtInt(n) {
  return Number(n || 0).toLocaleString('en-US');
}

function buildVendorChartSvg(monthlyRiskUsd) {
  const rows = [
    { label: 'Datadog ($5/100)', val: monthlyRiskUsd.datadog, color: '#632CA6' },
    { label: 'AWS CloudWatch ($0.30-$0.02)', val: monthlyRiskUsd.cloudwatch, color: '#FF9900' },
    { label: 'Grafana Cloud ($6.50/1k)', val: monthlyRiskUsd.grafana, color: '#F46800' },
  ];
  const maxVal = Math.max(1, ...rows.map((r) => r.val));
  const barMaxW = 360;
  const rowH = 44;
  const svgH = rows.length * rowH + 24;

  const bars = rows.map((r, idx) => {
    const y = 16 + idx * rowH;
    const w = Math.max(4, Math.round((r.val / maxVal) * barMaxW));
    return `
      <g transform="translate(0, ${y})">
        <text x="0" y="14" font-size="12" font-weight="600" fill="#1e293b">${escapeHtml(r.label)}</text>
        <rect x="210" y="2" width="${barMaxW}" height="18" rx="4" fill="#f1f5f9"></rect>
        <rect x="210" y="2" width="${w}" height="18" rx="4" fill="${r.color}"></rect>
        <text x="${218 + barMaxW}" y="15" font-size="12" font-weight="700" fill="#0f172a">${escapeHtml(fmtUsd(r.val))}/mo</text>
      </g>`;
  }).join('');

  return `<svg viewBox="0 0 700 ${svgH}" width="100%" role="img" aria-label="Monthly Vendor FinOps Exposure Comparison" style="max-width:700px;display:block;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif">${bars}</svg>`;
}

/**
 * Generates a zero-CDN, print/PDF-ready Executive Observability FinOps Blast-Radius HTML Report.
 * Pro-licensed feature.
 */
export function renderHtmlReport(report, licenseInfo = null) {
  const s = report.summary;
  const tierLabel = (licenseInfo?.tier || 'pro').toUpperCase();
  const orgLabel = licenseInfo?.org || 'Licensed Organization';
  const licId = licenseInfo?.id || 'PRO';

  const findingRows = report.findings.map((f) => `
    <tr class="finding-row" data-severity="${escapeHtml(f.severity)}" data-sdk="${escapeHtml(f.sdk)}" data-search="${escapeHtml(`${f.ruleId} ${f.file} ${f.message} ${f.evidence} ${f.sdk}`.toLowerCase())}">
      <td><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span><div class="rule-id">${escapeHtml(f.ruleId)}</div></td>
      <td>
        <div class="loc">${escapeHtml(f.file)}:${f.line}</div>
        <div class="sdk-pill">${escapeHtml(f.sdk)} &middot; ${escapeHtml(f.cwe)}</div>
      </td>
      <td>
        <div class="msg">${escapeHtml(f.message)}</div>
        ${f.snippet ? `<pre class="code-snip">${escapeHtml(f.snippet)}</pre>` : ''}
        <div class="fix"><strong>Fix:</strong> ${escapeHtml(f.remediation)}${f.boundedSubstitute ? `<pre class="code-snip" style="margin-top:6px">${escapeHtml(f.boundedSubstitute.snippet)}</pre>` : ''}</div>
      </td>
      <td class="num">
        <div><strong>~${fmtInt(f.impact.estimatedSeries)}</strong> series</div>
        ${f.impact.histogramMath ? `<div class="sub">${escapeHtml(f.impact.histogramMath.formula)}</div>` : ''}
        <div class="sub">DD: ${escapeHtml(fmtUsd(f.impact.datadogMonthlyUsd))}/mo</div>
        <div class="sub">CW: ${escapeHtml(fmtUsd(f.impact.cloudwatchMonthlyUsd))}/mo</div>
        <div class="sub">GF: ${escapeHtml(fmtUsd(f.impact.grafanaMonthlyUsd))}/mo</div>
        <div class="sub">RAM: ~${f.impact.prometheusRamMb} MB</div>
      </td>
    </tr>
  `).join('');

  const sdkOptions = [...new Set(report.findings.map((f) => f.sdk))].sort()
    .map((sdk) => `<option value="${escapeHtml(sdk)}">${escapeHtml(sdk)}</option>`)
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>MetricGuard Pro — Observability FinOps Blast-Radius Audit Report</title>
<style>
  :root { --bg:#f8fafc; --card:#ffffff; --ink:#0f172a; --muted:#475569; --border:#e2e8f0; --crit:#b91c1c; --high:#dc2626; --med:#b45309; --low:#0369a1; --ok:#15803d; }
  * { box-sizing:border-box; }
  body { margin:0; padding:28px; background:var(--bg); color:var(--ink); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; line-height:1.5; }
  .wrap { max-width:1180px; margin:0 auto; }
  header { background:linear-gradient(135deg,#0f172a,#1e293b); color:#f8fafc; border-radius:12px; padding:24px 28px; display:flex; justify-content:space-between; align-items:flex-start; gap:16px; flex-wrap:wrap; }
  header h1 { margin:0 0 6px; font-size:22px; letter-spacing:-0.02em; }
  header p { margin:0; color:#cbd5e1; font-size:13px; }
  .lic-box { text-align:right; font-size:12px; color:#e2e8f0; }
  .lic-pill { display:inline-block; background:#10b981; color:#052e16; font-weight:700; padding:3px 10px; border-radius:999px; font-size:11px; margin-bottom:6px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; margin:20px 0; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .kpi .label { font-size:11px; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); font-weight:700; }
  .kpi .val { font-size:24px; font-weight:800; margin:6px 0 2px; color:var(--ink); }
  .kpi .hint { font-size:12px; color:var(--muted); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:20px; margin-bottom:18px; }
  .card h2 { margin:0 0 12px; font-size:16px; }
  .controls { display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin-bottom:14px; }
  .controls select, .controls input { padding:7px 10px; border:1px solid #cbd5e1; border-radius:6px; font-size:13px; background:#fff; }
  .controls button { margin-left:auto; padding:8px 14px; border:0; border-radius:6px; background:#0f172a; color:#fff; font-weight:600; font-size:13px; cursor:pointer; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th { text-align:left; font-size:11px; text-transform:uppercase; letter-spacing:0.05em; color:var(--muted); border-bottom:2px solid var(--border); padding:8px 10px; }
  td { vertical-align:top; border-bottom:1px solid var(--border); padding:12px 10px; }
  .badge { display:inline-block; padding:2px 7px; border-radius:4px; font-size:11px; font-weight:700; color:#fff; }
  .sev-critical { background:var(--crit); }
  .sev-high { background:var(--high); }
  .sev-medium { background:var(--med); }
  .sev-low { background:var(--low); }
  .rule-id { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; font-weight:700; margin-top:4px; color:var(--muted); }
  .loc { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; word-break:break-all; }
  .sdk-pill { display:inline-block; margin-top:4px; font-size:11px; padding:2px 6px; border-radius:4px; background:#f1f5f9; color:#334155; }
  .code-snip { margin:6px 0; padding:8px 10px; background:#0f172a; color:#e2e8f0; border-radius:6px; font-size:11.5px; overflow-x:auto; white-space:pre-wrap; word-break:break-word; }
  .fix { font-size:12px; color:#166534; background:#f0fdf4; border-left:3px solid #22c55e; padding:6px 8px; border-radius:4px; margin-top:6px; }
  .num { white-space:nowrap; font-variant-numeric:tabular-nums; }
  .sub { font-size:11.5px; color:var(--muted); }
  footer { font-size:11.5px; color:var(--muted); text-align:center; margin-top:20px; }
  @media print {
    body { padding:0; background:#fff; }
    .controls { display:none !important; }
    .card, .kpi, header { break-inside:avoid; box-shadow:none; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>MetricGuard Pro — Observability FinOps Audit Report</h1>
      <p>Generated ${escapeHtml(report.scannedAt)} &middot; Scale Profile: ${escapeHtml(s.profileLabel)} &middot; Files Inspected: ${report.filesInspected} (${report.filesWithMetricSdks} with metric SDKs)</p>
    </div>
    <div class="lic-box">
      <div class="lic-pill">PRO ${escapeHtml(tierLabel)} VERIFIED</div>
      <div>${escapeHtml(orgLabel)} (${escapeHtml(licId)})</div>
      <div>Offline ES256 Audit Artifact &middot; Zero Telemetry</div>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi">
      <div class="label">Total Cardinality Hazards</div>
      <div class="val">${s.totalFindings}</div>
      <div class="hint">Crit ${s.bySeverity.critical} &middot; High ${s.bySeverity.high} &middot; Med ${s.bySeverity.medium} &middot; Low ${s.bySeverity.low}</div>
    </div>
    <div class="kpi">
      <div class="label">Datadog Monthly Exposure</div>
      <div class="val">${escapeHtml(fmtUsd(s.monthlyRiskUsd.datadog))}</div>
      <div class="hint">${escapeHtml(fmtUsd(s.annualizedRiskUsd.datadog))}/yr @ $5/100 custom metrics</div>
    </div>
    <div class="kpi">
      <div class="label">AWS CloudWatch Exposure</div>
      <div class="val">${escapeHtml(fmtUsd(s.monthlyRiskUsd.cloudwatch))}</div>
      <div class="hint">${escapeHtml(fmtUsd(s.annualizedRiskUsd.cloudwatch))}/yr tiered ($0.30-$0.02)</div>
    </div>
    <div class="kpi">
      <div class="label">Prometheus TSDB RAM &amp; OTel</div>
      <div class="val">~${s.totalPrometheusRamMb} MB</div>
      <div class="hint">~${fmtInt(s.totalEstimatedSeries)} active series &middot; ${s.otelOverflowFindings} OTel &gt;2k overflows</div>
    </div>
  </section>

  <section class="card">
    <h2>Estimated Monthly Observability Cost Blast Radius by Vendor</h2>
    ${buildVendorChartSvg(s.monthlyRiskUsd)}
    <p class="sub" style="margin-top:10px">Pricing methodology anchors (2026 public list rates): Datadog Custom Metrics $5/100 metrics/mo; AWS CloudWatch $0.30/metric/mo (first 10k) tiered; Grafana Cloud $6.50/1,000 active series/mo; Prometheus TSDB head RAM ~3 KB/series. Estimates model conservative pre-merge exposure under profile "${escapeHtml(s.profile)}".</p>
  </section>

  <section class="card">
    <h2>Actionable Findings &amp; Remediation Playbook</h2>
    <div class="controls">
      <select id="sevFilter" aria-label="Filter by severity">
        <option value="all">All Severities (${s.totalFindings})</option>
        <option value="critical">Critical (${s.bySeverity.critical})</option>
        <option value="high">High (${s.bySeverity.high})</option>
        <option value="medium">Medium (${s.bySeverity.medium})</option>
        <option value="low">Low (${s.bySeverity.low})</option>
      </select>
      <select id="sdkFilter" aria-label="Filter by SDK">
        <option value="all">All SDKs</option>
        ${sdkOptions}
      </select>
      <input id="qFilter" type="search" placeholder="Search file, rule, or label..." aria-label="Search findings" />
      <button type="button" onclick="window.print()">Print / Save PDF</button>
    </div>
    ${report.findings.length === 0 ? '<p style="color:var(--ok);font-weight:700">PASS — 0 observability cardinality or FinOps hazards detected.</p>' : `
    <table>
      <thead>
        <tr>
          <th style="width:110px">Severity</th>
          <th style="width:210px">Location &amp; SDK</th>
          <th>Hazard &amp; Fix</th>
          <th style="width:165px">Est. Blast Radius</th>
        </tr>
      </thead>
      <tbody id="findingsBody">${findingRows}</tbody>
    </table>`}
  </section>

  ${report.guardrails ? `
  <section class="card">
    <h2>Runtime Guardrails (--guardrails)</h2>
    <p class="sub">Offending labels: ${escapeHtml(report.guardrails.offendingLabels.join(', '))}</p>
    <h3 style="font-size:13px;margin:12px 0 6px">1. Prometheus metric_relabel_configs (labeldrop)</h3>
    <pre class="code-snip">${escapeHtml(report.guardrails.prometheusRelabelConfig)}</pre>
    <h3 style="font-size:13px;margin:12px 0 6px">2. OpenTelemetry SDK View (attributeKeys allowlist)</h3>
    <pre class="code-snip">${escapeHtml(report.guardrails.otelViewConfig)}</pre>
    <h3 style="font-size:13px;margin:12px 0 6px">3. Prometheus Scrape-Target Cardinality Alert (scrape_samples_scraped)</h3>
    <pre class="code-snip">${escapeHtml(report.guardrails.prometheusAlertRule)}</pre>
  </section>` : ''}

  <footer>MetricGuard v${escapeHtml(report.version)} &middot; 100% Local Offline FinOps Static Analysis &middot; Zero Code Uploaded</footer>
</div>
<script>
(function(){
  var sevEl = document.getElementById('sevFilter');
  var sdkEl = document.getElementById('sdkFilter');
  var qEl = document.getElementById('qFilter');
  if (!sevEl) return;
  function applyFilters() {
    var sev = sevEl.value;
    var sdk = sdkEl.value;
    var q = (qEl.value || '').trim().toLowerCase();
    var rows = document.querySelectorAll('.finding-row');
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      var okSev = sev === 'all' || r.getAttribute('data-severity') === sev;
      var okSdk = sdk === 'all' || r.getAttribute('data-sdk') === sdk;
      var okQ = !q || (r.getAttribute('data-search') || '').indexOf(q) !== -1;
      r.style.display = (okSev && okSdk && okQ) ? '' : 'none';
    }
  }
  sevEl.addEventListener('change', applyFilters);
  sdkEl.addEventListener('change', applyFilters);
  qEl.addEventListener('input', applyFilters);
})();
</script>
</body>
</html>
`;
}
