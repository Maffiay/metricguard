import fs from 'node:fs';
import path from 'node:path';
import {
  HIGH_CARDINALITY_KEYS,
  PII_KEYS,
  RULES,
  SEVERITY_ORDER,
  TIMESTAMP_KEYS,
  getBoundedSubstituteHint,
} from './rules.mjs';
import {
  METRICGUARD_VERSION,
  collectFiles,
  detectLanguage,
  fingerprintFinding,
  getGitDiffFiles,
  getLineSnippet,
  indexToLineCol,
  stripCommentsPreserveLines,
  toPosixPath,
} from './utils.mjs';
import {
  DEFAULT_PROMETHEUS_HISTOGRAM_BUCKETS,
  aggregateCostSummary,
} from './cost-model.mjs';
import { buildRuntimeGuardrails } from './policy.mjs';

const SDK_PATTERNS = [
  {
    sdk: 'prometheus',
    re: /\b(?:prom-client|@prometheus-io\/client|express-prom-bundle|prometheus_client|prometheus\/client_golang|promauto|io\.micrometer|prometheus-client|Prometheus::Client)\b|\bnew\s+(?:promClient\.|client\.|prometheus\.)?(?:Counter|Histogram|Gauge|Summary)\s*\(/,
  },
  {
    sdk: 'opentelemetry',
    re: /@opentelemetry\/(?:api|sdk-metrics)|opentelemetry\.metrics|go\.opentelemetry\.io\/otel\/metric|io\.opentelemetry\.api\.metrics|\b(?:getMeter|createCounter|createHistogram|createUpDownCounter|createObservableGauge|MeterProvider)\s*\(/,
  },
  {
    sdk: 'datadog',
    re: /\b(?:hot-shots|dd-trace|datadog-metrics|dogstatsd|datadog-go|DataDog\/datadog-go|from\s+datadog\s+import|import\s+datadog|statsd-client)\b|\bnew\s+(?:StatsD|DogStatsD)\s*\(|\b(?:dogstatsd|statsd)\.(?:increment|decrement|gauge|histogram|distribution|timing|set|count)\s*\(/i,
  },
  {
    sdk: 'cloudwatch',
    re: /\b(?:aws-embedded-metrics|aws_embedded_metrics|createMetricsLogger|PutMetricDataCommand|put_metric_data|putDimensions|setDimensions|put_dimensions|set_dimensions)\b/,
  },
  {
    sdk: 'sentry',
    re: /\bSentry\.metrics\.(?:increment|distribution|gauge|set|timing)\s*\(/,
  },
];

const UNTRUSTED_INPUT_EXPR_RE =
  /\b(?:req|request|ctx|c)\.(?:headers(?:\.[A-Za-z0-9_]+|\[[^\]]+\])|query(?:\.[A-Za-z0-9_]+|\[[^\]]+\])?|body(?:\.[A-Za-z0-9_]+|\[[^\]]+\])?|ip|ips|cookies|get\s*\(\s*['"](?:user-agent|x-forwarded-for|referer|origin)['"]\s*\))|\bsearchParams\.get\s*\(|\brequest\.(?:args|form|headers|remote_addr)\b|\br\.Header\.Get\s*\(|\br\.RemoteAddr\b|\b\$_(?:GET|POST|REQUEST|SERVER)\b/i;

const RAW_URL_EXPR_RE =
  /\b(?:req|request|ctx|c)\.(?:originalUrl|url|path|full_path|baseUrl)\b|\br\.URL\.(?:Path|String\(\)|RawQuery)\b|\br\.RequestURI\b|\bwindow\.location\.(?:href|pathname|search)\b|\brequest\.get_full_path\s*\(/;

const ERROR_MSG_EXPR_RE =
  /\b(?:err|error|e|ex|exc)\.(?:message|stack|toString\(\)|Error\(\))|\bstr\s*\(\s*(?:e|err|exc|error)\s*\)/;

const TIMESTAMP_EXPR_RE =
  /\bDate\.now\s*\(\)|\bnew\s+Date\s*\([^)]*\)\.(?:toISOString|getTime|valueOf)\s*\(\)|\btime\.(?:time|time_ns|monotonic|Now)\s*\(\)|\bdatetime\.(?:now|utcnow)\s*\(|\bSystem\.currentTimeMillis\s*\(\)|\bInstant\.now\s*\(\)/;

const SPREAD_OBJECT_RE =
  /\.\.\.\s*(?:req\.(?:query|params|body|headers)|request\.(?:query|params|body|headers)|payload|metadata|meta|user|context|ctx|extra|tags|labels|attrs|attributes|props|input|data)\b|\*\*\s*(?:kwargs|request\.args|params|metadata|labels|tags)\b/;

/**
 * Extracts balanced (...) or [...] or {...} starting at openIdx.
 */
function extractBalanced(code, openIdx, openCh = '(', closeCh = ')') {
  if (code[openIdx] !== openCh) return null;
  let depth = 0;
  let i = openIdx;
  const len = code.length;
  while (i < len) {
    const c = code[i];
    if (c === '"' || c === "'" || c === '`') {
      const q = c;
      i += 1;
      while (i < len) {
        if (code[i] === '\\') {
          i += 2;
          continue;
        }
        const cur = code[i];
        i += 1;
        if (cur === q) break;
      }
      continue;
    }
    if (c === openCh) depth += 1;
    else if (c === closeCh) {
      depth -= 1;
      if (depth === 0) {
        return { text: code.slice(openIdx, i + 1), start: openIdx, end: i + 1 };
      }
    }
    i += 1;
  }
  return null;
}

/**
 * Splits top-level comma-separated arguments inside a call/array/object body (without outer delimiters).
 */
function splitTopLevel(body) {
  const parts = [];
  let start = 0;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let i = 0;
  while (i < body.length) {
    const c = body[i];
    if (c === '"' || c === "'" || c === '`') {
      const q = c;
      i += 1;
      while (i < body.length) {
        if (body[i] === '\\') { i += 2; continue; }
        const cur = body[i];
        i += 1;
        if (cur === q) break;
      }
      continue;
    }
    if (c === '(') paren += 1;
    else if (c === ')') paren -= 1;
    else if (c === '[') bracket += 1;
    else if (c === ']') bracket -= 1;
    else if (c === '{') brace += 1;
    else if (c === '}') brace -= 1;
    else if (c === ',' && paren === 0 && bracket === 0 && brace === 0) {
      parts.push(body.slice(start, i).trim());
      start = i + 1;
    }
    i += 1;
  }
  const tail = body.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function normalizeKey(raw) {
  return String(raw || '')
    .trim()
    .replace(/^['"`]|['"`]$/g, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[\s.-]+/g, '_')
    .toLowerCase();
}

function detectFileSdks(cleanCode) {
  const found = [];
  for (const entry of SDK_PATTERNS) {
    if (entry.re.test(cleanCode)) found.push(entry.sdk);
  }
  return found;
}

function primarySdkFor(sdks, hint) {
  if (hint && sdks.includes(hint)) return hint;
  return hint || sdks[0] || 'generic';
}

function isLineSuppressed(rawLines, lineNum, ruleId) {
  const candidates = [rawLines[lineNum - 1] || '', rawLines[lineNum - 2] || ''];
  for (const text of candidates) {
    const m = text.match(/metricguard-ignore(?:\s+([A-Z0-9,\s]+))?/i);
    if (m) {
      if (!m[1] || !m[1].trim()) return true;
      const codes = m[1].toUpperCase().split(/[\s,]+/).filter(Boolean);
      if (codes.includes(ruleId)) return true;
    }
  }
  return false;
}

/**
 * Extracts key-value pairs from JS/TS/Python/Go label objects, keyword args, or DogStatsD tag arrays.
 */
function extractLabelEntries(argText) {
  const entries = [];
  const trimmed = argText.trim();

  // Case 1: Object literal { key: value, 'key2': val2, shorthand }
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const inner = trimmed.slice(1, -1);
    for (const item of splitTopLevel(inner)) {
      if (!item) continue;
      if (item.startsWith('...')) {
        entries.push({ kind: 'spread', key: item, value: item });
        continue;
      }
      const colonIdx = findTopLevelColon(item);
      if (colonIdx !== -1) {
        const rawKey = item.slice(0, colonIdx).trim();
        const rawVal = item.slice(colonIdx + 1).trim();
        entries.push({ kind: 'kv', key: rawKey.replace(/^['"`]|['"`]$/g, ''), value: rawVal });
      } else if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(item)) {
        // JS shorthand { userId, method }
        entries.push({ kind: 'kv', key: item, value: item });
      }
    }
    return entries;
  }

  // Case 2: Array of strings/tags: ['user_id', 'route'] or [`user_id:${uid}`, 'env:prod']
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1);
    for (const item of splitTopLevel(inner)) {
      if (!item) continue;
      // Template literal or string "key:value" (DogStatsD / StatsD tag array)
      const tagPair = item.match(/^[`'"]([A-Za-z0-9_.-]+)\s*:\s*([\s\S]*)[`'"]$/);
      if (tagPair) {
        entries.push({ kind: 'tag', key: tagPair[1], value: tagPair[2] });
        continue;
      }
      // String concat 'user_id:' + user.id
      const concatPair = item.match(/^['"]([A-Za-z0-9_.-]+):['"]\s*\+\s*(.+)$/);
      if (concatPair) {
        entries.push({ kind: 'tag', key: concatPair[1], value: concatPair[2] });
        continue;
      }
      // Python f-string f"user_id:{user_id}"
      const fstrPair = item.match(/^f['"]([A-Za-z0-9_.-]+)\s*:\s*([\s\S]*)['"]$/);
      if (fstrPair) {
        entries.push({ kind: 'tag', key: fstrPair[1], value: fstrPair[2] });
        continue;
      }
      // Plain string label name in labelNames: ['user_id', 'route']
      const plainStr = item.match(/^['"]([A-Za-z0-9_.-]+)['"]$/);
      if (plainStr) {
        entries.push({ kind: 'labelName', key: plainStr[1], value: '' });
        continue;
      }
      entries.push({ kind: 'valueOnly', key: '', value: item });
    }
    return entries;
  }

  // Case 3: Python keyword args or Go prometheus.Labels{...} or attribute.String("k", v)
  const kwMatch = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$/);
  if (kwMatch) {
    entries.push({ kind: 'kv', key: kwMatch[1], value: kwMatch[2] });
    return entries;
  }

  const goAttrMatch = trimmed.match(/(?:attribute|label)\.(?:String|Int|Int64|Float64|Bool|KeyValue)\s*\(\s*['"]([^'"]+)['"]\s*,\s*([\s\S]+)\)$/);
  if (goAttrMatch) {
    entries.push({ kind: 'kv', key: goAttrMatch[1], value: goAttrMatch[2] });
    return entries;
  }

  // Go map literal prometheus.Labels{"user_id": uid}
  const goMapMatch = trimmed.match(/(?:prometheus\.Labels|map\[string\]string)\s*(\{[\s\S]*\})$/);
  if (goMapMatch) {
    return extractLabelEntries(goMapMatch[1]);
  }

  // CloudWatch Dimensions: [{ Name: 'UserId', Value: userId }]
  return entries;
}

function findTopLevelColon(str) {
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (c === '"' || c === "'" || c === '`') {
      const q = c;
      i += 1;
      while (i < str.length) {
        if (str[i] === '\\') { i += 2; continue; }
        if (str[i] === q) break;
        i += 1;
      }
      continue;
    }
    if (c === '(') paren += 1;
    else if (c === ')') paren -= 1;
    else if (c === '[') bracket += 1;
    else if (c === ']') bracket -= 1;
    else if (c === '{') brace += 1;
    else if (c === '}') brace -= 1;
    else if (c === ':' && paren === 0 && bracket === 0 && brace === 0) return i;
  }
  return -1;
}

/**
 * Tracks metric variable identifiers declared in the file (e.g., const reqCounter = meter.createCounter(...))
 */
function findMetricVariables(cleanCode) {
  const vars = new Set([
    'statsd', 'dogstatsd', 'ddStatsd', 'metrics', 'metricsLogger', 'metricLogger',
    'counter', 'histogram', 'gauge', 'summary', 'meter',
  ]);
  const declRe =
    /(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:new\s+(?:[A-Za-z_$][\w$]*\.)?(?:Counter|Histogram|Gauge|Summary|StatsD|DogStatsD)|[A-Za-z_$][\w$.]*\.(?:createCounter|createHistogram|createUpDownCounter|createObservableGauge|createObservableCounter|NewCounterVec|NewHistogramVec|NewGaugeVec|NewSummaryVec)|createMetricsLogger)\s*\(/g;
  let m;
  while ((m = declRe.exec(cleanCode)) !== null) {
    vars.add(m[1]);
  }
  // Python assignment: req_counter = Counter(...)
  const pyDeclRe =
    /^[\t ]*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:Counter|Histogram|Gauge|Summary|meter\.create_counter|meter\.create_histogram|meter\.create_up_down_counter|DogStatsd|StatsD)\s*\(/gm;
  while ((m = pyDeclRe.exec(cleanCode)) !== null) {
    vars.add(m[1]);
  }
  // Go short var decl: reqCounter := promauto.NewCounterVec(...) or meter.Int64Counter(...)
  const goDeclRe =
    /\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:,\s*_\s*)?:=\s*(?:promauto\.New(?:Counter|Histogram|Gauge|Summary)Vec?|prometheus\.New(?:Counter|Histogram|Gauge|Summary)Vec?|meter\.(?:Int64|Float64)(?:Counter|Histogram|UpDownCounter|Gauge))\s*\(/g;
  while ((m = goDeclRe.exec(cleanCode)) !== null) {
    vars.add(m[1]);
  }
  // Go var decl: var reqCounter = promauto.NewCounterVec(...)
  const goVarDeclRe =
    /\bvar\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:promauto|prometheus)\.New(?:Counter|Histogram|Gauge|Summary)(?:Vec)?\s*\(/g;
  while ((m = goVarDeclRe.exec(cleanCode)) !== null) {
    vars.add(m[1]);
  }
  return vars;
}

/**
 * Extracts explicit bucket count from a Prometheus/OTel Histogram constructor config block.
 */
function extractBucketCountFromText(text) {
  // JS/TS: buckets: [...] or Go: Buckets: []float64{...} or Python: buckets=[...] / buckets=(...)
  const propIdx = text.search(/\b[Bb]uckets\s*[:=]\s*/);
  if (propIdx !== -1) {
    const sepIdx = text.slice(propIdx).search(/[:=]/);
    const afterSep = text.slice(propIdx + sepIdx + 1).trim();
    if (afterSep.startsWith('[')) {
      const bBlk = extractBalanced(afterSep, 0, '[', ']');
      if (bBlk) {
        const items = splitTopLevel(bBlk.text.slice(1, -1));
        if (items.length > 0) return items.length;
      }
    } else if (afterSep.startsWith('(')) {
      const bBlk = extractBalanced(afterSep, 0, '(', ')');
      if (bBlk) {
        const items = splitTopLevel(bBlk.text.slice(1, -1));
        if (items.length > 0) return items.length;
      }
    } else {
      const goFloatSlice = afterSep.match(/^\[\]float(?:64|32)\s*\{/);
      if (goFloatSlice) {
        const braceIdx = afterSep.indexOf('{');
        const bBlk = extractBalanced(afterSep, braceIdx, '{', '}');
        if (bBlk) {
          const items = splitTopLevel(bBlk.text.slice(1, -1));
          if (items.length > 0) return items.length;
        }
      }
      const genBuckets = afterSep.match(/(?:linearBuckets|exponentialBuckets|LinearBuckets|ExponentialBuckets)\s*\([^,]+,[^,]+,\s*(\d+)\s*\)/);
      if (genBuckets) return Number(genBuckets[1]);
    }
  }
  return null;
}

/**
 * Tracks declared Prometheus Histogram variables (with bucket counts) and Summary variables.
 */
function findPrometheusHistogramsAndSummaries(cleanCode) {
  const histograms = new Map();
  const summaries = new Set();

  const patterns = [
    /(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+(?:[A-Za-z_$][\w$]*\.)?(Histogram|Summary)\s*\(/g,
    /^[\t ]*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:prometheus_client\.)?(Histogram|Summary)\s*\(/gm,
    /\b(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*(?:promauto|prometheus)\.New(Histogram|Summary)(?:Vec)?\s*\(/g,
  ];

  for (const re of patterns) {
    let m;
    while ((m = re.exec(cleanCode)) !== null) {
      const varName = m[1];
      const kind = m[2];
      if (kind === 'Summary') {
        summaries.add(varName);
        continue;
      }
      const openIdx = cleanCode.indexOf('(', m.index);
      const blk = extractBalanced(cleanCode, openIdx, '(', ')');
      const parsedBuckets = blk ? extractBucketCountFromText(blk.text) : null;
      histograms.set(varName, {
        isHistogram: true,
        bucketCount: parsedBuckets ?? DEFAULT_PROMETHEUS_HISTOGRAM_BUCKETS,
        explicitBuckets: parsedBuckets !== null,
      });
    }
  }

  return { histograms, summaries };
}

/**
 * Checks whether an index in cleanCode sits inside an HTTP route handler or a loop block.
 */
function isInsideHandlerOrLoop(cleanCode, idx) {
  const prefix = cleanCode.slice(Math.max(0, idx - 600), idx);
  const handlerRe =
    /(?:app|router|fastify|server|hono)\.(?:get|post|put|patch|delete|all|use)\s*\([^\{]{0,180}(?:=>|function\s*\([^)]*\))\s*\{|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|handler)\s*\([^)]*\)\s*\{|@(?:app|router)\.(?:get|post|put|delete|route)\s*\([\s\S]{0,160}def\s+|http\.HandleFunc\s*\(|func\s+[A-Za-z0-9_]+\s*\([^)]*http\.ResponseWriter/;
  const loopRe = /\b(?:for|while)\s*\([^\{]{0,120}\)\s*\{|\.(?:forEach|map)\s*\([^\{]{0,120}(?:=>|function\s*\([^)]*\))\s*\{|\bfor\s+[A-Za-z0-9_,\s]+\s+in\s+[^\n:]+:/;

  const checkOpenBlock = (re) => {
    const matches = [...prefix.matchAll(new RegExp(re.source, 'g'))];
    if (matches.length === 0) return false;
    const last = matches[matches.length - 1];
    const tail = prefix.slice(last.index);
    // Rough brace balance: if more { than }, we are still inside that block
    const opens = (tail.match(/\{/g) || []).length;
    const closes = (tail.match(/\}/g) || []).length;
    if (opens > 0) return opens > closes;
    // Python indentation check: if no blank-line de-indent, assume inside
    return /def\s+|for\s+/.test(last[0]) && !/\n[^\s]/.test(tail.slice(last[0].length));
  };

  return checkOpenBlock(handlerRe) || checkOpenBlock(loopRe);
}

/**
 * Analyzes a single source file and returns raw findings.
 */
export function scanSourceText(source, relFile, options = {}) {
  const language = detectLanguage(relFile);
  if (language === 'unknown') return { findings: [], sdks: [], scanned: false };

  const cleanCode = stripCommentsPreserveLines(source, language);
  const sdks = detectFileSdks(cleanCode);
  if (sdks.length === 0) {
    return { findings: [], sdks: [], scanned: false };
  }

  const rawLines = source.split(/\r?\n/);
  const policy = options.policy || null;
  const allowLabels = policy?.allowLabels || new Set();
  const blockLabels = policy?.blockLabels || new Set();
  const disableRules = policy?.disableRules || new Set();

  const findings = [];
  const seen = new Set();

  const emit = (ruleId, charIndex, sdkHint, evidence, detail, meta = {}) => {
    if (disableRules.has(ruleId)) return;
    const rule = RULES[ruleId];
    if (!rule) return;
    const { line, column } = indexToLineCol(cleanCode, charIndex);
    if (isLineSuppressed(rawLines, line, ruleId)) return;

    const dedupeKey = `${line}:${ruleId}:${String(evidence).toLowerCase()}`;
    if (seen.has(dedupeKey)) return;
    seen.add(dedupeKey);

    const resolvedSdk = primarySdkFor(sdks, sdkHint);
    const snippet = getLineSnippet(rawLines, line);
    const fingerprint = fingerprintFinding(relFile, ruleId, evidence, snippet);
    const boundedSubstitute = getBoundedSubstituteHint({
      ruleId,
      labelKey: meta.labelKey || '',
      evidence,
      valueExpr: meta.valueExpr || '',
      sdk: resolvedSdk,
    });
    const finding = {
      ruleId,
      ruleName: rule.name,
      severity: rule.severity,
      category: rule.category,
      cwe: rule.cwe,
      title: rule.title,
      message: detail || rule.description,
      remediation: boundedSubstitute ? boundedSubstitute.summary : rule.remediation,
      boundedSubstitute,
      docsUrl: rule.docsUrl,
      sdk: resolvedSdk,
      file: toPosixPath(relFile),
      line,
      column,
      evidence: String(evidence),
      snippet,
      fingerprint,
      meta,
    };
    if (meta.labelKey) {
      finding.labelKey = String(meta.labelKey);
    } else if (boundedSubstitute?.detectedLabel) {
      finding.labelKey = boundedSubstitute.detectedLabel;
    }
    findings.push(finding);
  };

  const inspectLabelEntry = (entry, charIndex, sdkHint, isCloudWatch = false, extraMeta = null) => {
    const normKey = normalizeKey(entry.key);
    const rawKey = String(entry.key || '').replace(/^['"`]|['"`]$/g, '').trim();
    const val = String(entry.value || '');
    const baseMeta = {
      ...(extraMeta || {}),
      ...(rawKey && !/^arg\d+$/i.test(rawKey) ? { labelKey: rawKey } : {}),
      ...(val ? { valueExpr: val.slice(0, 80) } : {}),
    };

    // MG005: Spread dynamic object
    if (entry.kind === 'spread' || SPREAD_OBJECT_RE.test(val)) {
      emit(
        'MG005',
        charIndex,
        sdkHint,
        entry.key || val.slice(0, 40),
        `Unvalidated object spread (${entry.key || val.slice(0, 40)}) passed directly into metric labels.`,
        baseMeta,
      );
      return;
    }

    // Check value expressions first (high precision)
    if (RAW_URL_EXPR_RE.test(val)) {
      emit(
        'MG002',
        charIndex,
        sdkHint,
        `${entry.key || 'url'}=${val.slice(0, 45)}`,
        `Raw un-normalized URL expression (${val.slice(0, 45)}) passed into metric label "${entry.key || 'url'}".`,
        { ...baseMeta, labelKey: baseMeta.labelKey || 'url' },
      );
      return;
    }

    if (ERROR_MSG_EXPR_RE.test(val)) {
      emit(
        'MG004',
        charIndex,
        sdkHint,
        `${entry.key || 'error'}=${val.slice(0, 45)}`,
        `Unbounded exception message (${val.slice(0, 45)}) passed into metric label "${entry.key || 'error'}".`,
        { ...baseMeta, labelKey: baseMeta.labelKey || 'error' },
      );
      return;
    }

    if (TIMESTAMP_EXPR_RE.test(val) || (normKey && TIMESTAMP_KEYS.has(normKey) && !allowLabels.has(normKey))) {
      emit(
        'MG013',
        charIndex,
        sdkHint,
        entry.key || val.slice(0, 40),
        `Timestamp value (${entry.key || val.slice(0, 40)}) attached as metric label — creates a new series every tick.`,
        { ...baseMeta, labelKey: baseMeta.labelKey || 'timestamp' },
      );
      return;
    }

    if (UNTRUSTED_INPUT_EXPR_RE.test(val)) {
      emit(
        'MG012',
        charIndex,
        sdkHint,
        `${entry.key || 'input'}=${val.slice(0, 45)}`,
        `Untrusted client input (${val.slice(0, 45)}) passed directly into metric label "${entry.key || 'input'}" (Cardinality DoS risk).`,
        { ...baseMeta, labelKey: baseMeta.labelKey || (/user-agent/i.test(val) ? 'user_agent' : /ip|remote/i.test(val) ? 'ip' : 'input') },
      );
      return;
    }

    // Check PII keys (MG015) before generic IDs
    if (normKey && PII_KEYS.has(normKey) && !allowLabels.has(normKey)) {
      emit(
        'MG015',
        charIndex,
        sdkHint,
        entry.key,
        `PII / sensitive field "${entry.key}" passed as metric label — immutable TSDB GDPR hazard + cardinality explosion.`,
        baseMeta,
      );
      return;
    }

    // Check High-Cardinality IDs or Org-blocked custom labels
    if (normKey && !allowLabels.has(normKey) && (HIGH_CARDINALITY_KEYS.has(normKey) || blockLabels.has(normKey))) {
      if (isCloudWatch) {
        emit(
          'MG011',
          charIndex,
          'cloudwatch',
          entry.key,
          `AWS CloudWatch dimension "${entry.key}" is unbounded ($0.30/custom metric/month). Move to EMF setProperty() instead.`,
          baseMeta,
        );
      } else {
        emit(
          'MG001',
          charIndex,
          sdkHint,
          entry.key,
          `Unbounded high-cardinality identifier "${entry.key}" used as metric label.`,
          baseMeta,
        );
      }
      return;
    }

    // Value contains obvious high-cardinality variable name even if key is generic (e.g. { actor: user.id } or { target: req.userId })
    const valHighCard = val.match(/\b(userId|user_id|customerId|customer_id|requestId|request_id|orderId|order_id|sessionId|session_id|traceId|trace_id|email|uuid|clientIp|remoteAddr)\b/);
    if (valHighCard && !allowLabels.has(normKey)) {
      const ruleId = /email/i.test(valHighCard[1]) ? 'MG015' : (isCloudWatch ? 'MG011' : 'MG001');
      emit(
        ruleId,
        charIndex,
        isCloudWatch ? 'cloudwatch' : sdkHint,
        `${entry.key || 'label'}:${valHighCard[1]}`,
        `High-cardinality value "${valHighCard[1]}" assigned to metric label "${entry.key || 'label'}".`,
        { ...baseMeta, labelKey: baseMeta.labelKey || valHighCard[1] },
      );
    }
  };

  const inspectLabelContainer = (argText, charIndex, sdkHint, isCloudWatch = false, extraMeta = null) => {
    const entries = extractLabelEntries(argText);
    // MG008: >= 6 dimensions
    const keyCount = entries.filter((e) => e.kind === 'kv' || e.kind === 'labelName' || e.kind === 'tag').length;
    if (keyCount >= 6) {
      emit(
        'MG008',
        charIndex,
        sdkHint,
        `${keyCount} dimensions`,
        `Metric attaches ${keyCount} label dimensions (>= 6) — Cartesian product can multiply series exponentially.`,
        { ...(extraMeta || {}), labelCount: keyCount },
      );
    }
    for (const entry of entries) {
      inspectLabelEntry(entry, charIndex, sdkHint, isCloudWatch, extraMeta);
    }
  };

  // -------------------------------------------------------------------------
  // PASS 1: Prometheus / OTel Instrument Constructors & Configs
  // -------------------------------------------------------------------------
  const { histograms: histogramVars, summaries: summaryVars } = findPrometheusHistogramsAndSummaries(cleanCode);
  const promCtorRe = /\b(?:new\s+(?:[A-Za-z_$][\w$]*\.)?(Counter|Histogram|Gauge|Summary)|(?:promauto|prometheus)\.New(Counter|Histogram|Gauge|Summary)(?:Vec)?|(?<![.\w])(Counter|Histogram|Gauge|Summary))\s*\(/g;
  let m;
  while ((m = promCtorRe.exec(cleanCode)) !== null) {
    const kind = m[1] || m[2] || m[3];
    const openIdx = cleanCode.indexOf('(', m.index);
    const blk = extractBalanced(cleanCode, openIdx, '(', ')');
    if (!blk) continue;
    const argsStr = blk.text.slice(1, -1);
    const args = splitTopLevel(argsStr);
    const parsedHistBuckets = kind === 'Histogram' ? extractBucketCountFromText(blk.text) : null;
    const histMeta = kind === 'Histogram'
      ? {
          isHistogram: true,
          bucketCount: parsedHistBuckets ?? DEFAULT_PROMETHEUS_HISTOGRAM_BUCKETS,
          explicitBuckets: parsedHistBuckets !== null,
        }
      : null;

    // MG006: Instantiated inside request handler or loop
    if (isInsideHandlerOrLoop(cleanCode, m.index)) {
      emit(
        'MG006',
        m.index,
        'prometheus',
        `new ${kind}()`,
        `Prometheus ${kind} instantiated inside an HTTP handler or loop — causes memory leaks or duplicate-metric crashes.`,
      );
    }

    // JS/TS prom-client object config: new Counter({ name: '...', labelNames: [...], buckets: [...] })
    if (args[0] && args[0].startsWith('{')) {
      const cfg = args[0];
      const cfgStart = cleanCode.indexOf(cfg, openIdx);
      const cfgBase = cfgStart !== -1 ? cfgStart : openIdx;
      // Check dynamic metric name (MG003)
      const nameProp = cfg.match(/\bname\s*:\s*([^,}\n]+)/);
      if (nameProp) {
        const nameExpr = nameProp[1].trim();
        if (/`[^`]*\$\{/.test(nameExpr) || /\+/.test(nameExpr) || !/^['"`][A-Za-z0-9_:.-]+['"`]$/.test(nameExpr)) {
          if (!/^['"]/.test(nameExpr) || /\+/.test(nameExpr) || /\$\{/.test(nameExpr)) {
            emit(
              'MG003',
              m.index,
              'prometheus',
              nameExpr.slice(0, 50),
              `Dynamic expression (${nameExpr.slice(0, 50)}) used as Prometheus metric name.`,
            );
          }
        } else {
          // MG016: Prometheus naming convention
          const cleanName = nameExpr.replace(/^['"`]|['"`]$/g, '');
          if (/[A-Z-]/.test(cleanName) || (kind === 'Counter' && !cleanName.endsWith('_total'))) {
            emit(
              'MG016',
              m.index,
              'prometheus',
              cleanName,
              `Prometheus ${kind} name "${cleanName}" should use lowercase snake_case${kind === 'Counter' ? ' ending in _total' : ''}.`,
            );
          }
        }
      }

      // Check labelNames: [...]
      const lnIdx = cfg.search(/\blabelNames\s*:\s*\[/);
      if (lnIdx !== -1) {
        const arrStart = cfg.indexOf('[', lnIdx);
        const arrBlk = extractBalanced(cfg, arrStart, '[', ']');
        if (arrBlk) {
          inspectLabelContainer(arrBlk.text, cfgBase + lnIdx, 'prometheus', false, histMeta);
        }
      }

      // Check buckets: [...] (MG009)
      const bIdx = cfg.search(/\bbuckets\s*:\s*/);
      if (bIdx !== -1) {
        const afterColon = cfg.slice(cfg.indexOf(':', bIdx) + 1).trim();
        if (afterColon.startsWith('[')) {
          const bBlk = extractBalanced(afterColon, 0, '[', ']');
          if (bBlk) {
            const count = splitTopLevel(bBlk.text.slice(1, -1)).length;
            if (count > 20) {
              emit(
                'MG009',
                cfgBase + bIdx,
                'prometheus',
                `${count} buckets`,
                `Histogram defines ${count} explicit buckets (> 20) — classic Prometheus Histograms emit ${count + 2} series per label combo (${count} _bucket + _sum + _count).`,
                { isHistogram: true, bucketCount: count, explicitBuckets: true },
              );
            }
          }
        } else {
          const genBuckets = afterColon.match(/(?:linearBuckets|exponentialBuckets)\s*\([^,]+,[^,]+,\s*(\d+)\s*\)/);
          if (genBuckets && Number(genBuckets[1]) > 20) {
            const count = Number(genBuckets[1]);
            emit(
              'MG009',
              cfgBase + bIdx,
              'prometheus',
              `${count} buckets`,
              `Histogram generates ${count} buckets (> 20) — classic Prometheus Histograms emit ${count + 2} series per label combo (${count} _bucket + _sum + _count).`,
              { isHistogram: true, bucketCount: count, explicitBuckets: true },
            );
          }
        }
      }
    }

    // Python prometheus_client: Counter('name', 'doc', ['user_id', ...], buckets=[...])
    if (language === 'python' && args.length >= 2) {
      if (/^f['"]/.test(args[0]) || /\+/.test(args[0]) || /\.format\s*\(/.test(args[0])) {
        emit('MG003', m.index, 'prometheus', args[0].slice(0, 50), `Dynamic metric name (${args[0].slice(0, 50)}) in Python Prometheus ${kind}.`);
      }
      for (const a of args.slice(2)) {
        const bucketsArg = a.match(/^buckets\s*=\s*(\[[\s\S]*\]|\([\s\S]*\))$/i);
        if (bucketsArg) {
          const bCount = splitTopLevel(bucketsArg[1].slice(1, -1)).length;
          if (bCount > 20) {
            emit(
              'MG009',
              m.index,
              'prometheus',
              `${bCount} buckets`,
              `Python Histogram defines ${bCount} buckets (> 20) — emits ${bCount + 2} series per label combo (${bCount} _bucket + _sum + _count).`,
              { isHistogram: true, bucketCount: bCount, explicitBuckets: true },
            );
          }
          continue;
        }
        const cleanArg = a.replace(/^(?:labelnames|labels)\s*=\s*/i, '');
        if (cleanArg.startsWith('[')) {
          inspectLabelContainer(cleanArg, m.index, 'prometheus', false, histMeta);
        }
      }
    }

    // Go prometheus.NewCounterVec / NewHistogramVec(Opts{...}, []string{"user_id", ...})
    if (language === 'go' && args.length >= 1) {
      if (kind === 'Histogram' && parsedHistBuckets && parsedHistBuckets > 20) {
        emit(
          'MG009',
          m.index,
          'prometheus',
          `${parsedHistBuckets} buckets`,
          `Go Histogram defines ${parsedHistBuckets} buckets (> 20) — emits ${parsedHistBuckets + 2} series per label combo (${parsedHistBuckets} _bucket + _sum + _count).`,
          { isHistogram: true, bucketCount: parsedHistBuckets, explicitBuckets: true },
        );
      }
      if (args.length >= 2) {
        const sliceMatch = args[1].match(/\[\]string\s*\{([\s\S]*)\}/);
        if (sliceMatch) {
          const fakeArr = `[${sliceMatch[1]}]`;
          inspectLabelContainer(fakeArr, m.index, 'prometheus', false, histMeta);
        }
      }
    }
  }

  // -------------------------------------------------------------------------
  // PASS 2: OpenTelemetry Instrument Creation & MeterProvider Config
  // -------------------------------------------------------------------------
  const otelCreateRe = /\b(?:meter|getMeter\([^)]*\))\.(?:createCounter|createHistogram|createUpDownCounter|createObservableGauge|createObservableCounter|create_counter|create_histogram|create_up_down_counter|Int64Counter|Float64Histogram|Int64UpDownCounter)\s*\(/g;
  while ((m = otelCreateRe.exec(cleanCode)) !== null) {
    const openIdx = cleanCode.indexOf('(', m.index);
    const blk = extractBalanced(cleanCode, openIdx, '(', ')');
    if (!blk) continue;
    const args = splitTopLevel(blk.text.slice(1, -1));
    if (isInsideHandlerOrLoop(cleanCode, m.index)) {
      emit(
        'MG006',
        m.index,
        'opentelemetry',
        m[0].slice(0, 40),
        'OpenTelemetry metric instrument created inside a request handler or loop — instantiate once at module scope.',
      );
    }
    if (args[0] && (/`[^`]*\$\{/.test(args[0]) || /^f['"]/.test(args[0]) || /\+/.test(args[0]) || /fmt\.Sprintf/.test(args[0]))) {
      emit(
        'MG003',
        m.index,
        'opentelemetry',
        args[0].slice(0, 50),
        `Dynamic expression (${args[0].slice(0, 50)}) used as OpenTelemetry metric name.`,
      );
    }
    // Check explicitBucketBoundaries > 20 in advice
    const adviceBuckets = blk.text.match(/explicitBucketBoundaries\s*:\s*\[([^\]]+)\]/);
    if (adviceBuckets) {
      const cnt = splitTopLevel(adviceBuckets[1]).length;
      if (cnt > 20) {
        emit('MG009', m.index, 'opentelemetry', `${cnt} buckets`, `OTel Histogram explicitBucketBoundaries defines ${cnt} buckets (> 20).`, { bucketCount: cnt });
      }
    }
  }

  // MG010: new MeterProvider(...) without views / cardinalityLimit
  const mpRe = /\bnew\s+MeterProvider\s*\(/g;
  while ((m = mpRe.exec(cleanCode)) !== null) {
    const openIdx = cleanCode.indexOf('(', m.index);
    const blk = extractBalanced(cleanCode, openIdx, '(', ')');
    if (!blk) continue;
    if (!/\b(?:views|cardinalityLimit)\b/.test(blk.text)) {
      emit(
        'MG010',
        m.index,
        'opentelemetry',
        'new MeterProvider(...)',
        'OpenTelemetry MeterProvider has no views or cardinalityLimit configured — silent otel.metric.overflow risk above 2,000 series.',
      );
    }
  }

  // MG014: express-prom-bundle includePath: true without normalizePath
  const epbRe = /\b(?:promBundle|expressPromBundle)\s*\(/g;
  while ((m = epbRe.exec(cleanCode)) !== null) {
    const openIdx = cleanCode.indexOf('(', m.index);
    const blk = extractBalanced(cleanCode, openIdx, '(', ')');
    if (!blk) continue;
    if (/includePath\s*:\s*true/.test(blk.text) && !/\bnormalizePath\b/.test(blk.text)) {
      emit(
        'MG014',
        m.index,
        'prometheus',
        'express-prom-bundle(includePath: true)',
        'express-prom-bundle enables includePath: true without normalizePath — raw URLs with IDs will explode Prometheus cardinality.',
      );
    }
  }

  // -------------------------------------------------------------------------
  // PASS 3: Metric Recording Calls (Prometheus, OTel, Datadog, Sentry)
  // -------------------------------------------------------------------------
  const metricVars = findMetricVariables(cleanCode);
  const callRe = /\b([A-Za-z_$][A-Za-z0-9_$.]*)\.(inc|dec|set|observe|labels|startTimer|add|record|increment|decrement|gauge|histogram|distribution|timing|count|WithLabelValues|With)\s*\(/g;
  while ((m = callRe.exec(cleanCode)) !== null) {
    const fullTarget = m[1];
    const method = m[2];
    const rootVar = fullTarget.split('.')[0];
    const isSentryMetrics = /^Sentry\.metrics$/i.test(fullTarget);
    const isDogStatsd = /statsd|dogstatsd|dd\.metrics|ddMetrics|metricsClient/i.test(fullTarget);
    const isKnownVar = metricVars.has(rootVar) || /counter|histogram|gauge|summary|metric|latency|duration|requests|errors|meter/i.test(fullTarget);

    // Avoid false positives on Array.add / Set.add / Map.set / Element.set unless target is clearly a metric object!
    if (!isSentryMetrics && !isDogStatsd && !isKnownVar) continue;

    const openIdx = cleanCode.indexOf('(', m.index);
    const blk = extractBalanced(cleanCode, openIdx, '(', ')');
    if (!blk) continue;
    const args = splitTopLevel(blk.text.slice(1, -1));
    if (args.length === 0) continue;

    const sdkHint = isSentryMetrics
      ? 'sentry'
      : isDogStatsd
        ? 'datadog'
        : ['add', 'record'].includes(method)
          ? 'opentelemetry'
          : 'prometheus';

    const callHistMeta = histogramVars.has(rootVar)
      ? histogramVars.get(rootVar)
      : (sdkHint === 'prometheus' && (method === 'observe' || method === 'startTimer') && !summaryVars.has(rootVar)
        ? { isHistogram: true, bucketCount: DEFAULT_PROMETHEUS_HISTOGRAM_BUCKETS, explicitBuckets: false }
        : null);

    // MG007: Datadog DogStatsD .histogram(...) 5x-6x multiplier
    if (isDogStatsd && method === 'histogram') {
      emit(
        'MG007',
        m.index,
        'datadog',
        `${fullTarget}.histogram(...)`,
        `Datadog DogStatsD .histogram() creates 5-6 billable sub-metrics per host/tag set. Use .distribution() instead.`,
      );
    }

    // MG003: Dynamic metric name in DogStatsD / Sentry calls (first argument is metric name)
    if (isDogStatsd || isSentryMetrics) {
      const nameArg = args[0];
      if (/`[^`]*\$\{/.test(nameArg) || /^f['"]/.test(nameArg) || /\+/.test(nameArg) || /fmt\.Sprintf/.test(nameArg)) {
        emit(
          'MG003',
          m.index,
          sdkHint,
          nameArg.slice(0, 50),
          `Dynamic expression (${nameArg.slice(0, 50)}) used as metric name in ${fullTarget}.${method}().`,
        );
      }
    }

    // Inspect every label/attribute/tag argument passed to the call
    for (let ai = 0; ai < args.length; ai++) {
      const a = args[ai];
      // Skip the first argument if it's the static metric name or numeric value
      if ((isDogStatsd || isSentryMetrics) && ai === 0) continue;
      if (['add', 'record'].includes(method) && ai === 0) continue;

      // Sentry options object: { tags: { ... } }
      const sentryTags = a.match(/\btags\s*:\s*(\{[\s\S]*\}|\[[\s\S]*\])/);
      if (sentryTags) {
        inspectLabelContainer(sentryTags[1], m.index, sdkHint, false, callHistMeta);
        continue;
      }

      // Python keyword tags=[...] or attributes={...}
      const namedBag = a.match(/^(?:tags|attributes|labels)\s*=\s*(\{[\s\S]*\}|\[[\s\S]*\])$/);
      if (namedBag) {
        inspectLabelContainer(namedBag[1], m.index, sdkHint, false, callHistMeta);
        continue;
      }

      // Direct object literal or array literal or Go attribute.String(...) / prometheus.Labels{...}
      if (
        (a.startsWith('{') && a.endsWith('}')) ||
        (a.startsWith('[') && a.endsWith(']')) ||
        /^(?:attribute|label)\./.test(a) ||
        /^prometheus\.Labels\s*\{/.test(a) ||
        /^[A-Za-z_][A-Za-z0-9_]*\s*=/.test(a)
      ) {
        inspectLabelContainer(a, m.index, sdkHint, false, callHistMeta);
      } else if (method === 'labels' || method === 'WithLabelValues') {
        // Positional labels: counter.labels(req.originalUrl, user.id).inc()
        inspectLabelEntry({ kind: 'valueOnly', key: `arg${ai + 1}`, value: a }, m.index, sdkHint, false, callHistMeta);
      }
    }
  }

  // -------------------------------------------------------------------------
  // PASS 4: AWS CloudWatch EMF (putDimensions / setDimensions / Python snake_case) & PutMetricData
  // -------------------------------------------------------------------------
  const cwDimRe = /\b(?:putDimensions|setDimensions|put_dimensions|set_dimensions)\s*\(/g;
  while ((m = cwDimRe.exec(cleanCode)) !== null) {
    const openIdx = cleanCode.indexOf('(', m.index);
    const blk = extractBalanced(cleanCode, openIdx, '(', ')');
    if (!blk) continue;
    const args = splitTopLevel(blk.text.slice(1, -1));
    for (const a of args) {
      if (a.startsWith('{') && a.endsWith('}')) {
        inspectLabelContainer(a, m.index, 'cloudwatch', true);
      }
    }
  }

  // AWS SDK v3 PutMetricDataCommand / Python boto3 put_metric_data Dimensions array
  const cwSdkDimRe = /\bDimensions\s*[:=]\s*\[/g;
  while ((m = cwSdkDimRe.exec(cleanCode)) !== null) {
    const arrStart = cleanCode.indexOf('[', m.index);
    const blk = extractBalanced(cleanCode, arrStart, '[', ']');
    if (!blk) continue;
    const items = splitTopLevel(blk.text.slice(1, -1));
    if (items.length >= 6) {
      emit(
        'MG008',
        m.index,
        'cloudwatch',
        `${items.length} CloudWatch Dimensions`,
        `AWS CloudWatch MetricData defines ${items.length} Dimensions (>= 6), multiplying custom metric charges ($0.30/metric/mo).`,
        { labelCount: items.length },
      );
    }
    for (const item of items) {
      const nameM = item.match(/['"]?Name['"]?\s*:\s*['"]([^'"]+)['"]/);
      const valM = item.match(/['"]?Value['"]?\s*:\s*([^,}\n]+)/);
      if (nameM) {
        inspectLabelEntry(
          { kind: 'kv', key: nameM[1], value: valM ? valM[1].trim() : '' },
          m.index,
          'cloudwatch',
          true,
        );
      }
    }
  }

  return { findings, sdks, scanned: true };
}

/**
 * Scans a file or directory tree and returns full structured report with FinOps cost summary.
 */
export function scanPath(targetPath, options = {}) {
  const absTarget = path.resolve(targetPath);
  const policy = options.policy || null;
  const baseline = options.baseline || null;
  const ignore = [...(options.ignore || []), ...(policy?.ignore || [])];
  const scaleProfile = options.scale || policy?.scale || 'startup';
  const scaleOverrides = policy?.customScale || {};

  let files;
  let diffMeta = null;
  if (options.diff) {
    const baseRef = typeof options.diff === 'string' ? options.diff : undefined;
    const diffRes = getGitDiffFiles(absTarget, { baseRef, ignore });
    files = diffRes.files;
    diffMeta = {
      requestedRef: diffRes.requestedRef,
      resolvedRef: diffRes.resolvedRef,
      mergeBase: diffRes.mergeBase,
      changedFilesCount: diffRes.changedFilesCount,
      scannableFilesCount: diffRes.files.length,
    };
  } else {
    files = collectFiles(absTarget, { ignore });
  }
  const isSingleFile = fs.existsSync(absTarget) && fs.statSync(absTarget).isFile();

  let allFindings = [];
  let filesWithMetrics = 0;
  const detectedSdks = new Set();

  for (const absFile of files) {
    let source;
    try {
      source = fs.readFileSync(absFile, 'utf8');
    } catch {
      continue;
    }
    const relFile = isSingleFile ? path.basename(absFile) : toPosixPath(path.relative(absTarget, absFile));
    const res = scanSourceText(source, relFile, { policy });
    if (res.scanned) {
      filesWithMetrics += 1;
      for (const s of res.sdks) detectedSdks.add(s);
    }
    allFindings.push(...res.findings);
  }

  // Deterministic sort: severity desc -> file asc -> line asc -> ruleId asc
  allFindings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    if (sevDiff !== 0) return sevDiff;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  let suppressedByBaseline = 0;
  if (baseline && baseline.fingerprints && baseline.fingerprints.size > 0) {
    const active = [];
    for (const f of allFindings) {
      if (baseline.fingerprints.has(f.fingerprint)) {
        suppressedByBaseline += 1;
      } else {
        active.push(f);
      }
    }
    allFindings = active;
  }

  const summary = aggregateCostSummary(allFindings, scaleProfile, scaleOverrides);

  const report = {
    tool: 'metricguard',
    version: METRICGUARD_VERSION,
    scannedAt: new Date().toISOString(),
    target: isSingleFile ? path.basename(absTarget) : '.',
    filesInspected: files.length,
    filesWithMetricSdks: filesWithMetrics,
    detectedSdks: [...detectedSdks].sort(),
    suppressedByBaseline,
    summary,
    findings: summary.findings,
  };

  if (diffMeta) {
    report.diff = diffMeta;
  }
  if (options.guardrails) {
    report.guardrails = buildRuntimeGuardrails(summary.findings, { policy });
  }

  return report;
}
