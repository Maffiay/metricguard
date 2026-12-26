/**
 * MetricGuard Rule Catalog (MG001–MG016)
 * Covers OpenTelemetry, Prometheus, Datadog DogStatsD/APM, AWS CloudWatch EMF, and Sentry Metrics.
 */

export const HIGH_CARDINALITY_KEYS = new Set([
  'user_id', 'userid', 'user', 'uid',
  'customer_id', 'customerid', 'cust_id',
  'account_id', 'accountid', 'acct_id',
  'tenant_id', 'tenantid', 'org_id', 'orgid', 'organization_id', 'workspace_id',
  'session_id', 'sessionid', 'sid',
  'request_id', 'requestid', 'req_id', 'reqid', 'correlation_id', 'correlationid',
  'trace_id', 'traceid', 'span_id', 'spanid',
  'order_id', 'orderid', 'transaction_id', 'transactionid', 'tx_id', 'txid',
  'payment_id', 'paymentid', 'invoice_id', 'invoiceid', 'charge_id', 'subscription_id',
  'device_id', 'deviceid', 'client_id', 'clientid', 'visitor_id', 'anonymous_id',
  'uuid', 'guid', 'id', 'entity_id', 'object_id', 'record_id', 'item_id', 'product_id',
  'ip', 'ip_address', 'ipaddress', 'client_ip', 'remote_ip', 'remote_addr', 'source_ip',
  'pod_name', 'pod_id', 'container_id', 'instance_id', 'hostname', 'node_id',
  'token', 'jwt', 'api_key', 'apikey', 'access_token', 'refresh_token',
  'hash', 'checksum', 'digest', 'etag', 'nonce', 'cursor', 'filename', 'file_path', 'filepath',
  'url', 'full_url', 'raw_url', 'request_url', 'uri', 'query_string', 'referer', 'referrer',
  'user_agent', 'useragent',
]);

export const PII_KEYS = new Set([
  'email', 'email_address', 'user_email', 'customer_email',
  'phone', 'phone_number', 'mobile', 'tel',
  'ssn', 'social_security', 'national_id', 'passport', 'tax_id',
  'credit_card', 'card_number', 'pan', 'cvv', 'iban', 'bank_account',
  'password', 'passwd', 'secret', 'authorization', 'cookie', 'set_cookie',
  'full_name', 'first_name', 'last_name', 'address', 'street_address', 'dob', 'birth_date',
]);

export const TIMESTAMP_KEYS = new Set([
  'timestamp', 'ts', 'created_at', 'createdat', 'updated_at', 'updatedat',
  'event_time', 'event_timestamp', 'epoch', 'datetime', 'iso_time',
]);

export const RULES = Object.freeze({
  MG001: {
    id: 'MG001',
    name: 'unbounded-id-label',
    severity: 'critical',
    category: 'cardinality-explosion',
    cwe: 'CWE-400',
    title: 'Unbounded identifier used as metric label/tag/attribute',
    description:
      'Attaching high-cardinality entity IDs (user_id, request_id, order_id, uuid, ip, trace_id, etc.) to metrics creates a new active time series per unique value, exploding Datadog/CloudWatch/Grafana bills or OOM-killing Prometheus.',
    remediation:
      'Remove the unbounded ID from metric labels. Move per-user/per-request identifiers to structured logs or distributed trace span attributes instead.',
    docsUrl: 'https://prometheus.io/docs/practices/naming/#labels',
  },
  MG002: {
    id: 'MG002',
    name: 'raw-url-in-metric-label',
    severity: 'critical',
    category: 'cardinality-explosion',
    cwe: 'CWE-400',
    title: 'Raw un-normalized HTTP URL/path passed as metric label',
    description:
      'Using req.url, req.originalUrl, req.path, r.URL.Path, or request.full_path as a metric label includes dynamic path IDs (/users/98231) and query strings, causing unbounded series growth and 404-scan cardinality DoS.',
    remediation:
      'Use the matched parameterized route template instead (e.g. req.route?.path -> "/users/:id", or a fixed allowlist with "unmatched" fallback).',
    docsUrl: 'https://opentelemetry.io/docs/specs/semconv/http/http-metrics/',
  },
  MG003: {
    id: 'MG003',
    name: 'dynamic-metric-name',
    severity: 'critical',
    category: 'cardinality-explosion',
    cwe: 'CWE-400',
    title: 'Dynamic string interpolation used in metric name',
    description:
      'Interpolating runtime variables (template literals, f-strings, string concatenation, fmt.Sprintf) inside metric names generates unbounded distinct metric names that cannot be aggregated or bounded by tag rules.',
    remediation:
      'Use a static constant metric name (e.g. "http_requests_total") and pass only bounded, finite enum values as separate labels.',
    docsUrl: 'https://docs.datadoghq.com/metrics/custom_metrics/',
  },
  MG004: {
    id: 'MG004',
    name: 'unbounded-error-message-label',
    severity: 'high',
    category: 'cardinality-explosion',
    cwe: 'CWE-400',
    title: 'Unbounded exception message or stack trace used as metric label',
    description:
      'Error messages (err.message, str(e), err.Error()) frequently embed dynamic IDs, SQL fragments, timeouts, or user input, multiplying metric cardinality unpredictably during incidents.',
    remediation:
      'Record only a bounded error class or code (e.g. err.code || err.name || "UNKNOWN_ERROR") on metrics, and attach err.message to logs/traces.',
    docsUrl: 'https://opentelemetry.io/docs/specs/otel/metrics/sdk/',
  },
  MG005: {
    id: 'MG005',
    name: 'spread-dynamic-object-labels',
    severity: 'high',
    category: 'cardinality-explosion',
    cwe: 'CWE-400',
    title: 'Dynamic/unvalidated object spread directly into metric labels',
    description:
      'Spreading arbitrary objects ({ ...req.query }, { ...req.params }, { ...metadata }, **kwargs) into metric labels allows uncontrolled keys and unbounded values to bypass cardinality reviews.',
    remediation:
      'Explicitly pick an allowlist of bounded enum fields (e.g. { method, status_class, tier }) before passing attributes to a metric call.',
    docsUrl: 'https://docs.datadoghq.com/metrics/custom_metrics/',
  },
  MG006: {
    id: 'MG006',
    name: 'metric-instantiated-in-handler-or-loop',
    severity: 'high',
    category: 'memory-leak',
    cwe: 'CWE-770',
    title: 'Metric instrument instantiated inside HTTP handler or loop',
    description:
      'Creating new Counter/Histogram/Gauge or meter.create*() instruments inside a request handler or loop leaks registry memory, causes duplicate-metric exceptions, or spawns unbounded instrument instances.',
    remediation:
      'Instantiate metric instruments once at module initialization / singleton startup scope and reuse the reference inside handlers.',
    docsUrl: 'https://opentelemetry.io/docs/specs/otel/metrics/api/',
  },
  MG007: {
    id: 'MG007',
    name: 'datadog-legacy-histogram-multiplier',
    severity: 'high',
    category: 'finops-cost-multiplier',
    cwe: 'CWE-400',
    title: 'Datadog DogStatsD legacy .histogram() multiplies custom metrics 5x-6x',
    description:
      'Datadog DogStatsD .histogram() computes local aggregates (.avg, .count, .median, .95percentile, .max) per host per tag set — multiplying billable custom metrics by 5x-6x compared to .distribution().',
    remediation:
      'Migrate from statsd.histogram(...) to statsd.distribution(...) for server-side global percentiles with a single billable metric family.',
    docsUrl: 'https://docs.datadoghq.com/metrics/distributions/',
  },
  MG008: {
    id: 'MG008',
    name: 'excessive-label-dimensions',
    severity: 'high',
    category: 'cartesian-explosion',
    cwe: 'CWE-400',
    title: 'Metric defines >= 6 label dimensions (Cartesian product risk)',
    description:
      'Each additional label dimension multiplies the total active series count. Even 6 modest labels with 10 values each produce 10^6 = 1,000,000 active time series.',
    remediation:
      'Keep metric label dimensions <= 4-5 bounded keys. Move high-dimensional slicing attributes to structured logs or trace spans.',
    docsUrl: 'https://prometheus.io/docs/practices/naming/#labels',
  },
  MG009: {
    id: 'MG009',
    name: 'excessive-histogram-buckets',
    severity: 'medium',
    category: 'cartesian-explosion',
    cwe: 'CWE-400',
    title: 'Histogram configured with > 20 buckets (combos x (buckets + 2) series)',
    description:
      'Each classic Prometheus Histogram emits (buckets + 2) time series per label combination: N explicit _bucket series plus mandatory _sum and _count series. Configuring >20 buckets multiplies storage, RAM, and vendor custom-metric billing dramatically.',
    remediation:
      'Limit explicit histogram buckets to 8-15 SLO-aligned boundaries (remembering the +2 _sum/_count series per label combo), or migrate to Prometheus Native / OTel Exponential Histograms.',
    docsUrl: 'https://prometheus.io/docs/practices/histograms/',
  },
  MG010: {
    id: 'MG010',
    name: 'otel-meter-provider-no-cardinality-guard',
    severity: 'medium',
    category: 'silent-overflow',
    cwe: 'CWE-770',
    title: 'OpenTelemetry MeterProvider configured without explicit views/cardinalityLimit',
    description:
      'Without explicit Views or cardinalityLimit tuning on MeterProvider, exceeding OTel default 2,000-series cap silently collapses production metrics into otel.metric.overflow=true and blinds alerts.',
    remediation:
      'Configure explicit MeterProvider views with attributeKeys allowlists and explicit cardinalityLimit thresholds.',
    docsUrl: 'https://opentelemetry.io/docs/specs/otel/metrics/sdk/#cardinality-limits',
  },
  MG011: {
    id: 'MG011',
    name: 'cloudwatch-emf-unbounded-dimension',
    severity: 'high',
    category: 'finops-cost-multiplier',
    cwe: 'CWE-400',
    title: 'AWS CloudWatch EMF / PutMetricData uses unbounded dimension ($0.30/metric/mo)',
    description:
      'AWS CloudWatch bills $0.30 per unique custom metric/dimension combination per month (first 10k) — 6x higher per series than Datadog. Putting userId/requestId/orderId into Dimensions causes rapid AWS bill spikes.',
    remediation:
      'Keep CloudWatch Dimensions strictly low-cardinality (Service, Stage, Operation) and place IDs in EMF setProperty() log fields (free to emit in logs).',
    docsUrl: 'https://aws.amazon.com/cloudwatch/pricing/',
  },
  MG012: {
    id: 'MG012',
    name: 'untrusted-client-input-metric-label',
    severity: 'high',
    category: 'cardinality-dos',
    cwe: 'CWE-400',
    title: 'Untrusted HTTP client input (headers/query/body/IP) used as metric label',
    description:
      'Allowing client-supplied headers (User-Agent, X-Forwarded-For), query parameters, request body fields, or client IPs into metric labels enables unauthenticated Cardinality DoS attacks against your observability budget.',
    remediation:
      'Map external inputs through a strict finite allowlist (e.g. known browser family or known enum) with an "other" default before labeling metrics.',
    docsUrl: 'https://prometheus.io/docs/practices/naming/#labels',
  },
  MG013: {
    id: 'MG013',
    name: 'timestamp-value-in-metric-label',
    severity: 'medium',
    category: 'cardinality-explosion',
    cwe: 'CWE-400',
    title: 'Timestamp / Date / epoch value attached as metric label',
    description:
      'Metrics are already time-indexed by your TSDB. Putting Date.now(), toISOString(), time.time(), or timestamp strings inside labels creates a permanently new series every tick.',
    remediation:
      'Remove timestamp labels from metrics — rely on the metric sample timestamp natively recorded by the TSDB.',
    docsUrl: 'https://prometheus.io/docs/practices/naming/#labels',
  },
  MG014: {
    id: 'MG014',
    name: 'express-prom-bundle-unnormalized-path',
    severity: 'medium',
    category: 'cardinality-explosion',
    cwe: 'CWE-400',
    title: 'express-prom-bundle enabled with includePath without normalizePath',
    description:
      'Enabling includePath: true in express-prom-bundle without normalizePath or parameterized route masking records raw URLs with IDs into Prometheus labels.',
    remediation:
      'Configure normalizePath regex rules or set includePath: false / use matched route templates in express-prom-bundle.',
    docsUrl: 'https://prometheus.io/docs/practices/naming/#labels',
  },
  MG015: {
    id: 'MG015',
    name: 'pii-in-metric-label',
    severity: 'medium',
    category: 'privacy-compliance',
    cwe: 'CWE-359',
    title: 'PII / sensitive field (email, phone, ssn, auth, card) leaked into metric label',
    description:
      'Metric time-series indexes in Datadog, Prometheus, and CloudWatch are immutable for retention windows and nearly impossible to selectively purge for GDPR/CCPA erasure requests, while also exploding cardinality.',
    remediation:
      'Never emit PII or credentials in metric labels. Strip PII completely from telemetry labels.',
    docsUrl: 'https://opentelemetry.io/docs/specs/otel/metrics/api/',
  },
  MG016: {
    id: 'MG016',
    name: 'prometheus-metric-naming-convention',
    severity: 'low',
    category: 'best-practice',
    cwe: 'CWE-710',
    title: 'Prometheus metric name violates snake_case / _total counter convention',
    description:
      'Prometheus counters should use lowercase snake_case ending in _total (and avoid hyphens or uppercase characters) to comply with OpenMetrics/Prometheus interoperability.',
    remediation:
      'Rename the metric to lowercase snake_case with an appropriate unit suffix (e.g. http_requests_total, request_duration_seconds).',
    docsUrl: 'https://prometheus.io/docs/practices/naming/',
  },
});

export const SEVERITY_ORDER = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
});

const UNBOUNDED_LABEL_RULES = new Set([
  'MG001', 'MG002', 'MG004', 'MG005', 'MG011', 'MG012', 'MG013', 'MG014', 'MG015',
]);

/**
 * Generates concrete, copy-paste bounded substitutes tailored to the detected offending label/expression.
 * Returns null for non-label structural rules (MG003/MG006/MG007/MG008/MG009/MG010/MG016).
 */
export function getBoundedSubstituteHint({ ruleId, labelKey = '', evidence = '', valueExpr = '', sdk = 'generic' } = {}) {
  if (!UNBOUNDED_LABEL_RULES.has(ruleId)) return null;

  const normKey = String(labelKey || '')
    .trim()
    .replace(/^['"`]|['"`]$/g, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[\s.-]+/g, '_')
    .toLowerCase();
  const combined = `${normKey} ${String(evidence || '').toLowerCase()} ${String(valueExpr || '').toLowerCase()}`;
  const displayLabel = normKey || String(evidence || 'label').split(/[=:]/)[0].trim() || 'label';

  // 1. User / customer / account / tenant / org ID -> bounded tenant/plan tier bucket
  if (/^(user_id|userid|user|uid|customer_id|customerid|cust_id|account_id|accountid|acct_id|tenant_id|tenantid|org_id|orgid|organization_id|workspace_id)$/.test(normKey) ||
      /\b(user_id|userid|customer_id|customerid|tenant_id|tenantid|account_id|org_id)\b/.test(combined)) {
    if (sdk === 'cloudwatch') {
      return {
        detectedLabel: displayLabel,
        category: 'user-or-tenant-id',
        replacementLabel: 'plan_tier',
        summary: `Replace CloudWatch dimension "${displayLabel}" with a bounded tenant/tier bucket and move the raw ID to EMF setProperty() logs.`,
        snippet: `const planTier = ['free', 'pro', 'enterprise'].includes(tenantTier) ? tenantTier : 'other'; metrics.setDimensions({ Service: 'app', PlanTier: planTier }); metrics.setProperty('${displayLabel}', rawId);`,
      };
    }
    return {
      detectedLabel: displayLabel,
      category: 'user-or-tenant-id',
      replacementLabel: 'plan_tier',
      summary: `Replace unbounded "${displayLabel}" with a bounded tenant/tier bucket (<= 5 enum values) and log raw IDs in traces/structured logs.`,
      snippet: `const planTier = ['free', 'pro', 'enterprise'].includes(user?.plan) ? user.plan : 'other'; // metric label: { plan_tier: planTier }`,
    };
  }

  // 2. URL / path / route / express-prom-bundle -> req.route?.path or \d+ segment normalization
  if (ruleId === 'MG002' || ruleId === 'MG014' ||
      /^(url|full_url|raw_url|request_url|uri|path|route|query_string|referer|referrer)$/.test(normKey) ||
      /\b(originalurl|req\.url|req\.path|r\.url\.path|full_path|requesturi)\b/.test(combined)) {
    if (ruleId === 'MG014') {
      return {
        detectedLabel: 'path',
        category: 'raw-url-path',
        replacementLabel: 'route',
        summary: 'Normalize dynamic ID/UUID path segments in express-prom-bundle via normalizePath instead of recording raw URLs.',
        snippet: `promBundle({ includeMethod: true, includePath: true, normalizePath: [['^/([a-z0-9_-]+)/[0-9a-f-]{36}', '/$1/:uuid'], ['^/([a-z0-9_-]+)/\\\\d+', '/$1/:id']] })`,
      };
    }
    return {
      detectedLabel: displayLabel,
      category: 'raw-url-path',
      replacementLabel: 'route',
      summary: `Replace raw URL/path "${displayLabel}" with matched req.route?.path or regex \\d+/UUID segment normalization (with "/unmatched" fallback).`,
      snippet: `const route = req.route?.path || String(req.path || '/unmatched').replace(/\\/[0-9a-f-]{36}\\b/gi, '/:uuid').replace(/\\/\\d+\\b/g, '/:id'); // metric label: { route }`,
    };
  }

  // 3. Error / exception message -> fixed error code enum
  if (ruleId === 'MG004' || /\b(err\.message|error\.message|e\.message|err\.stack|err\.error\(\)|str\s*\(\s*e\s*\))/.test(combined) ||
      /^(error|error_message|err_msg|reason|exception)$/.test(normKey)) {
    return {
      detectedLabel: displayLabel,
      category: 'error-message',
      replacementLabel: 'error_code',
      summary: `Replace free-form error string "${displayLabel}" with a fixed error code enum and attach err.message to structured logs/traces.`,
      snippet: `const ERROR_CODES = new Set(['TIMEOUT', 'VALIDATION', 'AUTH', 'RATE_LIMIT', 'DB_ERROR', 'UPSTREAM']); const errorCode = ERROR_CODES.has(err?.code) ? err.code : 'UNKNOWN'; // label: { error_code: errorCode }`,
    };
  }

  // 4. User-Agent -> parsed UA family allowlist
  if (/^(user_agent|useragent|ua)$/.test(normKey) || /\buser-agent\b|\buseragent\b/.test(combined)) {
    return {
      detectedLabel: displayLabel,
      category: 'user-agent',
      replacementLabel: 'ua_family',
      summary: `Replace raw User-Agent "${displayLabel}" with a parsed UA family allowlist (chrome|safari|firefox|edge|bot|other).`,
      snippet: `const rawUa = String(req.headers['user-agent'] || ''); const uaFamily = /bot|crawler|spider/i.test(rawUa) ? 'bot' : /edg\\//i.test(rawUa) ? 'edge' : /chrome/i.test(rawUa) ? 'chrome' : /firefox/i.test(rawUa) ? 'firefox' : /safari/i.test(rawUa) ? 'safari' : 'other';`,
    };
  }

  // 5. IP address / X-Forwarded-For -> drop or hash-off-metric to structured logs
  if (/^(ip|ip_address|ipaddress|client_ip|remote_ip|remote_addr|source_ip)$/.test(normKey) ||
      /\b(req\.ip|req\.ips|remote_addr|remoteaddr|x-forwarded-for|clientip)\b/.test(combined)) {
    return {
      detectedLabel: displayLabel,
      category: 'client-ip',
      replacementLabel: 'edge_region (or drop)',
      summary: `Drop raw IP "${displayLabel}" from metric labels (or keep only coarse region/ASN tier) and hash-off-metric to structured logs.`,
      snippet: `// Drop IP from metric labels; hash off-metric in structured logs: logger.info({ ip_hash: crypto.createHash('sha256').update(ip + SALT).digest('hex').slice(0, 16) });`,
    };
  }

  // 6. Email / PII -> drop completely or hash-off-metric to structured logs
  if (ruleId === 'MG015' || PII_KEYS.has(normKey) || /\bemail\b/.test(combined)) {
    return {
      detectedLabel: displayLabel,
      category: 'pii-field',
      replacementLabel: 'drop (hash-off-metric)',
      summary: `Drop PII "${displayLabel}" from immutable TSDB metric labels completely; hash-off-metric to structured logs and use coarse enums (e.g. account_type) on metrics.`,
      snippet: `// Drop "${displayLabel}" from metric labels; emit bounded { account_type: 'b2b' | 'b2c' } and hash-off-metric to structured logs.`,
    };
  }

  // 7. Timestamp -> drop (TSDB already records sample time)
  if (ruleId === 'MG013' || TIMESTAMP_KEYS.has(normKey)) {
    return {
      detectedLabel: displayLabel,
      category: 'timestamp',
      replacementLabel: 'drop (TSDB-native)',
      summary: `Drop timestamp label "${displayLabel}" — the TSDB already indexes every sample by timestamp.`,
      snippet: `// Remove "${displayLabel}" from metric labels; use a bounded Histogram for age/latency buckets instead.`,
    };
  }

  // 8. Ephemeral pod / container / instance / hostname -> stable service/workload/AZ
  if (/^(pod_name|pod_id|container_id|instance_id|hostname|node_id)$/.test(normKey)) {
    return {
      detectedLabel: displayLabel,
      category: 'ephemeral-host',
      replacementLabel: 'service / az',
      summary: `Replace churning host/pod label "${displayLabel}" with stable workload labels (service, deployment, az).`,
      snippet: `// Replace ephemeral ${displayLabel} with stable labels: { service: process.env.SERVICE_NAME || 'api', az: process.env.AVAILABILITY_ZONE || 'unknown' }`,
    };
  }

  // 9. Object spread / untrusted client input (MG005 / MG012)
  if (ruleId === 'MG005' || ruleId === 'MG012') {
    return {
      detectedLabel: displayLabel,
      category: 'untrusted-or-spread',
      replacementLabel: 'explicit allowlist',
      summary: `Never forward raw client input or object spread ("${displayLabel}") into metric labels; explicitly pick a finite allowlist with an "other" fallback.`,
      snippet: `const ALLOWED_CHANNELS = new Set(['web', 'ios', 'android']); const channel = ALLOWED_CHANNELS.has(input?.channel) ? input.channel : 'other'; // label: { channel }`,
    };
  }

  // 10. Per-request / per-order / trace / session / generic high-cardinality ID
  if (sdk === 'cloudwatch') {
    return {
      detectedLabel: displayLabel,
      category: 'entity-identifier',
      replacementLabel: 'EMF setProperty() + bounded enum',
      summary: `Drop high-cardinality CloudWatch dimension "${displayLabel}" ($0.30/metric/mo) -> move to metrics.setProperty() and keep Dimensions bounded.`,
      snippet: `metrics.setDimensions({ Service: 'app', Stage: 'prod', Operation: 'checkout' }); metrics.setProperty('${displayLabel}', rawValue);`,
    };
  }

  return {
    detectedLabel: displayLabel,
    category: 'entity-identifier',
    replacementLabel: 'bounded enum / trace span',
    summary: `Drop unbounded label "${displayLabel}" from metrics -> attach to structured logs or trace span attributes/exemplars and use a finite enum label (<= 20 values).`,
    snippet: `// Move "${displayLabel}" off metrics to trace/logs (span.setAttribute('${displayLabel}', val)); keep metric labels bounded: { operation: 'checkout', status_class: '2xx' }.`,
  };
}
