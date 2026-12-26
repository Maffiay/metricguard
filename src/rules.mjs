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
    title: 'Histogram configured with > 20 buckets',
    description:
      'Each histogram bucket generates a separate _bucket time series for every combination of metric labels. >20 buckets multiplies storage, RAM, and vendor custom-metric billing dramatically.',
    remediation:
      'Limit explicit histogram buckets to 8-15 SLO-aligned boundaries, or use native/exponential histograms.',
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
