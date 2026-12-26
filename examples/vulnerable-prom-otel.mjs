import express from 'express';
import promClient from 'prom-client';
import promBundle from 'express-prom-bundle';
import { metrics } from '@opentelemetry/api';
import { MeterProvider } from '@opentelemetry/sdk-metrics';

// MG010: MeterProvider created without explicit views or cardinalityLimit
const provider = new MeterProvider({});
const meter = metrics.getMeter('billing-api');

// MG014: express-prom-bundle includePath without normalizePath
const app = express();
app.use(promBundle({ includeMethod: true, includePath: true }));

// MG016: Counter name camelCase and missing _total + MG001: request_id + MG009: >20 buckets
const httpLatency = new promClient.Histogram({
  name: 'httpLatencyMs',
  help: 'HTTP latency histogram with excessive buckets',
  labelNames: ['method', 'request_id'],
  buckets: promClient.linearBuckets(5, 5, 30),
});

const badCounter = new promClient.Counter({
  name: 'billingEvents',
  help: 'Counter missing _total suffix',
  labelNames: ['tenant_id', 'status_code'],
});

app.get('/invoices/:invoiceId', (req, res) => {
  // MG006: metric instrument created inside request handler
  const perRequestCounter = meter.createCounter('invoice_views_total');
  perRequestCounter.add(1, {
    invoice_id: req.params.invoiceId,
    route: req.url,
  });
  httpLatency.observe({ method: req.method, request_id: req.id }, 25);
  badCounter.inc({ tenant_id: req.tenantId, status_code: '200' });
  res.json({ ok: true });
});
