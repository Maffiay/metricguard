import express from 'express';
import promClient from 'prom-client';
import StatsD from 'hot-shots';
import { metrics } from '@opentelemetry/api';
import { MeterProvider, View } from '@opentelemetry/sdk-metrics';
import { createMetricsLogger } from 'aws-embedded-metrics';

// Commented-out legacy bad code MUST NOT trigger false positives:
// dogstatsd.histogram('api.latency', 100, [`user_id:${userId}`, `path:${req.originalUrl}`]);
/* new promClient.Counter({ name: 'badName', labelNames: ['email', 'ssn'] }); */

const provider = new MeterProvider({
  views: [new View({ instrumentName: 'http_requests_total', attributeKeys: ['method', 'route', 'status_class'] })],
});
const meter = metrics.getMeter('checkout-service');
const otelReqCounter = meter.createCounter('checkout_requests_total');

const promDuration = new promClient.Histogram({
  name: 'checkout_request_duration_seconds',
  help: 'Bounded latency histogram',
  labelNames: ['method', 'route', 'status_class'],
  buckets: [0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
});

const dogstatsd = new StatsD({ prefix: 'checkout.' });
const app = express();

app.get('/api/v1/orders/:id', async (req: any, res: any) => {
  const routeTemplate = req.route?.path || '/unmatched';
  const statusClass = '2xx';

  otelReqCounter.add(1, { method: 'GET', route: routeTemplate, status_class: statusClass });
  promDuration.observe({ method: 'GET', route: routeTemplate, status_class: statusClass }, 0.08);
  dogstatsd.distribution('api.latency', 80, { route: routeTemplate, status_class: statusClass, env: 'prod' });

  const emf = createMetricsLogger();
  emf.setDimensions({ Service: 'checkout', Stage: 'prod' });
  emf.setProperty('userId', req.user.id); // High-cardinality IDs belong in EMF log properties, NOT Dimensions!
  emf.putMetric('ProcessedOrders', 1);
  await emf.flush();

  res.status(200).json({ ok: true, provider: Boolean(provider) });
});
