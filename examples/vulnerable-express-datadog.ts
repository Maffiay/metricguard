import express from 'express';
import StatsD from 'hot-shots';
import * as Sentry from '@sentry/node';

const app = express();
const dogstatsd = new StatsD({ prefix: 'checkout.' });

app.post('/api/v1/orders/:id', async (req: any, res: any) => {
  const userId = req.user.id;
  const userEmail = req.user.email;
  try {
    // MG007 (Datadog legacy .histogram 5x-6x multiplier) + MG001 (user_id) + MG002 (req.originalUrl)
    dogstatsd.histogram('api.latency', 142, [
      `user_id:${userId}`,
      `path:${req.originalUrl}`,
      `ua:${req.headers['user-agent']}`,
    ]);

    // MG003 (dynamic metric name) + MG015 (PII email)
    dogstatsd.increment(`orders.created.${userId}`, 1, {
      email: userEmail,
      created_at: Date.now(),
    });

    // MG005 (unvalidated object spread) + MG008 (>= 6 label dimensions)
    Sentry.metrics.increment('checkout.attempt', 1, {
      tags: {
        ...req.query,
        service: 'checkout',
        env: 'prod',
        region: 'us-east-1',
        currency: 'USD',
        tier: 'pro',
        channel: 'web',
      },
    });

    res.status(200).json({ ok: true });
  } catch (err: any) {
    // MG004 (unbounded err.message in label)
    dogstatsd.increment('checkout.failed', 1, {
      reason: err.message,
    });
    res.status(500).json({ ok: false });
  }
});
