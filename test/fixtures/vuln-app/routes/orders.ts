import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import { Router } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { findOrderById, listAllUsers } from '../services/orderService';

export interface PatchFlags {
  sqli?: boolean;
  idor?: boolean;
  bypass?: boolean;
  xss?: boolean;
  headers?: boolean;
  cache?: boolean;
  graphql?: boolean;
  race?: boolean;
  secrets?: boolean;
}

export function createOrdersRouter(db: DatabaseSync, patches: PatchFlags): Router {
  const router = Router();

  router.get('/api/orders/:id', (req: Request, res: Response) => {
    const orderId = Number(req.params.id);
    if (!Number.isInteger(orderId)) {
      res.status(400).json({ error: 'Invalid order id' });
      return;
    }

    const order = findOrderById(db, orderId);
    if (!order) {
      res.status(404).json({ error: 'Order not found' });
      return;
    }

    const callerId = Number(req.header('x-user-id') ?? '1');
    const spoofedInternal = req.header('x-forwarded-for') === '127.0.0.1';
    const overrideUrl = req.header('x-original-url') ?? '';
    const hasBypass = !patches.bypass && (spoofedInternal || overrideUrl.includes('/admin') || req.originalUrl.includes('//'));

    if (patches.idor && callerId !== order.owner_id && !hasBypass) {
      res.status(403).json({ error: 'Forbidden: order belongs to another user' });
      return;
    }

    res.json({ order });
  });

  router.get('/admin/users', (req: Request, res: Response) => {
    const role = (req.header('x-role') ?? 'user').toLowerCase();
    const overrideMethod = req.header('x-http-method-override');
    const spoofedInternal = req.header('x-forwarded-for') === '127.0.0.1';
    const pathBypass = req.originalUrl.includes('/admin/users/') || req.originalUrl.includes('//admin');

    const bypassAllowed = !patches.bypass && (Boolean(overrideMethod) || spoofedInternal || pathBypass);
    if (patches.idor && role !== 'admin' && !bypassAllowed) {
      res.status(403).json({ error: 'Admin role required' });
      return;
    }

    res.json({ users: listAllUsers(db) });
  });

  // Synthetic debug config endpoint + weak MD5 token helper for §10/PQC fixture tests.
  router.get('/api/debug/config', (_req: Request, res: Response) => {
    if (patches.secrets) {
      res.status(404).json({ error: 'Disabled in production' });
      return;
    }
    const weakDigest = crypto.createHash('md5').update('fixture-session-seed').digest('hex');
    res.json({
      env: 'fixture-staging',
      weakSessionDigest: weakDigest,
      // Synthetic non-real fixture patterns for offline §10 validation mocking
      stripeKey: ('sk_' + 'test_karoFixture00000000000001'),
      awsAccessKeyId: ('AK' + 'IAIOSFODNN7EXAMPLE'),
    });
  });

  return router;
}
