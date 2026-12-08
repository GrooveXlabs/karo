import type { Request, Response } from 'express';
import { Router } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { searchCatalog } from '../services/catalogService';
import { redeemCoupon } from '../services/couponService';
import type { PatchFlags } from './orders';

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function createCatalogAndFeatureRouter(db: DatabaseSync, patches: PatchFlags): Router {
  const router = Router();

  router.get('/api/search', (req: Request, res: Response) => {
    const q = String(req.query.q ?? '');
    try {
      const items = searchCatalog(db, q, Boolean(patches.sqli));
      res.json({ query: q, count: items.length, items });
    } catch (err) {
      res.status(500).json({ error: patches.sqli ? 'Search failed' : String(err) });
    }
  });

  router.get('/api/greet', (req: Request, res: Response) => {
    const name = String(req.query.name ?? 'guest');
    const rendered = patches.xss ? escapeHtml(name) : name;
    res.type('html').send(`<!doctype html><html><body><h1>Hello ${rendered}</h1></body></html>`);
  });

  // §8 basic GraphQL body/auth transform target (strictly scoped per R2 / docs/deviations.md)
  router.all('/graphql', (req: Request, res: Response) => {
    const authHeader = req.header('authorization') ?? '';
    const queryText =
      req.method === 'GET'
        ? String(req.query.query ?? '')
        : typeof req.body?.query === 'string'
          ? req.body.query
          : '';

    if (patches.graphql && !authHeader.startsWith('Bearer valid-')) {
      res.status(401).json({ errors: [{ message: 'Authentication required' }] });
      return;
    }

    // Seeded bypass: GET query string or missing auth on POST succeeds when unpatched
    if (!patches.graphql && (req.method === 'GET' || !authHeader)) {
      const users = db.prepare('SELECT id, username, role FROM users').all();
      res.json({ data: { query: queryText, users } });
      return;
    }

    res.json({ data: { ok: true, query: queryText } });
  });

  // §14 seeded race bug target (strictly scoped per R2 / docs/deviations.md)
  router.post('/api/coupon/redeem', async (req: Request, res: Response) => {
    const code = String(req.body?.code ?? req.query.code ?? 'WELCOME50');
    const result = await redeemCoupon(db, code, Boolean(patches.race));
    res.status(result.ok ? 200 : 409).json(result);
  });

  return router;
}
