import type { Request, Response } from 'express';
import { Router } from 'express';
import type { PatchFlags } from './orders';

interface CachedResponse {
  status: number;
  contentType: string;
  body: string;
  storedAtMs: number;
}

export function createCacheRouter(patches: PatchFlags): Router {
  const router = Router();
  const sharedCache = new Map<string, CachedResponse>();

  // §9 Web Cache Deception target: /api/profile/anything.css caches authenticated response publicly
  router.use('/api/profile', (req: Request, res: Response, next) => {
    if (req.method !== 'GET') {
      next();
      return;
    }
    const fullPath = req.originalUrl.split('?')[0] ?? req.path;
    const isStaticSuffix = /\.(css|js|png|jpg|svg|ico)$/i.test(fullPath);
    const cacheKey = `${fullPath}`;

    if (!patches.cache && isStaticSuffix) {
      const hit = sharedCache.get(cacheKey);
      if (hit && Date.now() - hit.storedAtMs < 60_000) {
        res.setHeader('Cache-Control', 'public, max-age=60');
        res.setHeader('X-Cache', 'HIT');
        res.setHeader('Age', String(Math.floor((Date.now() - hit.storedAtMs) / 1000)));
        res.status(hit.status).type(hit.contentType).send(hit.body);
        return;
      }
    }

    const auth = req.header('authorization') ?? '';
    if (!auth && !patches.cache) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    if (!auth && patches.cache) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }

    const payload = JSON.stringify({
      user: 'alice',
      email: 'alice@example.test',
      apiTokenPreview: 'tok_fixture_9988',
      path: fullPath,
    });

    if (!patches.cache && isStaticSuffix) {
      sharedCache.set(cacheKey, {
        status: 200,
        contentType: 'application/json',
        body: payload,
        storedAtMs: Date.now(),
      });
      res.setHeader('Cache-Control', 'public, max-age=60');
      res.setHeader('X-Cache', 'MISS');
    } else {
      res.setHeader('Cache-Control', 'no-store, private');
      res.setHeader('X-Cache', 'BYPASS');
    }

    res.status(200).type('application/json').send(payload);
  });

  // §9 Web Cache Poisoning target: unkeyed X-Forwarded-Host reflected into cached HTML
  router.get('/api/landing', (req: Request, res: Response) => {
    const cacheBuster = String(req.query._kcb ?? 'default');
    const cacheKey = `/api/landing?_kcb=${cacheBuster}`;

    if (!patches.cache) {
      const hit = sharedCache.get(cacheKey);
      if (hit && Date.now() - hit.storedAtMs < 60_000) {
        res.setHeader('Cache-Control', 'public, max-age=60');
        res.setHeader('X-Cache', 'HIT');
        res.setHeader('Age', String(Math.max(1, Math.floor((Date.now() - hit.storedAtMs) / 1000))));
        res.status(hit.status).type(hit.contentType).send(hit.body);
        return;
      }
    }

    const rawHost = String(req.header('x-forwarded-host') ?? 'staging.example.test');
    const host = patches.cache ? 'staging.example.test' : rawHost;
    const html = `<!doctype html><html><head><link rel="canonical" href="https://${host}/landing"></head><body>Welcome to ${host}</body></html>`;

    if (!patches.cache) {
      sharedCache.set(cacheKey, {
        status: 200,
        contentType: 'text/html',
        body: html,
        storedAtMs: Date.now(),
      });
      res.setHeader('Cache-Control', 'public, max-age=60');
      res.setHeader('X-Cache', 'MISS');
    } else {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Cache', 'BYPASS');
    }
    res.status(200).type('html').send(html);
  });

  // §9 Reflection-only endpoint (no shared cache -> must classify reflection + unverifiable)
  router.get('/api/echo-header', (req: Request, res: Response) => {
    const forwardedHost = String(req.header('x-forwarded-host') ?? 'none');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Cache', 'BYPASS');
    res.status(200).json({ reflectedHost: forwardedHost });
  });

  return router;
}
