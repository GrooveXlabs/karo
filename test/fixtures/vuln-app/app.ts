import express, { type Express, type Request, type Response } from 'express';
import { createFixtureDb, type FixtureDb } from './db';
import { createCacheRouter } from './routes/cache';
import { createCatalogAndFeatureRouter } from './routes/catalog';
import { createOrdersRouter, type PatchFlags } from './routes/orders';

export interface VulnFixtureApp {
  app: Express;
  db: FixtureDb;
  patches: PatchFlags;
  close: () => void;
}

export function createVulnFixtureApp(opts: { dbPath?: string; patches?: PatchFlags } = {}): VulnFixtureApp {
  const patches: PatchFlags = { ...opts.patches };
  const db = createFixtureDb(opts.dbPath ?? ':memory:');
  const app = express();

  app.use(express.json({ limit: '64kb' }));

  app.use((_req: Request, res: Response, next) => {
    if (patches.headers) {
      res.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; frame-ancestors 'none'");
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    }
    next();
  });

  app.get('/health', (_req: Request, res: Response) => {
    res.json({ ok: true, fixture: 'karo-vuln-app', patches });
  });

  app.use(createOrdersRouter(db.db, patches));
  app.use(createCatalogAndFeatureRouter(db.db, patches));
  app.use(createCacheRouter(patches));

  return {
    app,
    db,
    patches,
    close: () => db.close(),
  };
}
