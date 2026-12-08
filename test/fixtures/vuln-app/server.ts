import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { createVulnFixtureApp } from './app';
import type { PatchFlags } from './routes/orders';

export interface RunningFixtureServer {
  url: string;
  port: number;
  server: Server;
  close: () => Promise<void>;
}

export async function startFixtureServer(opts: { port?: number; patches?: PatchFlags } = {}): Promise<RunningFixtureServer> {
  const fixture = createVulnFixtureApp({ patches: opts.patches });
  const port = opts.port ?? 0;

  const server = await new Promise<Server>((resolve, reject) => {
    const srv = fixture.app.listen(port, '127.0.0.1', () => resolve(srv));
    srv.on('error', reject);
  });

  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    port: addr.port,
    server,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => {
          fixture.close();
          if (err) reject(err);
          else resolve();
        });
      }),
  };
}

async function runSmokeVerification(): Promise<void> {
  const srv = await startFixtureServer({ port: 0 });
  try {
    const health = await fetch(`${srv.url}/health`);
    const sqli = await fetch(`${srv.url}/api/search?q=' OR '1'='1`);
    const sqliJson = (await sqli.json()) as { count: number };
    const idor = await fetch(`${srv.url}/api/orders/102`, { headers: { 'x-user-id': '1' } });
    const bypass = await fetch(`${srv.url}/admin/users`, { headers: { 'x-forwarded-for': '127.0.0.1' } });
    const xss = await fetch(`${srv.url}/api/greet?name=<script>alert(1)</script>`);
    const xssBody = await xss.text();
    const gql = await fetch(`${srv.url}/graphql?query={users{id}}`);
    // Cache deception: authenticated request to .css path, then unauthenticated request
    await fetch(`${srv.url}/api/profile/avatar.css`, { headers: { authorization: 'Bearer alice-tok' } });
    const deception = await fetch(`${srv.url}/api/profile/avatar.css`);
    // Cache poisoning: request 1 with X-Forwarded-Host, request 2 without it
    await fetch(`${srv.url}/api/landing?_kcb=smoke1`, { headers: { 'x-forwarded-host': 'evil.example.test' } });
    const poisoned = await fetch(`${srv.url}/api/landing?_kcb=smoke1`);
    const poisonedBody = await poisoned.text();
    // Seeded race bug (§14): two concurrent redemptions on 1-use coupon
    const [r1, r2] = await Promise.all([
      fetch(`${srv.url}/api/coupon/redeem`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: 'WELCOME50' }) }),
      fetch(`${srv.url}/api/coupon/redeem`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: 'WELCOME50' }) }),
    ]);

    const summary = {
      url: srv.url,
      healthStatus: health.status,
      sqliRowsReturned: sqliJson.count,
      idorStatus: idor.status,
      adminBypassStatus: bypass.status,
      xssReflectedRaw: xssBody.includes('<script>alert(1)</script>'),
      graphqlGetLeakStatus: gql.status,
      cacheDeceptionStatus: deception.status,
      cacheDeceptionXCache: deception.headers.get('x-cache'),
      cachePoisoned: poisonedBody.includes('evil.example.test'),
      cachePoisonXCache: poisoned.headers.get('x-cache'),
      raceConcurrentStatuses: [r1.status, r2.status],
    };
    console.log(JSON.stringify(summary, null, 2));
    if (
      health.status !== 200 ||
      sqliJson.count < 3 ||
      idor.status !== 200 ||
      bypass.status !== 200 ||
      !xssBody.includes('<script>alert(1)</script>') ||
      gql.status !== 200 ||
      deception.status !== 200 ||
      !poisonedBody.includes('evil.example.test') ||
      r1.status !== 200 ||
      r2.status !== 200
    ) {
      throw new Error('Fixture smoke verification failed to trigger one or more seeded bugs.');
    }
  } finally {
    await srv.close();
  }
}

const isMain = process.argv[1]?.replace(/\\/g, '/').endsWith('test/fixtures/vuln-app/server.ts');
if (isMain) {
  if (process.argv.includes('--smoke')) {
    runSmokeVerification().catch((err) => {
      console.error(err);
      process.exitCode = 1;
    });
  } else {
    const portArgIdx = process.argv.indexOf('--port');
    const port = portArgIdx >= 0 && process.argv[portArgIdx + 1] ? Number(process.argv[portArgIdx + 1]) : 4199;
    startFixtureServer({ port }).then((srv) => {
      console.log(`Karo §11.1/§14 vuln-app listening on ${srv.url}`);
    });
  }
}
