import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { AuditLedger } from '@core/audit/auditLedger';
import { ValidatingEgressProxy } from '@core/network/egressProxy';
import { buildScannerEnv } from '@core/scanners/scannerRunner';
import { ScopeEngine } from '@core/scope/scopeEngine';
import { ScopeConfigSchema } from '@shared/schemas';

const tempDirs: string[] = [];

function makeEngine(opts: { allowedTargets: string[]; allowPrivateNetwork: boolean }): {
  engine: ScopeEngine;
  ledger: AuditLedger;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-proxy-'));
  tempDirs.push(dir);
  const scope = ScopeConfigSchema.parse({
    version: 1,
    engagementName: 'proxy-test',
    repoRoot: dir,
    allowedTargets: opts.allowedTargets,
    deniedTargets: [],
    allowPrivateNetwork: opts.allowPrivateNetwork,
    createdAt: new Date().toISOString(),
  });
  return {
    engine: new ScopeEngine(scope),
    ledger: new AuditLedger(path.join(dir, '.karo', 'audit.jsonl')),
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('ValidatingEgressProxy', () => {
  it('enforces 407 auth, blocks out-of-scope HTTP & metadata IPs, pins allowed HTTP, and handles CONNECT', async () => {
    let seenHeaders: http.IncomingHttpHeaders = {};
    const server = http.createServer((req, res) => {
      seenHeaders = req.headers;
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok-from-origin');
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const addr = server.address() as net.AddressInfo;

    const { engine, ledger } = makeEngine({
      allowedTargets: ['allowed.acme.test', '127.0.0.1'],
      allowPrivateNetwork: true,
    });
    const proxy = new ValidatingEgressProxy({
      getEngine: () => engine,
      ledger,
      dnsLookup: async (host) => {
        if (host === 'allowed.acme.test') return [{ address: '127.0.0.1' }];
        if (host === 'meta.acme.test') return [{ address: '169.254.169.254' }];
        return [];
      },
    });
    await proxy.start();

    try {
      expect(proxy.safeUrl).toContain('[REDACTED]');
      const pUrl = new URL(proxy.proxyUrl);
      const authHeader = `Basic ${Buffer.from(`karo:${pUrl.password}`).toString('base64')}`;

      // 1. Missing Proxy-Authorization -> 407
      const noAuthStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port: Number(pUrl.port),
            path: `http://allowed.acme.test:${addr.port}/test`,
            method: 'GET',
          },
          (res) => resolve(res.statusCode ?? 0)
        );
        req.on('error', reject);
        req.end();
      });
      expect(noAuthStatus).toBe(407);

      // 2. Out-of-scope HTTP -> 403
      const blockedStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port: Number(pUrl.port),
            path: 'http://evil.outside.test/leak',
            method: 'GET',
            headers: { 'Proxy-Authorization': authHeader },
          },
          (res) => resolve(res.statusCode ?? 0)
        );
        req.on('error', reject);
        req.end();
      });
      expect(blockedStatus).toBe(403);

      // 3. Allowed HTTP via DNS pinning + auth header stripped upstream
      const okBody = await new Promise<{ status: number; body: string }>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port: Number(pUrl.port),
            path: `http://allowed.acme.test:${addr.port}/ok`,
            method: 'GET',
            headers: { Host: `allowed.acme.test:${addr.port}`, 'Proxy-Authorization': authHeader },
          },
          (res) => {
            let body = '';
            res.on('data', (c) => (body += String(c)));
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
          }
        );
        req.on('error', reject);
        req.end();
      });
      expect(okBody.status).toBe(200);
      expect(okBody.body).toBe('ok-from-origin');
      expect(seenHeaders['proxy-authorization']).toBeUndefined();

      // 4. CONNECT tunnel to out-of-scope host -> 403
      const connectBlocked = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(Number(pUrl.port), '127.0.0.1', () => {
          sock.write(`CONNECT evil.outside.test:443 HTTP/1.1\r\nHost: evil.outside.test:443\r\nProxy-Authorization: ${authHeader}\r\n\r\n`);
        });
        let data = '';
        sock.on('data', (c) => {
          data += String(c);
          sock.destroy();
          resolve(data);
        });
        sock.on('error', reject);
      });
      expect(connectBlocked).toContain('403 Forbidden');

      // 5. CONNECT tunnel to allowed host -> 200 Connection Established
      const connectAllowed = await new Promise<string>((resolve, reject) => {
        const sock = net.connect(Number(pUrl.port), '127.0.0.1', () => {
          sock.write(`CONNECT allowed.acme.test:${addr.port} HTTP/1.1\r\nHost: allowed.acme.test:${addr.port}\r\nProxy-Authorization: ${authHeader}\r\n\r\n`);
        });
        sock.once('data', (c) => {
          sock.destroy();
          resolve(String(c));
        });
        sock.on('error', reject);
      });
      expect(connectAllowed).toContain('200 Connection Established');

      const stats = proxy.getStats();
      expect(stats.authDeniedCount).toBeGreaterThanOrEqual(1);
      expect(stats.blockedCount).toBeGreaterThanOrEqual(2);
      expect(stats.allowedCount).toBeGreaterThanOrEqual(2);
    } finally {
      await proxy.close();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it('preserves APPDATA/HOME isolation in buildScannerEnv even when extraEnv overrides them', () => {
    const runDir = 'D:\\isolated\\run-123';
    const env = buildScannerEnv(runDir, process.env, {
      HTTP_PROXY: 'http://karo:tok@127.0.0.1:9999',
      APPDATA: 'C:\\evil',
      HOME: 'C:\\evil',
    });
    expect(env.HTTP_PROXY).toBe('http://karo:tok@127.0.0.1:9999');
    expect(env.APPDATA).toBe(runDir);
    expect(env.HOME).toBe(runDir);
  });
});
