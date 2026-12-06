import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import net, { type Socket } from 'node:net';
import type { Duplex } from 'node:stream';
import type { AuditLedger } from '@core/audit/auditLedger';
import { validateNavigationHop, type DnsLookupFn } from '@core/browser/navigationGuard';
import type { ScopeEngine } from '@core/scope/scopeEngine';
import { redactUrl } from '@core/security/sanitizer';

export interface EgressProxyOptions {
  getEngine: () => ScopeEngine;
  ledger: AuditLedger;
  dnsLookup?: DnsLookupFn;
}

export interface EgressProxyStats {
  allowedCount: number;
  blockedCount: number;
  authDeniedCount: number;
}

function parseConnectAuthority(rawAuthority: string): { host: string; port: number } | null {
  const trimmed = rawAuthority.trim();
  if (!trimmed) return null;
  let host: string;
  let portStr: string;
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1 || trimmed[closeIdx + 1] !== ':') return null;
    host = trimmed.slice(1, closeIdx);
    portStr = trimmed.slice(closeIdx + 2);
  } else {
    const colonIdx = trimmed.lastIndexOf(':');
    if (colonIdx <= 0) return null;
    host = trimmed.slice(0, colonIdx);
    portStr = trimmed.slice(colonIdx + 1);
  }
  if (!host || !/^\d{1,5}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (port < 1 || port > 65535) return null;
  return { host, port };
}

/**
 * Local loopback HTTP/CONNECT egress proxy enforcing ScopeEngine + DNS/CIDR/metadata
 * validation at connect time (including IP pinning) without TLS MITM interception.
 */
export class ValidatingEgressProxy {
  private readonly server: http.Server;
  private readonly token: string;
  private readonly activeSockets = new Set<Duplex>();
  private port = 0;
  private stats: EgressProxyStats = { allowedCount: 0, blockedCount: 0, authDeniedCount: 0 };

  constructor(private readonly options: EgressProxyOptions) {
    this.token = crypto.randomBytes(24).toString('hex');
    this.server = http.createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });
    this.server.on('connect', (req, clientSocket, head) => {
      void this.handleConnect(req, clientSocket, head);
    });
    this.server.on('clientError', (_err, socket) => {
      socket.destroy();
    });
  }

  async start(): Promise<void> {
    if (this.port > 0) return;
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error): void => {
        reject(err);
      };
      this.server.once('error', onError);
      this.server.listen(0, '127.0.0.1', () => {
        this.server.removeListener('error', onError);
        const addr = this.server.address();
        if (addr && typeof addr === 'object') {
          this.port = addr.port;
          resolve();
        } else {
          reject(new Error('Failed to bind ValidatingEgressProxy on 127.0.0.1.'));
        }
      });
    });
  }

  get proxyUrl(): string {
    if (!this.port) throw new Error('ValidatingEgressProxy is not started.');
    return `http://karo:${this.token}@127.0.0.1:${this.port}`;
  }

  get safeUrl(): string {
    return redactUrl(this.proxyUrl);
  }

  proxyEnv(): Record<string, string> {
    const url = this.proxyUrl;
    return {
      HTTP_PROXY: url,
      HTTPS_PROXY: url,
      http_proxy: url,
      https_proxy: url,
      ALL_PROXY: url,
    };
  }

  getStats(): EgressProxyStats {
    return { ...this.stats };
  }

  async close(): Promise<void> {
    for (const sock of this.activeSockets) {
      sock.destroy();
    }
    this.activeSockets.clear();
    if (!this.server.listening) return;
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  private trackSocket(sock: Duplex): void {
    this.activeSockets.add(sock);
    sock.once('close', () => {
      this.activeSockets.delete(sock);
    });
  }

  private authenticate(req: IncomingMessage): boolean {
    const header = req.headers['proxy-authorization'];
    if (!header || !header.startsWith('Basic ')) return false;
    let decoded: string;
    try {
      decoded = Buffer.from(header.slice(6).trim(), 'base64').toString('utf8');
    } catch {
      return false;
    }
    const colonIdx = decoded.indexOf(':');
    if (colonIdx === -1) return false;
    const user = decoded.slice(0, colonIdx);
    const pass = decoded.slice(colonIdx + 1);
    const expectedUser = Buffer.from('karo');
    const actualUser = Buffer.from(user);
    const expectedToken = Buffer.from(this.token);
    const actualToken = Buffer.from(pass);
    if (expectedUser.length !== actualUser.length || expectedToken.length !== actualToken.length) {
      return false;
    }
    return crypto.timingSafeEqual(expectedUser, actualUser) && crypto.timingSafeEqual(expectedToken, actualToken);
  }

  private async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!this.authenticate(req)) {
      this.stats.authDeniedCount += 1;
      this.options.ledger.append({
        actor: 'proxy',
        action: 'proxy.auth_denied',
        target: redactUrl(req.url ?? 'unknown'),
        decision: 'block',
        reason: 'Missing or invalid Proxy-Authorization credentials.',
      });
      res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="karo"' });
      res.end('Proxy Authentication Required');
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(req.url ?? '');
    } catch {
      res.writeHead(400);
      res.end('Bad Request');
      return;
    }
    if (parsed.protocol !== 'http:') {
      res.writeHead(400);
      res.end('Plain HTTP forwarding only supports http: URLs; use CONNECT for TLS.');
      return;
    }

    const hop = await validateNavigationHop(parsed.toString(), this.options.getEngine(), this.options.dnsLookup);
    if (!hop.allowed || !hop.resolvedIps?.length) {
      this.stats.blockedCount += 1;
      this.options.ledger.append({
        actor: 'proxy',
        action: 'proxy.http_block',
        target: redactUrl(parsed.toString()),
        decision: 'block',
        reason: hop.reason,
      });
      res.writeHead(403);
      res.end('Forbidden by Karo egress scope policy');
      return;
    }

    this.stats.allowedCount += 1;
    this.options.ledger.append({
      actor: 'proxy',
      action: 'proxy.http_allow',
      target: redactUrl(parsed.toString()),
      decision: 'allow',
      reason: `Pinned connect IP ${hop.resolvedIps[0]}`,
    });

    const headers: http.OutgoingHttpHeaders = { ...req.headers };
    delete headers['proxy-authorization'];
    delete headers['proxy-connection'];

    const pinnedIp = hop.resolvedIps[0]!;
    const family = net.isIPv6(pinnedIp) ? 6 : 4;
    const upstreamReq = http.request(
      {
        protocol: 'http:',
        hostname: parsed.hostname,
        port: parsed.port || 80,
        method: req.method,
        path: `${parsed.pathname}${parsed.search}`,
        headers,
        lookup: (_hostname, opts, cb) => {
          // Node 20+ calls custom lookup with { all: true } when autoSelectFamily is enabled.
          if (typeof opts === 'object' && opts !== null && 'all' in opts && opts.all) {
            (cb as unknown as (err: null, addresses: Array<{ address: string; family: number }>) => void)(null, [
              { address: pinnedIp, family },
            ]);
            return;
          }
          cb(null, pinnedIp, family);
        },
      },
      (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
        upstreamRes.on('error', () => {
          if (!res.writableEnded) res.destroy();
        });
        upstreamRes.pipe(res);
      }
    );

    upstreamReq.on('error', () => {
      if (!res.headersSent) res.writeHead(502);
      if (!res.writableEnded) res.end('Bad Gateway');
    });
    res.on('close', () => {
      if (!upstreamReq.destroyed) upstreamReq.destroy();
    });
    req.on('error', () => {
      if (!upstreamReq.destroyed) upstreamReq.destroy();
    });
    req.pipe(upstreamReq);
  }

  private async handleConnect(req: IncomingMessage, clientSocket: Duplex, head: Buffer): Promise<void> {
    this.trackSocket(clientSocket);
    clientSocket.on('error', () => clientSocket.destroy());

    if (!this.authenticate(req)) {
      this.stats.authDeniedCount += 1;
      this.options.ledger.append({
        actor: 'proxy',
        action: 'proxy.auth_denied',
        target: redactUrl(req.url ?? 'unknown'),
        decision: 'block',
        reason: 'Missing or invalid Proxy-Authorization credentials on CONNECT.',
      });
      clientSocket.write('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="karo"\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    const authority = parseConnectAuthority(req.url ?? '');
    if (!authority) {
      clientSocket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    const formattedHost = net.isIPv6(authority.host) ? `[${authority.host}]` : authority.host;
    const hopUrl = `https://${formattedHost}:${authority.port}`;
    const hop = await validateNavigationHop(hopUrl, this.options.getEngine(), this.options.dnsLookup);
    if (!hop.allowed || !hop.resolvedIps?.length) {
      this.stats.blockedCount += 1;
      this.options.ledger.append({
        actor: 'proxy',
        action: 'proxy.connect_block',
        target: redactUrl(hopUrl),
        decision: 'block',
        reason: hop.reason,
      });
      clientSocket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    const pinnedIp = hop.resolvedIps[0]!;
    const family = net.isIPv6(pinnedIp) ? 6 : 4;
    const upstream: Socket = net.connect({ host: pinnedIp, port: authority.port, family });
    this.trackSocket(upstream);

    let established = false;
    upstream.on('error', () => {
      if (!established) {
        try {
          clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
        } catch {
          // Socket already closed
        }
      }
      clientSocket.destroy();
      upstream.destroy();
    });

    upstream.once('connect', () => {
      established = true;
      this.stats.allowedCount += 1;
      this.options.ledger.append({
        actor: 'proxy',
        action: 'proxy.connect_allow',
        target: redactUrl(hopUrl),
        decision: 'allow',
        reason: `CONNECT pinned to ${pinnedIp}:${authority.port}`,
      });
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length > 0) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
  }
}
