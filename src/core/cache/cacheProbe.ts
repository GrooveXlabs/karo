import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import type { AuditLedger } from '@core/audit/auditLedger';
import { validateNavigationHop, type DnsLookupFn } from '@core/browser/navigationGuard';
import { KARO_BUDGETS, createBudgetController, throwIfAborted } from '@core/execution/budgets';
import type { KaroLogger } from '@core/logging/logger';
import type { ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
import { KaroError } from '@errors/codes';
import type {
  CacheDeceptionClass,
  CachePoisonClass,
  CacheProbeItem,
  CacheProbeReport,
} from '@shared/schemas';

const CANARY_BYTES = 6;
const PROBE_ID_HEX_LEN = 12;
const MAX_CAPTURE_BYTES = 256 * 1024;
const IPV6_FAMILY = 6;
const IPV4_FAMILY = 4;
const HTTPS_DEFAULT_PORT = 443;
const HTTP_DEFAULT_PORT = 80;
const HTTP_OK = 200;
const HTTP_NOT_MODIFIED = 304;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;
const SAFE_RUN_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/;
const STATIC_SUFFIX_RE = /\.(css|js|png|jpg|jpeg|svg|ico)$/i;
const MAX_AGE_RE = /max-age=(\d+)/i;
const DECIMAL_RADIX = 10;
const MIN_POISON_SEQ_INDEX = 2;
const SENSITIVE_MARKER_RE = /("?(?:email|token|apiToken|secret|user)"?\s*:)/i;

export interface CacheHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export type CacheFetchFn = (req: {
  url: string;
  headers: Record<string, string>;
  signal: AbortSignal;
}) => Promise<CacheHttpResponse>;

export interface CacheProbeDeps {
  repoRoot: string;
  engine: ScopeEngine;
  ledger: AuditLedger;
  logger?: KaroLogger;
}

export interface CacheProbeInput {
  runId?: string;
  url: string;
  canary?: string;
  authHeader?: string;
  actor?: string;
  maxProbesPerPath?: number;
  signal?: AbortSignal;
  dnsLookup?: DnsLookupFn;
  fetchFn?: CacheFetchFn;
}

function normalizeResponseHeaders(raw: Record<string, string | string[] | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    const val = Array.isArray(v) ? v.join(', ') : v;
    if (val !== undefined) {
      out[k.toLowerCase()] = val;
    }
  }
  return out;
}

function pinnedHttpGet(
  url: string,
  headers: Record<string, string>,
  pinnedIp: string,
  signal: AbortSignal
): Promise<CacheHttpResponse> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;
    const family = net.isIPv6(pinnedIp) ? IPV6_FAMILY : IPV4_FAMILY;

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? HTTPS_DEFAULT_PORT : HTTP_DEFAULT_PORT),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        headers,
        timeout: KARO_BUDGETS.CACHE_PROBE_REQUEST_TIMEOUT_MS,
        signal,
        lookup: (_host, _opts, cb) => cb(null, pinnedIp, family),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let captured = 0;
        res.on('data', (chunk: Buffer) => {
          if (captured < MAX_CAPTURE_BYTES) {
            const slice = chunk.subarray(0, MAX_CAPTURE_BYTES - captured);
            chunks.push(slice);
            captured += slice.length;
          }
        });
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: normalizeResponseHeaders(res.headers),
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('Cache probe request timed out')));
    req.on('error', reject);
    req.end();
  });
}

function makeProbeId(kind: string, url: string): string {
  return crypto.createHash('sha256').update(`${kind}|${url}`).digest('hex').slice(0, PROBE_ID_HEX_LEN);
}

function parseTtlSeconds(headers: Record<string, string>): number | undefined {
  const cc = headers['cache-control'] ?? '';
  const ageHeader = headers['age'];
  const maxAgeMatch = cc.match(MAX_AGE_RE);
  if (maxAgeMatch?.[1]) {
    return Number.parseInt(maxAgeMatch[1], DECIMAL_RADIX);
  }
  if (ageHeader) {
    const ageVal = Number.parseInt(ageHeader, DECIMAL_RADIX);
    if (Number.isFinite(ageVal) && ageVal >= 0) {
      return ageVal;
    }
  }
  return undefined;
}

function pickCacheHeaders(headers: Record<string, string>): Record<string, string> {
  const keys = ['cache-control', 'x-cache', 'age', 'vary', 'etag', 'cf-cache-status', 'pragma'];
  const out: Record<string, string> = {};
  for (const key of keys) {
    const val = headers[key];
    if (val !== undefined) {
      out[key] = redactSecrets(val);
    }
  }
  return out;
}

function hasNoStoreOrPrivate(headers: Record<string, string>): boolean {
  const cc = (headers['cache-control'] ?? '').toLowerCase();
  return cc.includes('no-store') || cc.includes('private');
}

function hasPublicCacheIndicator(headers: Record<string, string>): boolean {
  if (hasNoStoreOrPrivate(headers)) {
    return false;
  }
  const cc = (headers['cache-control'] ?? '').toLowerCase();
  const xCache = (headers['x-cache'] ?? '').toLowerCase();
  const cfCache = (headers['cf-cache-status'] ?? '').toLowerCase();
  return cc.includes('public') || xCache.includes('hit') || xCache.includes('miss') || cfCache === 'hit';
}

function classifyDeceptionResponses(
  authed: CacheHttpResponse,
  unauthed: CacheHttpResponse,
  hasAuthHeader: boolean
): { classification: CacheDeceptionClass; reason: string; purgeGuidance?: string } {
  if (hasNoStoreOrPrivate(unauthed.headers)) {
    return { classification: 'not_cached', reason: 'Cache-Control sets no-store/private.' };
  }
  if (!hasAuthHeader && unauthed.status === HTTP_UNAUTHORIZED) {
    return { classification: 'not_cached', reason: 'Endpoint rejected unauthenticated probe cleanly (401).' };
  }
  if (!hasAuthHeader && unauthed.status === HTTP_FORBIDDEN) {
    return { classification: 'not_cached', reason: 'Endpoint rejected unauthenticated probe cleanly (403).' };
  }

  const hitHeader = (unauthed.headers['x-cache'] ?? '').toLowerCase().includes('hit');
  const publicCache = hasPublicCacheIndicator(unauthed.headers);

  if (hasAuthHeader && authed.status === HTTP_OK && unauthed.status === HTTP_OK && SENSITIVE_MARKER_RE.test(unauthed.body)) {
    return {
      classification: 'deception_confirmed',
      reason: 'Unauthenticated follow-up received authenticated payload served from public cache.',
      purgeGuidance: 'Purge CDN cache keys for static-extension subpaths and enforce Cache-Control: no-store, private.',
    };
  }
  if (hitHeader && (unauthed.status === HTTP_NOT_MODIFIED || (publicCache && unauthed.status === HTTP_OK))) {
    return {
      classification: hasAuthHeader ? 'deception_possible' : 'cached',
      reason: 'Shared cache HIT or public headers observed on static-extension path.',
      purgeGuidance: 'Verify CDN cache rules do not ignore Content-Type or normalize suffixes with authenticated content.',
    };
  }
  return {
    classification: publicCache ? 'cached' : 'not_cached',
    reason: publicCache ? 'Response carries public cache headers without sensitive payload.' : 'No shared caching observed.',
  };
}

function buildDeceptionTargetUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (STATIC_SUFFIX_RE.test(parsed.pathname)) {
    return parsed.toString();
  }
  const cleanPath = parsed.pathname.endsWith('/') ? parsed.pathname.slice(0, -1) : parsed.pathname;
  parsed.pathname = `${cleanPath}/karo-probe.css`;
  return parsed.toString();
}

function classifyPoisonPair(
  req1: CacheHttpResponse,
  req2: CacheHttpResponse,
  canaryHost: string,
  headerName: string
): { classification: CachePoisonClass; reason: string; purgeGuidance?: string } {
  const inReq2 = req2.body.includes(canaryHost) || Object.values(req2.headers).some((v) => v.includes(canaryHost));
  const inReq1 = req1.body.includes(canaryHost) || Object.values(req1.headers).some((v) => v.includes(canaryHost));
  const cacheVary = (req2.headers['vary'] ?? '').toLowerCase().includes(headerName.toLowerCase());

  if (inReq2 && !hasNoStoreOrPrivate(req2.headers) && !cacheVary) {
    return {
      classification: 'poison_confirmed',
      reason: `Unkeyed header '${headerName}' canary persisted in second unheadered request (${req2.headers['x-cache'] ?? 'cached'}).`,
      purgeGuidance: `Purge cache entries containing '${canaryHost}', strip or ignore '${headerName}', or add it to Vary.`,
    };
  }
  if (inReq1) {
    return {
      classification: 'reflection_unverifiable',
      reason: `Header '${headerName}' reflected in Request 1 only (not cached in Request 2); cannot claim cache poisoning.`,
    };
  }
  return {
    classification: 'not_poisoned',
    reason: `Canary sent in '${headerName}' did not reflect or persist across busted cache keys.`,
  };
}

function appendBusterUrl(rawUrl: string, buster: string): string {
  const parsed = new URL(rawUrl);
  parsed.searchParams.set('_kcb', buster);
  return parsed.toString();
}

function writeCacheArtifact(repoRoot: string, runId: string, report: CacheProbeReport): void {
  const safeId = SAFE_RUN_ID_RE.test(runId) ? runId : `cache-${Date.now()}`;
  const dir = path.join(repoRoot, '.karo', 'cache');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${safeId}.json`), JSON.stringify(report, null, 2), 'utf8');
}

async function runDeceptionSequence(
  targetUrl: string,
  authHeader: string | undefined,
  doFetch: CacheFetchFn,
  signal: AbortSignal
): Promise<CacheProbeItem> {
  const authedHeaders: Record<string, string> = authHeader ? { authorization: authHeader } : {};
  const res1 = await doFetch({ url: targetUrl, headers: authedHeaders, signal });
  throwIfAborted(signal, 'cache-probe');
  const res2 = await doFetch({ url: targetUrl, headers: {}, signal });
  const outcome = classifyDeceptionResponses(res1, res2, Boolean(authHeader));
  return {
    probeId: makeProbeId('deception', targetUrl),
    kind: 'deception',
    technique: 'static_extension_suffix',
    targetUrl: redactUrl(targetUrl),
    classification: outcome.classification,
    statusCode: res2.status,
    cacheHeaders: pickCacheHeaders(res2.headers),
    reason: redactSecrets(outcome.reason),
    purgeGuidance: outcome.purgeGuidance,
    ttlSeconds: parseTtlSeconds(res2.headers),
  };
}

async function runPoisonSequence(
  baseUrl: string,
  headerName: string,
  canaryHost: string,
  buster: string,
  doFetch: CacheFetchFn,
  signal: AbortSignal
): Promise<CacheProbeItem> {
  const bustedUrl = appendBusterUrl(baseUrl, buster);
  const res1 = await doFetch({ url: bustedUrl, headers: { [headerName]: canaryHost }, signal });
  throwIfAborted(signal, 'cache-probe');
  const res2 = await doFetch({ url: bustedUrl, headers: {}, signal });
  const outcome = classifyPoisonPair(res1, res2, canaryHost, headerName);
  return {
    probeId: makeProbeId(`poison:${headerName}`, bustedUrl),
    kind: 'poison',
    technique: `unkeyed_${headerName}`,
    targetUrl: redactUrl(bustedUrl),
    classification: outcome.classification,
    statusCode: res2.status,
    cacheHeaders: pickCacheHeaders(res2.headers),
    reason: redactSecrets(outcome.reason),
    purgeGuidance: outcome.purgeGuidance,
    ttlSeconds: parseTtlSeconds(res2.headers),
  };
}

export async function runCacheProbe(
  deps: CacheProbeDeps,
  input: CacheProbeInput
): Promise<CacheProbeReport> {
  const hop = await validateNavigationHop(input.url, deps.engine, input.dnsLookup);
  if (!hop.allowed || !hop.resolvedIps?.length) {
    deps.ledger.append({
      actor: input.actor ?? 'operator',
      action: 'cache.probe.blocked',
      target: redactUrl(input.url),
      decision: 'block',
      reason: hop.reason,
    });
    throw new KaroError({
      code: 'KARO_SCOPE_CACHE_BLOCKED',
      errorClass: 'scope',
      what: `Blocked cache probe for out-of-scope target '${redactUrl(input.url)}'.`,
      why: hop.reason,
      fix: 'Add the authorized hostname to allowedTargets in .karo/karo.scope.json before running cache-probe.',
    });
  }

  const pinnedIp = hop.resolvedIps[0]!;
  const doFetch: CacheFetchFn =
    input.fetchFn ??
    ((req) => pinnedHttpGet(req.url, req.headers, pinnedIp, req.signal));
  const maxProbes = Math.max(1, Math.min(input.maxProbesPerPath ?? KARO_BUDGETS.CACHE_PROBE_MAX_PER_PATH, KARO_BUDGETS.CACHE_PROBE_MAX_PER_PATH));
  const canaryToken = input.canary ?? `karocn-${crypto.randomBytes(CANARY_BYTES).toString('hex')}`;
  const canaryHost = canaryToken.includes('.') ? canaryToken : `${canaryToken}.example.test`;

  const budget = createBudgetController({
    timeoutMs: KARO_BUDGETS.BYPASS_SWEEP_TIMEOUT_MS,
    parentSignal: input.signal,
  });

  const items: CacheProbeItem[] = [];
  try {
    throwIfAborted(budget.signal, 'cache-probe');
    const deceptionUrl = buildDeceptionTargetUrl(input.url);
    items.push(await runDeceptionSequence(deceptionUrl, input.authHeader, doFetch, budget.signal));

    if (items.length < maxProbes) {
      throwIfAborted(budget.signal, 'cache-probe');
      const buster1 = `${canaryToken}-1`;
      items.push(await runPoisonSequence(input.url, 'x-forwarded-host', canaryHost, buster1, doFetch, budget.signal));
    }

    if (items.length < maxProbes && maxProbes > MIN_POISON_SEQ_INDEX) {
      throwIfAborted(budget.signal, 'cache-probe');
      const buster2 = `${canaryToken}-2`;
      items.push(await runPoisonSequence(input.url, 'x-host', canaryHost, buster2, doFetch, budget.signal));
    }
  } finally {
    budget.dispose();
  }

  const deceptionConfirmed = items.some((item) => item.classification === 'deception_confirmed');
  const poisonConfirmed = items.some((item) => item.classification === 'poison_confirmed');
  const report: CacheProbeReport = {
    schemaVersion: 2,
    targetUrl: redactUrl(input.url),
    probesExecuted: items.length,
    deceptionConfirmed,
    poisonConfirmed,
    items,
    executedAt: new Date().toISOString(),
  };

  const runId = input.runId ?? `cache-${Date.now()}`;
  writeCacheArtifact(deps.repoRoot, runId, report);
  deps.ledger.append({
    actor: input.actor ?? 'operator',
    action: 'cache.probe',
    target: redactUrl(input.url),
    decision: deceptionConfirmed || poisonConfirmed ? 'info' : 'allow',
    reason: `runId=${runId} executed=${items.length} deceptionConfirmed=${deceptionConfirmed} poisonConfirmed=${poisonConfirmed}`,
  });
  deps.logger?.info('cache.probe.completed', `Cache probe completed on ${redactUrl(input.url)}`, {
    runId,
    probesExecuted: items.length,
    deceptionConfirmed,
    poisonConfirmed,
  });

  return report;
}
