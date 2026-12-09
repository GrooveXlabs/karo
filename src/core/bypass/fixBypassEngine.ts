import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import type { AuditLedger } from '@core/audit/auditLedger';
import { validateNavigationHop, type DnsLookupFn } from '@core/browser/navigationGuard';
import { KARO_BUDGETS, createBudgetController, throwIfAborted } from '@core/execution/budgets';
import { saveRunCheckpoint } from '@core/execution/runCheckpoint';
import type { KaroLogger } from '@core/logging/logger';
import type { ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
import { matchesHttpExpectation } from '@core/verify/assertionEngine';
import type {
  AssertionMatcher,
  BypassClass,
  BypassSweepReport,
  BypassVariantRecord,
  FindingItem,
  VerificationStatus,
} from '@shared/schemas';
import { generateBypassVariants, type BypassBaseRequest, type BypassVariant } from './transforms';

const PROBE_TIMEOUT_MS = 10_000;
const MAX_CAPTURE_BYTES = 256 * 1024;
const IPV6_FAMILY = 6;
const IPV4_FAMILY = 4;
const HTTPS_DEFAULT_PORT = 443;
const HTTP_DEFAULT_PORT = 80;
const REDIRECT_MIN = 300;
const REDIRECT_MAX = 308;
const UNAUTHORIZED_STATUS = 401;
const FORBIDDEN_STATUS = 403;
const NOT_FOUND_STATUS = 404;
const TOO_MANY_REQUESTS_STATUS = 429;
const DECIMAL_RADIX = 10;
const RETRY_AFTER_CAP_MS = 4_000;
const MS_PER_SECOND = 1000;

export interface ServiceFingerprint {
  serverHeaderContains?: string;
}

export interface FixBypassDeps {
  repoRoot: string;
  engine: ScopeEngine;
  ledger: AuditLedger;
  logger?: KaroLogger;
}

export interface FixBypassInput {
  runId: string;
  finding: FindingItem;
  baseRequest?: BypassBaseRequest;
  vulnerableMatcher: AssertionMatcher;
  coveredMatcher?: AssertionMatcher;
  baselineFingerprint?: ServiceFingerprint;
  maxVariants?: number;
  dryRun?: boolean;
  actor?: string;
  signal?: AbortSignal;
  dnsLookup?: DnsLookupFn;
}

interface RawHttpResult {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

function sendRawPinnedRequest(
  opts: {
    method: string;
    url: string;
    rawPath: string;
    headers: Record<string, string>;
    body?: string;
  },
  pinnedIp: string,
  signal?: AbortSignal
): Promise<RawHttpResult> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(opts.url);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;
    const family = net.isIPv6(pinnedIp) ? IPV6_FAMILY : IPV4_FAMILY;

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? HTTPS_DEFAULT_PORT : HTTP_DEFAULT_PORT),
        path: opts.rawPath,
        method: opts.method,
        headers: opts.headers,
        timeout: PROBE_TIMEOUT_MS,
        signal,
        lookup: (_host, _o, cb) => cb(null, pinnedIp, family),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          if (total < MAX_CAPTURE_BYTES) {
            const slice = chunk.subarray(0, MAX_CAPTURE_BYTES - total);
            chunks.push(slice);
            total += slice.length;
          }
        });
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`Bypass variant timed out after ${PROBE_TIMEOUT_MS}ms`)));
    req.on('error', reject);
    if (opts.body && opts.method !== 'GET' && opts.method !== 'HEAD') {
      req.write(opts.body);
    }
    req.end();
  });
}

function parseRetryAfterMs(headerVal: string | string[] | undefined): number {
  const raw = Array.isArray(headerVal) ? headerVal[0] : headerVal;
  if (!raw) {
    return 0;
  }
  const sec = Number.parseInt(raw.trim(), DECIMAL_RADIX);
  if (Number.isFinite(sec) && sec > 0) {
    return Math.min(sec * MS_PER_SECOND, RETRY_AFTER_CAP_MS);
  }
  return 0;
}

function waitMs(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(signal?.reason ?? new Error('Aborted during Retry-After backoff'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function isRedirectResponse(status: number): boolean {
  return status >= REDIRECT_MIN && status <= REDIRECT_MAX;
}

function matchesDifferentService(
  res: RawHttpResult,
  fingerprint?: ServiceFingerprint
): boolean {
  if (!fingerprint?.serverHeaderContains) {
    return false;
  }
  const rawServer = res.headers['server'];
  const joined = (Array.isArray(rawServer) ? rawServer.join(', ') : (rawServer ?? '')).toLowerCase();
  if (!joined) {
    return false;
  }
  return !joined.includes(fingerprint.serverHeaderContains.toLowerCase());
}

function classifyHttpResult(
  res: RawHttpResult,
  vulnerableMatcher: AssertionMatcher,
  coveredMatcher: AssertionMatcher | undefined,
  fingerprint: ServiceFingerprint | undefined
): { classification: BypassClass; reason: string } {
  if (matchesDifferentService(res, fingerprint)) {
    return {
      classification: 'different_service',
      reason: 'Response server fingerprint differs from patched service.',
    };
  }
  const vulnCheck = matchesHttpExpectation(res, vulnerableMatcher, 'targeted_suite');
  if (vulnCheck.matched) {
    return {
      classification: 'survives',
      reason: `Bypass variant still satisfies exploit matcher (${vulnCheck.detail}).`,
    };
  }
  if (coveredMatcher) {
    const covCheck = matchesHttpExpectation(res, coveredMatcher, 'targeted_suite');
    if (covCheck.matched) {
      return {
        classification: 'covered',
        reason: `Variant handled safely (${covCheck.detail}).`,
      };
    }
  }
  if (res.status === UNAUTHORIZED_STATUS || res.status === FORBIDDEN_STATUS) {
    return {
      classification: 'inconclusive',
      reason: `Auth/WAF HTTP ${res.status} without covered matcher match; classified inconclusive per §8.`,
    };
  }
  if (res.status === NOT_FOUND_STATUS) {
    return {
      classification: 'covered',
      reason: 'Variant route returned HTTP 404 (not exposed).',
    };
  }
  return {
    classification: 'inconclusive',
    reason: `Variant returned HTTP ${res.status}; neither vulnerable nor covered matcher triggered.`,
  };
}

function resolveBaseRequest(finding: FindingItem, override?: BypassBaseRequest): BypassBaseRequest {
  if (override) {
    return override;
  }
  if (finding.pocSpec?.kind === 'http_poc') {
    return {
      findingId: finding.id,
      method: finding.pocSpec.method,
      url: finding.pocSpec.url,
      headers: finding.pocSpec.headers,
      body: finding.pocSpec.body,
    };
  }
  return {
    findingId: finding.id,
    method: 'GET',
    url: finding.target.startsWith('http') ? finding.target : `https://${finding.target}`,
  };
}

async function executeSingleVariant(
  deps: FixBypassDeps,
  variant: BypassVariant,
  opts: {
    vulnerableMatcher: AssertionMatcher;
    coveredMatcher?: AssertionMatcher;
    fingerprint?: ServiceFingerprint;
    signal: AbortSignal;
    dnsLookup?: DnsLookupFn;
    alreadyHit429: { flag: boolean };
  }
): Promise<BypassVariantRecord> {
  const executedAt = new Date().toISOString();
  const redirectChain: string[] = [];
  const hop = await validateNavigationHop(variant.url, deps.engine, opts.dnsLookup);
  if (!hop.allowed || !hop.resolvedIps?.length) {
    return {
      id: variant.id,
      requestHash: variant.requestHash,
      transformChain: variant.transformChain,
      method: variant.method,
      rawPath: variant.rawPath,
      url: redactUrl(variant.url),
      classification: 'out_of_scope',
      reason: hop.reason,
      redirectChain,
      executedAt,
    };
  }

  let currentIp = hop.resolvedIps[0]!;
  let currentUrl = variant.url;
  let currentPath = variant.rawPath;
  let res = await sendRawPinnedRequest(
    {
      method: variant.method,
      url: currentUrl,
      rawPath: currentPath,
      headers: variant.headers,
      body: variant.body,
    },
    currentIp,
    opts.signal
  );

  if (isRedirectResponse(res.status)) {
    const locHeader = res.headers['location'];
    const rawLoc = Array.isArray(locHeader) ? locHeader[0] : locHeader;
    if (rawLoc) {
      const nextUrl = new URL(rawLoc, currentUrl).toString();
      redirectChain.push(redactUrl(nextUrl));
      const nextHop = await validateNavigationHop(nextUrl, deps.engine, opts.dnsLookup);
      if (!nextHop.allowed || !nextHop.resolvedIps?.length) {
        return {
          id: variant.id,
          requestHash: variant.requestHash,
          transformChain: variant.transformChain,
          method: variant.method,
          rawPath: variant.rawPath,
          url: redactUrl(variant.url),
          classification: 'out_of_scope',
          statusCode: res.status,
          reason: `Redirect target blocked out of scope: ${nextHop.reason}`,
          redirectChain,
          executedAt,
        };
      }
      currentIp = nextHop.resolvedIps[0]!;
      currentUrl = nextUrl;
      currentPath = `${new URL(nextUrl).pathname}${new URL(nextUrl).search}`;
      res = await sendRawPinnedRequest(
        { method: variant.method, url: currentUrl, rawPath: currentPath, headers: variant.headers, body: variant.body },
        currentIp,
        opts.signal
      );
    }
  }

  if (res.status === TOO_MANY_REQUESTS_STATUS) {
    if (!opts.alreadyHit429.flag) {
      opts.alreadyHit429.flag = true;
      const delayMs = parseRetryAfterMs(res.headers['retry-after']);
      await waitMs(delayMs, opts.signal);
      res = await sendRawPinnedRequest(
        { method: variant.method, url: currentUrl, rawPath: currentPath, headers: variant.headers, body: variant.body },
        currentIp,
        opts.signal
      );
    }
    if (res.status === TOO_MANY_REQUESTS_STATUS) {
      return {
        id: variant.id,
        requestHash: variant.requestHash,
        transformChain: variant.transformChain,
        method: variant.method,
        rawPath: variant.rawPath,
        url: redactUrl(variant.url),
        classification: 'inconclusive',
        statusCode: res.status,
        reason: 'Target returned HTTP 429 rate limit; variant marked inconclusive.',
        redirectChain,
        executedAt,
      };
    }
  }

  const outcome = classifyHttpResult(res, opts.vulnerableMatcher, opts.coveredMatcher, opts.fingerprint);
  return {
    id: variant.id,
    requestHash: variant.requestHash,
    transformChain: variant.transformChain,
    method: variant.method,
    rawPath: variant.rawPath,
    url: redactUrl(variant.url),
    classification: outcome.classification,
    statusCode: res.status,
    reason: outcome.reason,
    redirectChain,
    executedAt,
  };
}

function writeBypassArtifact(repoRoot: string, runId: string, report: BypassSweepReport): string {
  const dir = path.join(repoRoot, '.karo', 'bypass');
  fs.mkdirSync(dir, { recursive: true });
  const filePath = path.join(dir, `${runId}.json`);
  fs.writeFileSync(filePath, JSON.stringify(report, null, 2), 'utf8');
  return filePath;
}

function computeSweepVerdict(
  priorStatus: VerificationStatus,
  survivesCount: number,
  coveredCount: number,
  inconclusiveCount: number,
  totalExecuted: number
): VerificationStatus {
  if (survivesCount > 0) {
    return 'partial';
  }
  if (totalExecuted > 0 && inconclusiveCount === totalExecuted) {
    return priorStatus;
  }
  if (coveredCount > 0) {
    return priorStatus === 'open' ? 'patched' : priorStatus;
  }
  return priorStatus;
}

export async function runFixBypassSweep(
  deps: FixBypassDeps,
  input: FixBypassInput
): Promise<BypassSweepReport> {
  const actor = input.actor ?? 'operator';
  const dryRun = Boolean(input.dryRun);
  const maxVariants = Math.max(1, Math.min(input.maxVariants ?? KARO_BUDGETS.BYPASS_MAX_VARIANTS, KARO_BUDGETS.BYPASS_MAX_VARIANTS));
  const baseReq = resolveBaseRequest(input.finding, input.baseRequest);
  const generated = generateBypassVariants(baseReq, maxVariants);
  const budget = createBudgetController({
    timeoutMs: KARO_BUDGETS.BYPASS_SWEEP_TIMEOUT_MS,
    parentSignal: input.signal,
  });

  const records: BypassVariantRecord[] = [];
  const hit429State = { flag: false };
  let timedOut = false;

  try {
    for (let i = 0; i < generated.variants.length; i += 1) {
      const variant = generated.variants[i]!;
      throwIfAborted(input.signal, 'fix-bypass');

      if (budget.signal.aborted) {
        timedOut = true;
        records.push({
          id: variant.id,
          requestHash: variant.requestHash,
          transformChain: variant.transformChain,
          method: variant.method,
          rawPath: variant.rawPath,
          url: redactUrl(variant.url),
          classification: 'inconclusive',
          reason: 'Bypass sweep 120s budget exhausted; remainder inconclusive.',
          redirectChain: [],
          executedAt: new Date().toISOString(),
        });
        continue;
      }

      const rec = dryRun
        ? await evaluateDryRunVariant(deps, variant)
        : await executeSingleVariant(deps, variant, {
            vulnerableMatcher: input.vulnerableMatcher,
            coveredMatcher: input.coveredMatcher,
            fingerprint: input.baselineFingerprint,
            signal: budget.signal,
            dnsLookup: input.dnsLookup,
            alreadyHit429: hit429State,
          });

      records.push(rec);
      deps.ledger.append({
        actor,
        action: 'fix_bypass.variant',
        target: `${input.finding.id}:${rec.id}`,
        decision: resolveBypassLedgerDecision(rec.classification),
        reason: redactSecrets(`${rec.transformChain.join(',')} [${rec.classification}] ${rec.reason}`),
      });
    }
  } finally {
    budget.dispose();
  }

  function resolveBypassLedgerDecision(classification: BypassClass): 'allow' | 'block' | 'info' {
    if (classification === 'out_of_scope') {
      return 'block';
    }
    if (classification === 'survives') {
      return 'info';
    }
    return 'allow';
  }

  const survivesCount = records.filter((r) => r.classification === 'survives').length;
  const coveredCount = records.filter((r) => r.classification === 'covered').length;
  const inconclusiveCount = records.filter((r) => r.classification === 'inconclusive').length;
  const differentServiceCount = records.filter((r) => r.classification === 'different_service').length;
  const outOfScopeCount = records.filter((r) => r.classification === 'out_of_scope').length;
  const priorStatus = input.finding.verificationStatus ?? 'patched';
  const verdict = dryRun
    ? priorStatus
    : computeSweepVerdict(priorStatus, survivesCount, coveredCount, inconclusiveCount, records.length);

  const report: BypassSweepReport = {
    schemaVersion: 2,
    runId: input.runId,
    findingId: input.finding.id,
    dryRun,
    maxVariants,
    truncated: generated.truncated,
    timedOut,
    survivesCount,
    coveredCount,
    inconclusiveCount,
    differentServiceCount,
    outOfScopeCount,
    verdict,
    variants: records,
    skipped: generated.skipped,
    executedAt: new Date().toISOString(),
  };

  report.artifactPath = writeBypassArtifact(deps.repoRoot, input.runId, report);
  deps.ledger.append({
    actor,
    action: 'fix_bypass.sweep',
    target: input.finding.id,
    decision: survivesCount > 0 ? 'info' : 'allow',
    reason: `runId=${input.runId} dryRun=${dryRun} survives=${survivesCount} covered=${coveredCount} verdict=${verdict}`,
  });
  saveRunCheckpoint(deps.repoRoot, {
    schemaVersion: 2,
    runId: input.runId,
    command: 'fix-bypass',
    status: timedOut ? 'paused' : 'completed',
    createdAt: report.executedAt,
    updatedAt: report.executedAt,
    totalItems: records.length,
    completedIds: records.map((r) => r.id),
    pendingIds: [],
    metadata: { findingId: input.finding.id, survivesCount, verdict },
  });

  deps.logger?.info(
    'bypass.sweep.completed',
    `Bypass sweep ${verdict} for ${input.finding.id} (survives=${survivesCount}, covered=${coveredCount}, inconclusive=${inconclusiveCount})`,
    {
      runId: input.runId,
      findingId: input.finding.id,
      survivesCount,
      coveredCount,
      inconclusiveCount,
      verdict,
    }
  );

  return report;
}

async function evaluateDryRunVariant(
  deps: FixBypassDeps,
  variant: BypassVariant
): Promise<BypassVariantRecord> {
  const scopeDecision = deps.engine.isTargetAllowed(variant.url);
  return {
    id: variant.id,
    requestHash: variant.requestHash,
    transformChain: variant.transformChain,
    method: variant.method,
    rawPath: variant.rawPath,
    url: redactUrl(variant.url),
    classification: scopeDecision.allowed ? 'inconclusive' : 'out_of_scope',
    reason: scopeDecision.allowed ? 'Dry-run plan generated without network probe.' : scopeDecision.reason,
    redirectChain: [],
    executedAt: new Date().toISOString(),
  };
}
