import fs from 'node:fs';
import path from 'node:path';
import type { AuditLedger } from '@core/audit/auditLedger';
import { KARO_BUDGETS, createBudgetController, throwIfAborted } from '@core/execution/budgets';
import type { KaroLogger } from '@core/logging/logger';
import type { ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
import type {
  FindingItem,
  SecretValidationItem,
  SecretValidationReport,
  SecretValidationStatus,
} from '@shared/schemas';
import {
  detectSecretCandidates,
  getProviderSpec,
  isHostAllowlistedForProvider,
  mapHttpStatusToValidation,
  type DetectedSecretCandidate,
  type SecretProviderSpec,
  type SecretTransportFn,
} from './providers';

const DECIMAL_RADIX = 10;
const MS_PER_SECOND = 1000;
const RETRY_AFTER_CAP_MS = 4_000;
const HTTP_TOO_MANY_REQUESTS = 429;
const SAFE_RUN_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/;
const FINDING_ID_HEX_LEN = 12;

export interface ValidateSecretsDeps {
  repoRoot: string;
  engine: ScopeEngine;
  ledger: AuditLedger;
  logger?: KaroLogger;
}

export interface ValidateSecretsInput {
  runId?: string;
  findings: FindingItem[];
  additionalSources?: Array<{ location: string; content: string }>;
  onlineValidate?: boolean;
  transport?: SecretTransportFn;
  actor?: string;
  signal?: AbortSignal;
}

interface DeduplicatedCandidate {
  provider: string;
  rawValue: string;
  valueHash: string;
  last4: string;
  blastRadius: string;
  locations: Set<string>;
}

function defaultFetchTransport(): SecretTransportFn {
  return async (req) => {
    const res = await fetch(req.url, {
      method: req.method,
      headers: req.headers,
      body: req.body,
      redirect: 'error',
      signal: req.signal,
    });
    const headers: Record<string, string> = {};
    res.headers.forEach((val, key) => {
      headers[key.toLowerCase()] = val;
    });
    return {
      status: res.status,
      headers,
      body: await res.text(),
    };
  };
}

function collectCandidates(input: ValidateSecretsInput): {
  totalRaw: number;
  deduped: DeduplicatedCandidate[];
} {
  const byHash = new Map<string, DeduplicatedCandidate>();
  let totalRaw = 0;

  const ingest = (text: string, location: string): void => {
    const hits = detectSecretCandidates(text, location);
    totalRaw += hits.length;
    for (const hit of hits) {
      addHitToMap(byHash, hit);
    }
  };

  for (const f of input.findings) {
    const text = [f.title, f.description ?? '', f.target, f.pocCommand, f.pocSpec && f.pocSpec.kind === 'http_poc' ? JSON.stringify(f.pocSpec.headers ?? {}) : ''].join('\n');
    ingest(text, redactUrl(f.target || f.id));
  }
  for (const extra of input.additionalSources ?? []) {
    ingest(extra.content, redactUrl(extra.location));
  }

  return { totalRaw, deduped: Array.from(byHash.values()) };
}

function addHitToMap(byHash: Map<string, DeduplicatedCandidate>, hit: DetectedSecretCandidate): void {
  const existing = byHash.get(hit.valueHash);
  if (existing) {
    existing.locations.add(hit.location);
    return;
  }
  byHash.set(hit.valueHash, {
    provider: hit.provider,
    rawValue: hit.rawValue,
    valueHash: hit.valueHash,
    last4: hit.last4,
    blastRadius: hit.blastRadius,
    locations: new Set([hit.location]),
  });
}

function parseRetryAfterMs(val: string | undefined): number {
  if (!val) {
    return 0;
  }
  const sec = Number.parseInt(val.trim(), DECIMAL_RADIX);
  if (Number.isFinite(sec) && sec > 0) {
    return Math.min(sec * MS_PER_SECOND, RETRY_AFTER_CAP_MS);
  }
  return 0;
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(signal.reason ?? new Error('Cancelled during secret Retry-After'));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function resolveProbeTarget(candidate: DeduplicatedCandidate, spec: SecretProviderSpec): string | null {
  if (spec.id === 'azure_sas') {
    return candidate.rawValue;
  }
  return spec.verifyUrl ?? null;
}

function checkPreConditions(
  deps: ValidateSecretsDeps,
  input: ValidateSecretsInput,
  candidate: DeduplicatedCandidate
): {
  spec?: SecretProviderSpec;
  probeUrl?: string;
  earlyResult?: SecretValidationItem;
} {
  const spec = getProviderSpec(candidate.provider);
  const findingId = `sec-${candidate.valueHash.slice(0, FINDING_ID_HEX_LEN)}`;
  const locations = Array.from(candidate.locations).sort();
  const executedAt = new Date().toISOString();

  if (!spec || !spec.supportsNetworkCheck || !input.onlineValidate) {
    return {
      earlyResult: {
        findingId,
        provider: candidate.provider,
        status: 'unverifiable',
        last4: candidate.last4,
        valueHash: candidate.valueHash,
        locations,
        blastRadius: candidate.blastRadius,
        reason: !input.onlineValidate
          ? 'Offline mode enabled; live provider validation skipped safely.'
          : 'Provider requires multi-part credentials or private DB protocol; marked unverifiable safely.',
        executedAt,
      },
    };
  }

  const probeUrl = resolveProbeTarget(candidate, spec);
  if (!probeUrl || !isHostAllowlistedForProvider(probeUrl, spec)) {
    return {
      earlyResult: {
        findingId,
        provider: candidate.provider,
        status: 'unverifiable',
        last4: candidate.last4,
        valueHash: candidate.valueHash,
        locations,
        blastRadius: candidate.blastRadius,
        reason: 'Verification URL host is outside provider allowlist; blocked safely.',
        executedAt,
      },
    };
  }

  const scopeDecision = deps.engine.isTargetAllowed(probeUrl);
  if (!scopeDecision.allowed) {
    return {
      earlyResult: {
        findingId,
        provider: candidate.provider,
        status: 'unverifiable',
        last4: candidate.last4,
        valueHash: candidate.valueHash,
        locations,
        blastRadius: candidate.blastRadius,
        probeHost: new URL(probeUrl).hostname,
        reason: `Out-of-scope verification host (${scopeDecision.reason}); marked unverifiable safely.`,
        executedAt,
      },
    };
  }

  return { spec, probeUrl };
}

async function validateSingleCandidate(
  deps: ValidateSecretsDeps,
  input: ValidateSecretsInput,
  candidate: DeduplicatedCandidate,
  transport: SecretTransportFn,
  parentSignal?: AbortSignal
): Promise<SecretValidationItem> {
  const pre = checkPreConditions(deps, input, candidate);
  if (pre.earlyResult) {
    return pre.earlyResult;
  }

  const spec = pre.spec!;
  const probeUrl = pre.probeUrl!;
  const findingId = `sec-${candidate.valueHash.slice(0, FINDING_ID_HEX_LEN)}`;
  const locations = Array.from(candidate.locations).sort();
  const probeHost = new URL(probeUrl).hostname;
  const executedAt = new Date().toISOString();

  const budget = createBudgetController({
    timeoutMs: KARO_BUDGETS.SECRET_PROBE_TIMEOUT_MS,
    parentSignal,
  });

  try {
    const reqSpec = {
      url: probeUrl,
      method: spec.verifyMethod ?? ('GET' as const),
      headers: spec.buildHeaders ? spec.buildHeaders(candidate.rawValue) : {},
      body: spec.buildBody ? spec.buildBody(candidate.rawValue) : undefined,
      signal: budget.signal,
    };
    let res = await transport(reqSpec);
    if (res.status === HTTP_TOO_MANY_REQUESTS) {
      const wait = parseRetryAfterMs(res.headers['retry-after']);
      await sleepAbortable(wait, budget.signal);
      res = await transport(reqSpec);
    }
    const status: SecretValidationStatus = mapHttpStatusToValidation(res.status, spec.id, res.body);
    return {
      findingId,
      provider: spec.id,
      status,
      last4: candidate.last4,
      valueHash: candidate.valueHash,
      locations,
      blastRadius: candidate.blastRadius,
      statusCode: res.status,
      probeHost,
      reason: redactSecrets(`Read-only provider verification returned HTTP ${res.status} (${status}).`),
      executedAt,
    };
  } catch (err) {
    throwIfAborted(parentSignal, 'secret-validate');
    const msg = err instanceof Error ? err.message : String(err);
    return {
      findingId,
      provider: spec.id,
      status: 'unverifiable',
      last4: candidate.last4,
      valueHash: candidate.valueHash,
      locations,
      blastRadius: candidate.blastRadius,
      probeHost,
      reason: redactSecrets(`Secret probe failed cleanly without failing build: ${msg}`),
      executedAt,
    };
  } finally {
    budget.dispose();
  }
}

async function runBoundedWorkerPool<T, R>(
  items: T[],
  concurrency: number,
  signal: AbortSignal | undefined,
  fn: (item: T) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIdx = 0;

  const worker = async (): Promise<void> => {
    while (nextIdx < items.length) {
      throwIfAborted(signal, 'secret-validate');
      const idx = nextIdx;
      nextIdx += 1;
      results[idx] = await fn(items[idx]!);
    }
  };

  const count = Math.max(1, Math.min(concurrency, items.length));
  await Promise.all(Array.from({ length: count }, () => worker()));
  return results;
}

function writeSecretReportArtifact(repoRoot: string, runId: string, report: SecretValidationReport): void {
  const safeId = SAFE_RUN_ID_RE.test(runId) ? runId : `secrets-${Date.now()}`;
  const dir = path.join(repoRoot, '.karo', 'secrets');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${safeId}.json`), JSON.stringify(report, null, 2), 'utf8');
}

export async function validateSecrets(
  deps: ValidateSecretsDeps,
  input: ValidateSecretsInput
): Promise<SecretValidationReport> {
  const { totalRaw, deduped } = collectCandidates(input);
  const transport = input.transport ?? defaultFetchTransport();
  const sortedCandidates = [...deduped].sort((a, b) => a.valueHash.localeCompare(b.valueHash));

  const items = await runBoundedWorkerPool(
    sortedCandidates,
    KARO_BUDGETS.SECRET_PROBE_CONCURRENCY,
    input.signal,
    (candidate) => validateSingleCandidate(deps, input, candidate, transport, input.signal)
  );

  const liveCount = items.filter((item) => item.status === 'live').length;
  const deadCount = items.filter((item) => item.status === 'dead').length;
  const unverifiableCount = items.filter((item) => item.status === 'unverifiable').length;
  const rateLimitedCount = items.filter((item) => item.status === 'rate_limited').length;

  const report: SecretValidationReport = {
    schemaVersion: 2,
    runId: input.runId ?? `secrets-${Date.now()}`,
    totalCandidates: totalRaw,
    dedupedCount: items.length,
    liveCount,
    deadCount,
    unverifiableCount,
    rateLimitedCount,
    items,
    executedAt: new Date().toISOString(),
  };

  writeSecretReportArtifact(deps.repoRoot, report.runId, report);
  deps.ledger.append({
    actor: input.actor ?? 'operator',
    action: 'secrets.validate',
    target: redactUrl(deps.repoRoot),
    decision: liveCount > 0 ? 'info' : 'allow',
    reason: `runId=${report.runId} deduped=${items.length} live=${liveCount} dead=${deadCount} unverifiable=${unverifiableCount} rateLimited=${rateLimitedCount}`,
  });
  deps.logger?.info('secrets.validate.completed', `Validated ${items.length} deduplicated secret(s)`, {
    runId: report.runId,
    liveCount,
    deadCount,
    unverifiableCount,
  });

  return report;
}
