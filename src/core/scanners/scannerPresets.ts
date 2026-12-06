/**
 * Scoped scanner presets (httpx, nuclei).
 *
 * Security model: the model never supplies flags. Every argv token is either a fixed constant
 * from this module or a schema-validated value with a hard server-side cap. Targets are resolved
 * and scope-checked before launch, off-scope results are filtered out of the model payload, and
 * output is parsed into a strict whitelist of fields so raw HTTP response bodies never reach the
 * LLM. Everything here is pure (no fs, no spawn) so it can be unit-tested deterministically.
 */
import type { ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';

export const SCANNER_IDS = ['httpx', 'nuclei'] as const;
export type ScannerId = (typeof SCANNER_IDS)[number];

export const NUCLEI_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type NucleiSeverity = (typeof NUCLEI_SEVERITIES)[number];

export const SCANNER_LIMITS = {
  maxTargets: 20,
  defaultRateLimit: 10,
  maxRateLimit: 30,
  minTimeoutSec: 5,
  maxTimeoutSec: 60,
  defaultTimeoutSec: 10,
  defaultProcessTimeoutMs: 90_000,
  maxProcessTimeoutMs: 180_000,
  maxStdoutBytes: 2 * 1024 * 1024,
  maxStderrBytes: 64 * 1024,
  maxResultLines: 2_000,
  maxModelResults: 100,
  maxTargetLength: 2_048,
} as const;

export function isScannerId(value: unknown): value is ScannerId {
  return value === 'httpx' || value === 'nuclei';
}

/**
 * Accepts a host, host:port, or absolute http(s) URL and returns a normalized, fragment-free URL.
 * Userinfo is rejected so credentials never enter argv, logs, or evidence.
 */
export function normalizeScanTarget(raw: string): { ok: true; url: string } | { ok: false; reason: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, reason: 'Empty scan target rejected.' };
  if (trimmed.length > SCANNER_LIMITS.maxTargetLength) {
    return { ok: false, reason: `Scan target exceeds ${SCANNER_LIMITS.maxTargetLength} characters.` };
  }
  if (/[\s\0\r\n]/.test(trimmed)) {
    return { ok: false, reason: 'Scan target contains whitespace or control characters.' };
  }
  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, reason: 'Malformed scan target URL.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: `Blocked non-HTTP(S) scan target scheme '${parsed.protocol}'.` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'Scan targets with embedded credentials are rejected.' };
  }
  parsed.hash = '';
  return { ok: true, url: parsed.href };
}

/** Clamps model-provided knobs into the preset's hard bounds. */
export function clampScanOptions(input: { rateLimit?: number; timeoutSec?: number }): {
  rateLimit: number;
  timeoutSec: number;
} {
  const rate = Number.isFinite(input.rateLimit) ? Math.floor(input.rateLimit!) : SCANNER_LIMITS.defaultRateLimit;
  const timeout = Number.isFinite(input.timeoutSec) ? Math.floor(input.timeoutSec!) : SCANNER_LIMITS.defaultTimeoutSec;
  return {
    rateLimit: Math.min(Math.max(rate, 1), SCANNER_LIMITS.maxRateLimit),
    timeoutSec: Math.min(Math.max(timeout, SCANNER_LIMITS.minTimeoutSec), SCANNER_LIMITS.maxTimeoutSec),
  };
}

export function sanitizeSeverities(input: unknown): NucleiSeverity[] {
  if (!Array.isArray(input)) return [...NUCLEI_SEVERITIES];
  const out: NucleiSeverity[] = [];
  for (const value of input) {
    if (typeof value === 'string' && (NUCLEI_SEVERITIES as readonly string[]).includes(value.toLowerCase())) {
      const sev = value.toLowerCase() as NucleiSeverity;
      if (!out.includes(sev)) out.push(sev);
    }
  }
  return out.length > 0 ? out : [...NUCLEI_SEVERITIES];
}

export interface ScannerLaunchContext {
  targetFile: string;
  rateLimit: number;
  timeoutSec: number;
  severities: readonly NucleiSeverity[];
  /** Required for nuclei: an existing local templates directory; templates are never downloaded. */
  templatesDir?: string;
}

/**
 * Builds the complete argv for a preset. No caller-supplied string can become a flag: targets go
 * through `-l <file>`, and every other token is a literal below or a clamped number.
 */
export function buildScannerArgs(scanner: ScannerId, ctx: ScannerLaunchContext): string[] {
  const common = [
    '-l',
    ctx.targetFile,
    '-silent',
    '-no-color',
    '-disable-update-check',
    '-rate-limit',
    String(ctx.rateLimit),
    '-timeout',
    String(ctx.timeoutSec),
    '-retries',
    '1',
  ];

  if (scanner === 'httpx') {
    return ['-json', ...common, '-threads', '5', '-no-stdin'];
  }

  if (!ctx.templatesDir) {
    throw new Error('nuclei preset requires a local templates directory; refusing to launch.');
  }
  return [
    '-jsonl',
    ...common,
    // Interactsh callbacks would exfiltrate target data to a third-party OAST server.
    '-no-interactsh',
    // Redirects are not scope-checked inside nuclei, so they stay disabled.
    '-disable-redirects',
    '-concurrency',
    '5',
    '-severity',
    ctx.severities.join(','),
    '-t',
    ctx.templatesDir,
  ];
}

export interface ScanRecord {
  url?: string;
  host?: string;
  templateId?: string;
  templateName?: string;
  severity?: string;
  statusCode?: number;
  title?: string;
  error?: string;
  /** Minimized, redacted JSON for evidence; response/request bodies are never retained. */
  raw: string;
}

export interface ParsedScanOutput {
  records: ScanRecord[];
  parseErrors: number;
  truncated: boolean;
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function asNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function clip(value: string | undefined, max: number): string | undefined {
  return value ? value.slice(0, max) : undefined;
}

/** Maps one JSONL object to the strict field whitelist. Response/request bodies are never read. */
export function mapScanRecord(value: Record<string, unknown>): ScanRecord {
  const info = (value.info && typeof value.info === 'object' ? value.info : {}) as Record<string, unknown>;
  return {
    url: clip(asString(value.url) ?? asString(value['matched-at']), SCANNER_LIMITS.maxTargetLength),
    host: clip(asString(value.host) ?? asString(value.input), 512),
    templateId: clip(asString(value['template-id']) ?? asString(value.templateID), 120),
    templateName: clip(asString(info.name), 160),
    severity: clip(asString(info.severity) ?? asString(value.severity), 20),
    statusCode: asNumber(value.status_code) ?? asNumber(value['status-code']),
    title: clip(asString(value.title), 300),
    error: clip(asString(value.error), 300),
    raw: '',
  };
}

/**
 * Parses JSONL with a hard line cap. Each retained line is passed through URL/secret redaction
 * before it is stored as evidence; malformed lines are counted, never forwarded.
 */
export function parseScannerJsonl(text: string, opts: { maxLines?: number } = {}): ParsedScanOutput {
  const maxLines = Math.min(opts.maxLines ?? SCANNER_LIMITS.maxResultLines, SCANNER_LIMITS.maxResultLines);
  const records: ScanRecord[] = [];
  let parseErrors = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    if (records.length >= maxLines) {
      return { records, parseErrors, truncated: true };
    }
    try {
      const parsed = JSON.parse(line) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        parseErrors += 1;
        continue;
      }
      const mapped = mapScanRecord(parsed);
      mapped.raw = redactSecrets(
        JSON.stringify({
          url: mapped.url ? redactUrl(mapped.url) : undefined,
          host: mapped.host ? redactUrl(mapped.host) : undefined,
          templateId: mapped.templateId,
          templateName: mapped.templateName,
          severity: mapped.severity,
          statusCode: mapped.statusCode,
          title: mapped.title,
          error: mapped.error,
        })
      );
      records.push(mapped);
    } catch {
      parseErrors += 1;
    }
  }
  return { records, parseErrors, truncated: false };
}

export interface ScanResultSummary {
  url: string;
  host: string;
  statusCode?: number;
  title?: string;
  templateId?: string;
  templateName?: string;
  severity?: string;
  error?: string;
}

export interface ScanSummary {
  results: ScanResultSummary[];
  outOfScopeCount: number;
  omittedCount: number;
}

/**
 * Filters results to authorized scope using the synchronous string-level engine check. This is
 * deliberately not a DNS lookup: a scanner may return thousands of rows, and the launch-time
 * target validation already performed resolution checks. Anything not clearly in scope is counted
 * and withheld from the model.
 */
export function summarizeScanRecords(
  records: readonly ScanRecord[],
  engine: ScopeEngine,
  maxResults: number = SCANNER_LIMITS.maxModelResults
): ScanSummary {
  const results: ScanResultSummary[] = [];
  let outOfScopeCount = 0;
  let omittedCount = 0;

  for (const record of records) {
    const candidate = record.url ?? record.host;
    if (!candidate) {
      outOfScopeCount += 1;
      continue;
    }
    let decision;
    try {
      decision = engine.isTargetAllowed(candidate);
    } catch {
      decision = { allowed: false };
    }
    if (!decision.allowed) {
      outOfScopeCount += 1;
      continue;
    }
    if (results.length >= maxResults) {
      omittedCount += 1;
      continue;
    }
    let host: string;
    try {
      host = record.host
        ? redactUrl(record.host).slice(0, 200)
        : redactUrl(new URL(candidate).hostname).slice(0, 200);
    } catch {
      host = redactUrl(candidate).slice(0, 200);
    }
    results.push({
      url: redactUrl(candidate),
      host,
      statusCode: record.statusCode,
      title: record.title?.slice(0, 160),
      templateId: record.templateId?.slice(0, 120),
      templateName: record.templateName?.slice(0, 120),
      severity: record.severity?.slice(0, 20),
      error: record.error?.slice(0, 160),
    });
  }

  return { results, outOfScopeCount, omittedCount };
}
