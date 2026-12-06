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

export const SCANNER_IDS = ['httpx', 'nuclei', 'ffuf', 'nmap'] as const;
export type ScannerId = (typeof SCANNER_IDS)[number];

export const FFUF_LIMITS = {
  maxRateLimit: 20,
  maxThreads: 10,
  maxWordlistLines: 5_000,
  maxWordlistBytes: 5 * 1024 * 1024,
} as const;

export const NMAP_LIMITS = {
  maxHosts: 16,
  maxPorts: 100,
  maxRate: 50,
  hostTimeoutSec: 15,
} as const;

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
  return value === 'httpx' || value === 'nuclei' || value === 'ffuf' || value === 'nmap';
}

/** Ensures ffuf FUZZ placeholder is strictly in path/query, never scheme/host/port. */
export function normalizeFfufTarget(raw: string): { ok: true; url: string } | { ok: false; reason: string } {
  const base = normalizeScanTarget(raw);
  if (!base.ok) return base;
  const parsed = new URL(base.url);
  if (parsed.hostname.toUpperCase().includes('FUZZ')) {
    return { ok: false, reason: 'FUZZ placeholder is forbidden in scheme, host, or port.' };
  }
  if (!parsed.pathname.includes('FUZZ') && !parsed.search.includes('FUZZ')) {
    parsed.pathname = parsed.pathname.endsWith('/') ? `${parsed.pathname}FUZZ` : `${parsed.pathname}/FUZZ`;
  }
  return { ok: true, url: parsed.toString() };
}

/** Parses comma-separated port numbers/ranges and enforces total expanded port count <= 100. */
export function expandBoundedPorts(spec: string): { ok: true; portsArg: string; count: number } | { ok: false; reason: string } {
  const trimmed = spec.trim();
  if (!trimmed) return { ok: false, reason: 'Empty port specification.' };
  const parts = trimmed.split(',').map((p) => p.trim()).filter(Boolean);
  let total = 0;
  for (const part of parts) {
    const rangeMatch = /^(\d{1,5})-(\d{1,5})$/.exec(part);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (start < 1 || end > 65535 || start > end) {
        return { ok: false, reason: `Invalid port range '${part}'.` };
      }
      total += end - start + 1;
    } else if (/^\d{1,5}$/.test(part)) {
      const port = Number(part);
      if (port < 1 || port > 65535) {
        return { ok: false, reason: `Invalid port '${part}'.` };
      }
      total += 1;
    } else {
      return { ok: false, reason: `Malformed port token '${part}'.` };
    }
    if (total > NMAP_LIMITS.maxPorts) {
      return { ok: false, reason: `Expanded port count exceeds cap of ${NMAP_LIMITS.maxPorts}.` };
    }
  }
  return { ok: true, portsArg: parts.join(','), count: total };
}

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, oct) => ((acc << 8) + Number(oct)) >>> 0, 0);
}

function intToIpv4(num: number): string {
  return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255].join('.');
}

/** Normalizes nmap hostnames, IPs, and /28-/32 IPv4 CIDRs into individual targets (<= 16 hosts). */
export function normalizeNmapTargets(rawTargets: string[]): { ok: true; targets: string[] } | { ok: false; reason: string } {
  const expanded: string[] = [];
  for (const raw of rawTargets) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (trimmed.includes('://') || trimmed.includes('@')) {
      return { ok: false, reason: `nmap target must be a hostname, IP, or /28-/32 CIDR (got '${trimmed}').` };
    }
    const cidrMatch = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(trimmed);
    if (cidrMatch) {
      const prefix = Number(cidrMatch[2]);
      if (prefix < 28 || prefix > 32) {
        return { ok: false, reason: `nmap CIDR '${trimmed}' must be /28 to /32 (max 16 hosts).` };
      }
      const baseInt = ipv4ToInt(cidrMatch[1] ?? '0.0.0.0');
      const count = 1 << (32 - prefix);
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
      const network = (baseInt & mask) >>> 0;
      for (let i = 0; i < count; i += 1) {
        expanded.push(intToIpv4((network + i) >>> 0));
      }
    } else {
      expanded.push(trimmed.toLowerCase());
    }
    if (expanded.length > NMAP_LIMITS.maxHosts) {
      return { ok: false, reason: `Expanded nmap targets exceed cap of ${NMAP_LIMITS.maxHosts} hosts.` };
    }
  }
  if (expanded.length === 0) {
    return { ok: false, reason: 'At least one valid nmap target is required.' };
  }
  return { ok: true, targets: Array.from(new Set(expanded)) };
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
  /** Required for nuclei templates dir, ffuf wordlist file path, or nmap bounded port spec. */
  templatesDir?: string;
  /** Pass -6 for IPv6-only nmap invocations (never mixed with IPv4). */
  nmapIpv6?: boolean;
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

  if (scanner === 'ffuf') {
    if (!ctx.templatesDir) {
      throw new Error('ffuf preset requires a validated wordlist file path.');
    }
    const rate = Math.min(ctx.rateLimit, FFUF_LIMITS.maxRateLimit);
    // Omit -r intentionally so ffuf never follows unvalidated redirects.
    return [
      '-u',
      ctx.targetFile,
      '-w',
      ctx.templatesDir,
      '-X',
      'GET',
      '-rate',
      String(rate),
      '-t',
      String(FFUF_LIMITS.maxThreads),
      '-timeout',
      String(ctx.timeoutSec),
      '-json',
      '-s',
    ];
  }

  if (scanner === 'nmap') {
    const args = ['-sT', '-n', '-Pn', '--max-rate', String(NMAP_LIMITS.maxRate), '--host-timeout', `${NMAP_LIMITS.hostTimeoutSec}s`, '-oX', '-'];
    if (ctx.nmapIpv6) {
      args.push('-6');
    }
    if (ctx.templatesDir) {
      args.push('-p', ctx.templatesDir);
    } else {
      args.push('--top-ports', '100');
    }
    args.push('-iL', ctx.targetFile);
    return args;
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
  maxResults: number = SCANNER_LIMITS.maxModelResults,
  ipToHostMap?: Map<string, string>
): ScanSummary {
  const results: ScanResultSummary[] = [];
  let outOfScopeCount = 0;
  let omittedCount = 0;

  for (const record of records) {
    const rawCandidate = record.url ?? record.host;
    if (!rawCandidate) {
      outOfScopeCount += 1;
      continue;
    }
    const candidate = ipToHostMap?.get(rawCandidate) ?? rawCandidate;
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

/**
 * Pure-TS bounded nmap XML extractor. Rejects DOCTYPE/ENTITY declarations before parsing
 * and extracts only whitelisted host/address/port/state/service fields.
 */
export function parseNmapXml(xml: string, ipToHostMap?: Map<string, string>): ScanRecord[] {
  if (/<!(?:DOCTYPE|ENTITY)\b/i.test(xml)) {
    throw new Error('Rejected nmap XML containing DOCTYPE or ENTITY declaration.');
  }
  const records: ScanRecord[] = [];
  const hostBlocks = xml.match(/<host\b[\s\S]*?<\/host>/gi) ?? [];
  for (const block of hostBlocks) {
    if (records.length >= SCANNER_LIMITS.maxResultLines) break;
    const addrMatch = /<address\b[^>]*addr="([^"]+)"/i.exec(block);
    const rawAddr = addrMatch?.[1]?.trim();
    if (!rawAddr) continue;
    const mappedHost = ipToHostMap?.get(rawAddr) ?? rawAddr;
    const portMatches = block.matchAll(/<port\b[^>]*protocol="([^"]+)"[^>]*portid="(\d+)"[^>]*>[\s\S]*?<state\b[^>]*state="([^"]+)"(?:[\s\S]*?<service\b[^>]*name="([^"]*)")?/gi);
    let anyPort = false;
    for (const pm of portMatches) {
      if (records.length >= SCANNER_LIMITS.maxResultLines) break;
      anyPort = true;
      const proto = pm[1];
      const portId = pm[2];
      const state = pm[3];
      const service = pm[4] ?? 'unknown';
      const summary = `${proto}/${portId} ${state} (${service})`;
      records.push({
        host: redactUrl(mappedHost).slice(0, 200),
        templateId: `nmap-${proto}-${portId}`,
        templateName: service.slice(0, 80),
        severity: state === 'open' ? 'info' : undefined,
        title: summary.slice(0, 160),
        raw: redactSecrets(JSON.stringify({ host: mappedHost, addr: rawAddr, proto, port: Number(portId), state, service })),
      });
    }
    if (!anyPort) {
      records.push({
        host: redactUrl(mappedHost).slice(0, 200),
        title: `host:${mappedHost} (no open ports parsed)`,
        raw: redactSecrets(JSON.stringify({ host: mappedHost, addr: rawAddr, ports: [] })),
      });
    }
  }
  return records;
}
