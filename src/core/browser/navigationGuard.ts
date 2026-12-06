import dns from 'node:dns';
import net from 'node:net';
import type { AuditLedger } from '@core/audit/auditLedger';
import { isCloudMetadataTarget, isPrivateOrLoopbackIp, matchesTargetRule, type ScopeDecision, type ScopeEngine } from '@core/scope/scopeEngine';
import { redactUrl } from '@core/security/sanitizer';

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string }>>;

const ALLOWED_SCHEMES = new Set(['http:', 'https:']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECT_HOPS = 5;

const DANGEROUS_SELECTOR_RE = /[\0`{};\r\n]|<\s*script|javascript:|expression\s*\(/i;

async function defaultDnsLookup(hostname: string): Promise<Array<{ address: string }>> {
  return dns.promises.lookup(hostname, { all: true });
}

/** Strict CSS selector validator rejecting null bytes, inline script syntax, and control characters. */
export function validateSelector(selector: string): { ok: true; selector: string } | { ok: false; reason: string } {
  const trimmed = selector.trim();
  if (!trimmed || trimmed.length > 200) {
    return { ok: false, reason: 'Selector must be 1-200 characters.' };
  }
  if (DANGEROUS_SELECTOR_RE.test(trimmed)) {
    return { ok: false, reason: 'Rejected unsafe selector syntax (script/javascript/metacharacters).' };
  }
  return { ok: true, selector: trimmed };
}

/** Validates a single URL hop against HTTP(S)-only scheme, ScopeEngine rules, and DNS/CIDR private-IP checks. */
export async function validateNavigationHop(
  rawUrl: string,
  engine: ScopeEngine,
  dnsLookup: DnsLookupFn = defaultDnsLookup
): Promise<ScopeDecision & { origin?: string; parsedUrl?: URL; resolvedIps?: string[] }> {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { allowed: false, reason: 'Empty URL rejected.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { allowed: false, reason: `Malformed URL rejected: ${trimmed}` };
  }

  if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
    return { allowed: false, reason: `Blocked disallowed URI scheme '${parsed.protocol}'. Only HTTP(S) is allowed.` };
  }

  const scopeCheck = engine.isTargetAllowed(parsed.href);
  if (!scopeCheck.allowed) {
    return scopeCheck;
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const resolvedIps: string[] = [];
  if (net.isIP(host) !== 0) {
    resolvedIps.push(host);
  } else {
    let resolved: Array<{ address: string }>;
    try {
      resolved = await dnsLookup(host);
    } catch {
      return { allowed: false, reason: `DNS resolution failed fail-closed for host '${host}'.` };
    }
    if (resolved.length === 0) {
      return { allowed: false, reason: `DNS returned no records for '${host}'; blocked.` };
    }

    const config = engine.getConfig();
    for (const record of resolved) {
      if (isCloudMetadataTarget(record.address)) {
        return {
          allowed: false,
          reason: `Hard-blocked resolved cloud metadata IP (${record.address}) for ${host}.`,
        };
      }
      if (config.deniedTargets.some((d) => matchesTargetRule(record.address, d))) {
        return { allowed: false, reason: `Resolved IP ${record.address} matches deniedTargets.` };
      }
      if (isPrivateOrLoopbackIp(record.address) && !config.allowPrivateNetwork) {
        return {
          allowed: false,
          reason: `DNS rebinding / SSRF protection blocked resolved private/loopback IP (${record.address}) for ${host}.`,
        };
      }
      resolvedIps.push(record.address);
    }
  }

  return {
    allowed: true,
    reason: 'Navigation hop verified against scope and DNS/CIDR policy.',
    normalizedTarget: parsed.hostname.toLowerCase(),
    origin: parsed.origin,
    parsedUrl: parsed,
    resolvedIps,
  };
}

/** Checks iframe clicks: cross-origin frames must independently pass scope/DNS hop checks and require origin approval. */
export async function validateFrameOriginAccess(
  mainUrl: string,
  frameUrl: string,
  engine: ScopeEngine,
  dnsLookup: DnsLookupFn = defaultDnsLookup
): Promise<{ allowed: boolean; isCrossOrigin: boolean; frameOrigin?: string; reason: string }> {
  const mainCheck = await validateNavigationHop(mainUrl, engine, dnsLookup);
  if (!mainCheck.allowed || !mainCheck.origin) {
    return { allowed: false, isCrossOrigin: false, reason: mainCheck.reason };
  }
  const frameCheck = await validateNavigationHop(frameUrl, engine, dnsLookup);
  if (!frameCheck.allowed || !frameCheck.origin) {
    return {
      allowed: false,
      isCrossOrigin: true,
      frameOrigin: frameCheck.origin,
      reason: `Blocked out-of-scope iframe target: ${frameCheck.reason}`,
    };
  }
  return {
    allowed: true,
    isCrossOrigin: frameCheck.origin !== mainCheck.origin,
    frameOrigin: frameCheck.origin,
    reason: frameCheck.origin === mainCheck.origin ? 'Same-origin frame.' : `Cross-origin iframe verified in scope (${frameCheck.origin}).`,
  };
}

export async function fetchWithRedirectGuard(
  startUrl: string,
  engine: ScopeEngine,
  ledger: AuditLedger,
  opts: {
    fetchFn?: typeof fetch;
    dnsLookup?: DnsLookupFn;
    maxHops?: number;
    timeoutMs?: number;
  } = {}
): Promise<{ response: Response; finalUrl: string; hops: number }> {
  const fetchImpl = opts.fetchFn ?? fetch;
  const maxHops = Math.min(opts.maxHops ?? MAX_REDIRECT_HOPS, MAX_REDIRECT_HOPS);
  let currentUrl = startUrl;

  for (let hop = 0; hop <= maxHops; hop++) {
    const check = await validateNavigationHop(currentUrl, engine, opts.dnsLookup);
    ledger.append({
      actor: 'browser',
      action: hop === 0 ? 'http.hop' : 'http.redirect_hop',
      target: redactUrl(currentUrl),
      decision: check.allowed ? 'allow' : 'block',
      reason: check.reason,
    });
    if (!check.allowed) {
      throw new Error(`Scope blocked hop ${hop}: ${check.reason}`);
    }

    const res = await fetchImpl(currentUrl, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(opts.timeoutMs ?? 12_000),
    });

    if (REDIRECT_STATUSES.has(res.status)) {
      const loc = res.headers.get('location');
      if (!loc) {
        return { response: res, finalUrl: currentUrl, hops: hop };
      }
      if (hop >= maxHops) {
        ledger.append({
          actor: 'browser',
          action: 'http.redirect_hop',
          target: redactUrl(loc),
          decision: 'block',
          reason: `Exceeded max redirect hops (${maxHops}).`,
        });
        throw new Error(`Blocked redirect chain exceeding max ${maxHops} hops.`);
      }
      currentUrl = new URL(loc, currentUrl).href;
      continue;
    }

    return { response: res, finalUrl: currentUrl, hops: hop };
  }

  throw new Error('Redirect guard exhausted.');
}
