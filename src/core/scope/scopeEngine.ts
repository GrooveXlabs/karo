import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import type { AccessMode, ScopeConfig } from '@shared/schemas';

export interface ScopeDecision {
  allowed: boolean;
  reason: string;
  normalizedTarget?: string;
}

export interface CommandEvaluation {
  allowed: boolean;
  executable?: string;
  args?: string[];
  reason: string;
}

const DISALLOWED_SHELL_TOKENS = ['&&', '||', ';', '|', '`', '$(', '>', '<', '\n', '\r'];

const NETWORK_TOOLS = new Set([
  'curl',
  'wget',
  'nmap',
  'nuclei',
  'ffuf',
  'gobuster',
  'sqlmap',
  'ssh',
  'nc',
  'ncat',
  'hydra',
  'dig',
  'httpx',
]);

const SAFE_READ_COMMANDS = new Set([
  'ls',
  'dir',
  'cat',
  'type',
  'git',
  'node',
  'npm',
  'npx',
  'python',
  'pytest',
  'vitest',
  'rg',
  'grep',
  'find',
  'echo',
  'pwd',
]);

const HARD_BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'fd00:ec2::254',
  'metadata.google.internal',
  'metadata.goog',
]);

function ipv4ToInt(ip: string): number | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return null;
  return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0;
}

/** Strips brackets/zone IDs and converts IPv4-mapped IPv6 (e.g. ::ffff:169.254.169.254 or ::ffff:a9fe:a9fe) to dotted IPv4. */
export function normalizeIpOrHost(host: string): string {
  const withoutZone = host.replace(/^\[|\]$/g, '').split('%')[0]!.replace(/\.$/, '').toLowerCase();
  const mappedDotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(withoutZone);
  if (mappedDotted?.[1]) return mappedDotted[1];
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(withoutZone);
  if (mappedHex?.[1] && mappedHex[2]) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return withoutZone;
}

export function isCloudMetadataTarget(host: string): boolean {
  const clean = normalizeIpOrHost(host);
  return HARD_BLOCKED_METADATA_HOSTS.has(clean);
}

export function isPrivateOrLoopbackIp(host: string): boolean {
  const clean = normalizeIpOrHost(host);
  if (isCloudMetadataTarget(clean)) return true;
  if (clean === 'localhost' || clean === '::1' || clean === '::') return true;
  if (clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd')) return true;
  const int = ipv4ToInt(clean);
  if (int === null) return false;
  const first = (int >>> 24) & 0xff;
  const second = (int >>> 16) & 0xff;
  if (first === 10 || first === 127 || first === 0) return true;
  if (first === 169 && second === 254) return true; // cloud metadata 169.254.0.0/16
  if (first === 172 && second >= 16 && second <= 31) return true;
  if (first === 192 && second === 168) return true;
  if (first === 100 && second >= 64 && second <= 127) return true;
  return false;
}

function matchCidr(ip: string, cidr: string): boolean {
  const cleanIp = normalizeIpOrHost(ip);
  const ipVersion = net.isIP(cleanIp);
  if (ipVersion === 0) return false;

  const slash = cidr.lastIndexOf('/');
  if (slash <= 0) return false;
  const netAddr = normalizeIpOrHost(cidr.slice(0, slash));
  const netVersion = net.isIP(netAddr);
  if (netVersion === 0) return false;

  const prefix = Number(cidr.slice(slash + 1));
  if (!Number.isInteger(prefix)) return false;
  if (netVersion === 4 && (prefix < 0 || prefix > 32)) return false;
  if (netVersion === 6 && (prefix < 0 || prefix > 128)) return false;

  try {
    const list = new net.BlockList();
    list.addSubnet(netAddr, prefix, netVersion === 6 ? 'ipv6' : 'ipv4');
    return list.check(cleanIp, ipVersion === 6 ? 'ipv6' : 'ipv4');
  } catch {
    return false;
  }
}

function extractHost(targetOrUrl: string): { host: string; scheme?: string } | null {
  const trimmed = targetOrUrl.trim();
  if (!trimmed) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return { host: parsed.hostname.toLowerCase(), scheme: parsed.protocol };
      }
      return { host: parsed.hostname.toLowerCase(), scheme: parsed.protocol };
    } catch {
      return null;
    }
  }
  const withoutPort = trimmed.split('/')[0]?.split(':')[0]?.toLowerCase() ?? '';
  return withoutPort ? { host: withoutPort } : null;
}

const CIDR_RE = /^[^\s/]+\/\d{1,3}$/;

/** Matches a host or IP against an exact, wildcard, or IPv4/IPv6 CIDR scope rule. */
export function matchesTargetRule(host: string, rawRule: string): boolean {
  const rule = rawRule.trim().toLowerCase();
  if (!rule) return false;
  if (CIDR_RE.test(rule)) {
    return matchCidr(host, rule);
  }
  const ruleHost = extractHost(rule)?.host ?? rule;
  if (ruleHost.startsWith('*.')) {
    const suffix = ruleHost.slice(2);
    return host.endsWith(`.${suffix}`) && host.length > suffix.length + 1;
  }
  return normalizeIpOrHost(host) === normalizeIpOrHost(ruleHost);
}

/** Tokenizes a single shell-free command line; rejects unbalanced quotes or command chaining. */
export function tokenizeCommand(commandLine: string): { ok: true; tokens: string[] } | { ok: false; reason: string } {
  for (const bad of DISALLOWED_SHELL_TOKENS) {
    if (commandLine.includes(bad)) {
      return { ok: false, reason: `Disallowed shell metacharacter (${bad.trim() || 'newline'}) rejected.` };
    }
  }
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < commandLine.length; i++) {
    const ch = commandLine[i]!;
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (quote !== null) {
    return { ok: false, reason: 'Unbalanced quotes in command; rejected fail-closed.' };
  }
  if (current.length > 0) tokens.push(current);
  if (tokens.length === 0) return { ok: false, reason: 'Empty command.' };
  return { ok: true, tokens };
}

/** Canonicalizes a path and confirms it stays strictly inside rootDir (protects against ../ and symlink escapes). */
export function checkDirectoryContainment(rootDir: string, candidatePath: string): ScopeDecision {
  if (!candidatePath || candidatePath.includes('\0')) {
    return { allowed: false, reason: 'Null byte or empty path rejected.' };
  }
  const resolvedRoot = fs.existsSync(rootDir) ? fs.realpathSync(rootDir) : path.resolve(rootDir);
  const joined = path.isAbsolute(candidatePath)
    ? path.resolve(candidatePath)
    : path.resolve(resolvedRoot, candidatePath);

  let canonicalTarget = joined;
  if (fs.existsSync(joined)) {
    canonicalTarget = fs.realpathSync(joined);
  } else {
    let probe = path.dirname(joined);
    const tail: string[] = [path.basename(joined)];
    while (!fs.existsSync(probe)) {
      const parent = path.dirname(probe);
      if (parent === probe) break;
      tail.unshift(path.basename(probe));
      probe = parent;
    }
    const base = fs.existsSync(probe) ? fs.realpathSync(probe) : path.resolve(probe);
    canonicalTarget = path.join(base, ...tail);
  }

  const rel = path.relative(resolvedRoot, canonicalTarget);
  const inside = rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  if (!inside) {
    return { allowed: false, reason: `Path escapes root boundary: ${candidatePath}` };
  }
  return { allowed: true, reason: 'Within allowed directory boundary.', normalizedTarget: canonicalTarget };
}

export class ScopeEngine {
  constructor(private readonly config: ScopeConfig) {}

  getConfig(): ScopeConfig {
    return this.config;
  }

  /** Canonicalizes a path and confirms it stays strictly inside repoRoot (protects against ../ and symlink escapes). */
  checkRepoPath(candidatePath: string): ScopeDecision {
    return checkDirectoryContainment(this.config.repoRoot, candidatePath);
  }

  /** Evaluates a URL, hostname, or IP against deniedTargets -> SSRF rules -> allowedTargets. */
  isTargetAllowed(targetOrUrl: string): ScopeDecision {
    const parsed = extractHost(targetOrUrl);
    if (!parsed) {
      return { allowed: false, reason: 'Malformed target or URL.' };
    }
    if (parsed.scheme && parsed.scheme !== 'http:' && parsed.scheme !== 'https:') {
      return { allowed: false, reason: `Blocked non-HTTP(S) scheme: ${parsed.scheme}` };
    }

    const host = normalizeIpOrHost(parsed.host);

    if (isCloudMetadataTarget(host)) {
      return {
        allowed: false,
        reason: `Hard-blocked cloud metadata target (${host}).`,
        normalizedTarget: host,
      };
    }

    for (const denied of this.config.deniedTargets) {
      if (matchesTargetRule(host, denied)) {
        return { allowed: false, reason: `Matched explicit deny rule (${denied}).`, normalizedTarget: host };
      }
    }

    const explicitlyAllowed = this.config.allowedTargets.some((rule) => matchesTargetRule(host, rule));
    if (isPrivateOrLoopbackIp(host) && !this.config.allowPrivateNetwork && !explicitlyAllowed) {
      return {
        allowed: false,
        reason: `Blocked private/loopback SSRF target (${host}); allowPrivateNetwork is false.`,
        normalizedTarget: host,
      };
    }

    if (this.config.allowedTargets.length === 0) {
      return {
        allowed: false,
        reason: 'No allowedTargets configured in scope; deny-by-default.',
        normalizedTarget: host,
      };
    }

    if (!explicitlyAllowed) {
      return {
        allowed: false,
        reason: `Target ${host} is outside allowedTargets.`,
        normalizedTarget: host,
      };
    }

    return { allowed: true, reason: 'Matched authorized engagement scope.', normalizedTarget: host };
  }

  /** Checks whether a CLI command is allowed under the current AccessMode and engagement scope. */
  evaluateCommand(commandLine: string, mode: AccessMode): CommandEvaluation {
    const tokenized = tokenizeCommand(commandLine);
    if (!tokenized.ok) {
      return { allowed: false, reason: tokenized.reason };
    }
    const [exeRaw, ...args] = tokenized.tokens;
    const exe = path.basename(exeRaw!).toLowerCase().replace(/\.exe$/, '');

    if (mode === 'read-only') {
      const readAllowedGit = exe === 'git' && ['status', 'diff', 'log', 'branch', 'show'].includes(args[0] ?? '');
      if (!SAFE_READ_COMMANDS.has(exe) || (exe === 'git' && !readAllowedGit) || exe === 'npm' || exe === 'npx') {
        return { allowed: false, reason: `Access mode 'read-only' blocks write/network command '${exe}'.` };
      }
    }

    // Check every URL or host-looking argument against target scope.
    for (const arg of args) {
      if (arg.startsWith('-')) continue;
      if (/^https?:\/\//i.test(arg) || /^[a-zA-Z]+:\/\//.test(arg)) {
        const res = this.isTargetAllowed(arg);
        if (!res.allowed) return { allowed: false, reason: res.reason };
      } else if (NETWORK_TOOLS.has(exe) && (net.isIP(arg) !== 0 || /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(arg))) {
        const res = this.isTargetAllowed(arg);
        if (!res.allowed) return { allowed: false, reason: res.reason };
      } else if ((arg.includes('/') || arg.includes('\\') || arg.startsWith('..')) && mode !== 'full') {
        const pRes = this.checkRepoPath(arg);
        if (!pRes.allowed) return { allowed: false, reason: pRes.reason };
      }
    }

    if (NETWORK_TOOLS.has(exe) && mode === 'read-only') {
      return { allowed: false, reason: `Access mode 'read-only' blocks active network scanner '${exe}'.` };
    }

    return { allowed: true, executable: exeRaw!, args, reason: 'Command verified against scope & access mode.' };
  }
}
