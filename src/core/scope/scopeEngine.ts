import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { domainToASCII } from 'node:url';
import type { AccessMode, ScopeConfig } from '@shared/schemas';

export type ScopeReasonCode =
  | 'OK'
  | 'MALFORMED'
  | 'TOO_LONG'
  | 'SCHEME_NOT_ALLOWED'
  | 'NOT_IN_SCOPE'
  | 'APEX_NOT_LISTED'
  | 'PORT_NOT_ALLOWED'
  | 'PATH_NOT_ALLOWED'
  | 'DOUBLE_ENCODED_PATH'
  | 'PATH_TRAVERSAL'
  | 'IP_OUTSIDE_CIDR'
  | 'PRIVATE_OR_LOOPBACK'
  | 'CLOUD_METADATA'
  | 'EXPLICIT_DENY'
  | 'HOMOGRAPH_SUSPECT'
  | 'AMBIGUOUS';

export type ScopedTarget = string & { readonly __karoScopedTarget: unique symbol };

export interface ScopeDecision {
  allowed: boolean;
  reason: string;
  reasonCode?: ScopeReasonCode;
  normalizedTarget?: string;
  scopedTarget?: ScopedTarget;
  warnings?: ScopeReasonCode[];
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

/** Strips brackets/zone IDs and converts IPv4-mapped IPv6 (e.g. ::ffff:169.254.169.254 or ::ffff:a9fe:a9fe) to dotted IPv4. Strictly idempotent. */
export function normalizeIpOrHost(host: string): string {
  let clean = host.split('%')[0]!.trim().toLowerCase();
  for (let i = 0; i < 4; i++) {
    const next = clean
      .replace(/[.\s]+$/, '')
      .replace(/^\[+|\]+$/g, '')
      .replace(/[.\s]+$/, '')
      .trim();
    if (next === clean) break;
    clean = next;
  }
  const mappedDotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(clean);
  if (mappedDotted?.[1]) return mappedDotted[1];
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(clean);
  if (mappedHex?.[1] && mappedHex[2]) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return clean;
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

const UNSAFE_SCHEME_RE = /^(javascript|data|vbscript|file|ftp|gopher|blob|about):/i;
const DOUBLE_PERCENT_RE = /%25[0-9a-fA-F]{2}/;

interface ParsedTargetParts {
  ok: true;
  host: string;
  port?: number;
  scheme?: string;
  warnings: ScopeReasonCode[];
}

interface ParsedTargetError {
  ok: false;
  reasonCode: ScopeReasonCode;
  reason: string;
}

function validatePathSafety(pathnameAndQuery: string): ParsedTargetError | null {
  if (DOUBLE_PERCENT_RE.test(pathnameAndQuery)) {
    return { ok: false, reasonCode: 'DOUBLE_ENCODED_PATH', reason: 'Double-percent-encoded path sequence rejected.' };
  }
  const pathOnly = pathnameAndQuery.split(/[?#]/)[0] ?? '';
  let decodedOnce = pathOnly;
  try {
    decodedOnce = decodeURIComponent(pathOnly);
  } catch {
    return { ok: false, reasonCode: 'MALFORMED', reason: 'Malformed percent-encoding in target path.' };
  }
  if (decodedOnce.includes('\0') || decodedOnce.includes('\\')) {
    return { ok: false, reasonCode: 'MALFORMED', reason: 'Null byte or backslash in target path rejected.' };
  }
  const segments = decodedOnce.split('/');
  if (segments.some((seg) => seg === '..')) {
    return { ok: false, reasonCode: 'PATH_TRAVERSAL', reason: 'Path traversal segment (/../) in target URL rejected.' };
  }
  return null;
}

function validateAndNormalizeHostname(rawHost: string): { ok: true; host: string; warnings: ScopeReasonCode[] } | ParsedTargetError {
  const trimmed = rawHost.trim();
  if (!trimmed) return { ok: false, reasonCode: 'MALFORMED', reason: 'Empty hostname.' };
  if (trimmed === '*') return { ok: false, reasonCode: 'AMBIGUOUS', reason: 'Bare wildcard * rejected as ambiguous.' };
  if (trimmed.includes('..') || trimmed.startsWith('.')) {
    return { ok: false, reasonCode: 'MALFORMED', reason: 'Empty DNS label or repeated dots (..) rejected.' };
  }
  const singleTrailing = trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;
  if (!singleTrailing || singleTrailing.endsWith('.')) {
    return { ok: false, reasonCode: 'MALFORMED', reason: 'Malformed trailing dot in hostname.' };
  }

  const normalizedIp = normalizeIpOrHost(singleTrailing);
  if (net.isIP(normalizedIp) !== 0) {
    return { ok: true, host: normalizedIp, warnings: [] };
  }

  const warnings: ScopeReasonCode[] = [];
  const ascii = domainToASCII(singleTrailing.toLowerCase());
  if (!ascii) {
    return { ok: false, reasonCode: 'MALFORMED', reason: 'Invalid IDN/hostname syntax.' };
  }
  if (ascii.length > 253) {
    return { ok: false, reasonCode: 'TOO_LONG', reason: `Hostname exceeds 253 characters (${ascii.length}).` };
  }
  const labels = ascii.split('.');
  if (labels.some((label) => label.length === 0 || label.length > 63 || !/^[a-z0-9_-]+$/.test(label))) {
    return { ok: false, reasonCode: 'MALFORMED', reason: 'Invalid DNS label characters or label > 63 bytes.' };
  }
  if (labels.some((label) => label.startsWith('xn--')) || ascii !== singleTrailing.toLowerCase()) {
    warnings.push('HOMOGRAPH_SUSPECT');
  }
  return { ok: true, host: ascii, warnings };
}

function parseAuthorityString(rawAuthority: string): { ok: true; hostRaw: string; port?: number } | ParsedTargetError {
  if (!rawAuthority) return { ok: false, reasonCode: 'MALFORMED', reason: 'Empty authority.' };
  if (rawAuthority.includes('\\')) {
    return { ok: false, reasonCode: 'AMBIGUOUS', reason: 'Backslash in authority rejected (parser ambiguity).' };
  }

  // Strip userinfo carefully so user:pw@example.com resolves to example.com rather than splitting on ":".
  let hostPort = rawAuthority;
  const atCount = (rawAuthority.match(/@/g) ?? []).length;
  if (atCount > 1) {
    return { ok: false, reasonCode: 'AMBIGUOUS', reason: 'Multiple @ characters in authority rejected.' };
  }
  if (atCount === 1) {
    hostPort = rawAuthority.slice(rawAuthority.indexOf('@') + 1);
    if (!hostPort) return { ok: false, reasonCode: 'MALFORMED', reason: 'Empty host after @.' };
  }

  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']');
    if (closeIdx === -1) return { ok: false, reasonCode: 'MALFORMED', reason: 'Unclosed IPv6 bracket.' };
    const inner = hostPort.slice(1, closeIdx);
    const rest = hostPort.slice(closeIdx + 1);
    if (net.isIP(normalizeIpOrHost(inner)) !== 6) {
      return { ok: false, reasonCode: 'MALFORMED', reason: 'Invalid bracketed IPv6 address.' };
    }
    if (!rest) return { ok: true, hostRaw: inner };
    if (!rest.startsWith(':') || !/^\:\d{1,5}$/.test(rest)) {
      return { ok: false, reasonCode: 'MALFORMED', reason: 'Invalid port suffix after IPv6 address.' };
    }
    const port = Number(rest.slice(1));
    if (port < 1 || port > 65535) return { ok: false, reasonCode: 'PORT_NOT_ALLOWED', reason: `Invalid port: ${port}` };
    return { ok: true, hostRaw: inner, port };
  }

  // Unbracketed IPv6 literal (e.g. ::1, fe80::1%eth0, ::ffff:169.254.169.254) contains 2+ colons.
  const colonMatches = hostPort.match(/:/g);
  if (colonMatches && colonMatches.length >= 2) {
    const normalized = normalizeIpOrHost(hostPort);
    if (net.isIP(normalized) !== 0) {
      return { ok: true, hostRaw: normalized };
    }
    return { ok: false, reasonCode: 'MALFORMED', reason: 'Malformed IPv6 or multi-colon host.' };
  }

  if (colonMatches && colonMatches.length === 1) {
    const idx = hostPort.indexOf(':');
    const h = hostPort.slice(0, idx);
    const pStr = hostPort.slice(idx + 1);
    if (!/^\d{1,5}$/.test(pStr)) {
      return { ok: false, reasonCode: 'MALFORMED', reason: 'Non-numeric port in host.' };
    }
    const port = Number(pStr);
    if (port < 1 || port > 65535) {
      return { ok: false, reasonCode: 'PORT_NOT_ALLOWED', reason: `Invalid port: ${port}` };
    }
    return { ok: true, hostRaw: h, port };
  }

  return { ok: true, hostRaw: hostPort };
}

function parseTargetInput(targetOrUrl: string): ParsedTargetParts | ParsedTargetError {
  if (/[\0\r\n\t]/.test(targetOrUrl)) {
    return { ok: false, reasonCode: 'MALFORMED', reason: 'Control characters in target rejected.' };
  }
  const trimmed = targetOrUrl.trim();
  if (!trimmed || /\s/.test(trimmed)) {
    return { ok: false, reasonCode: 'MALFORMED', reason: 'Empty or whitespace-containing target rejected.' };
  }

  const hasSchemeSlashes = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  if (!hasSchemeSlashes && UNSAFE_SCHEME_RE.test(trimmed)) {
    const scheme = trimmed.slice(0, trimmed.indexOf(':') + 1).toLowerCase();
    return { ok: false, reasonCode: 'SCHEME_NOT_ALLOWED', reason: `Blocked non-HTTP(S) scheme: ${scheme}` };
  }

  if (hasSchemeSlashes) {
    const afterScheme = trimmed.slice(trimmed.indexOf('://') + 3);
    const sepIdx = afterScheme.search(/[/?#]/);
    const rawAuth = sepIdx === -1 ? afterScheme : afterScheme.slice(0, sepIdx);
    const rawPath = sepIdx === -1 ? '' : afterScheme.slice(sepIdx);

    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { ok: false, reasonCode: 'MALFORMED', reason: 'Malformed URL.' };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, reasonCode: 'SCHEME_NOT_ALLOWED', reason: `Blocked non-HTTP(S) scheme: ${parsed.protocol}` };
    }
    if (rawAuth.includes('\\') || rawAuth.includes('..') || (rawAuth.match(/@/g) ?? []).length > 1) {
      return { ok: false, reasonCode: 'AMBIGUOUS', reason: 'Ambiguous or malformed authority in URL.' };
    }
    const pathErr = validatePathSafety(rawPath);
    if (pathErr) return pathErr;

    const cleanHost = parsed.hostname;
    const hostCheck = validateAndNormalizeHostname(cleanHost);
    if (!hostCheck.ok) return hostCheck;
    const port = parsed.port ? Number(parsed.port) : undefined;
    return { ok: true, host: hostCheck.host, port, scheme: parsed.protocol, warnings: hostCheck.warnings };
  }

  const sepIdx = trimmed.search(/[/?#]/);
  const rawAuth = sepIdx === -1 ? trimmed : trimmed.slice(0, sepIdx);
  const rawPath = sepIdx === -1 ? '' : trimmed.slice(sepIdx);
  if (rawPath) {
    const pathErr = validatePathSafety(rawPath);
    if (pathErr) return pathErr;
  }

  const auth = parseAuthorityString(rawAuth);
  if (!auth.ok) return auth;

  // Canonicalize numeric/octal/hex IPv4 obfuscations via WHATWG URL when not already IPv6.
  let canonicalInput = auth.hostRaw;
  if (!canonicalInput.includes(':') && /^(0x[0-9a-f]+|0[0-7]+|\d+)(\.(0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$/i.test(canonicalInput)) {
    try {
      canonicalInput = new URL(`http://${canonicalInput}`).hostname;
    } catch {
      return { ok: false, reasonCode: 'MALFORMED', reason: 'Invalid numeric IPv4 literal.' };
    }
  }

  const hostCheck = validateAndNormalizeHostname(canonicalInput);
  if (!hostCheck.ok) return hostCheck;
  return { ok: true, host: hostCheck.host, port: auth.port, warnings: hostCheck.warnings };
}

function extractHost(targetOrUrl: string): { host: string; scheme?: string } | null {
  const parsed = parseTargetInput(targetOrUrl);
  if (!parsed.ok) return null;
  return { host: parsed.host, scheme: parsed.scheme };
}

const CIDR_RE = /^[^\s/]+\/\d{1,3}$/;

/** Matches a host or IP against an exact, wildcard, or IPv4/IPv6 CIDR scope rule. */
export function matchesTargetRule(host: string, rawRule: string): boolean {
  const rule = rawRule.trim().toLowerCase();
  if (!rule) return false;
  if (CIDR_RE.test(rule)) {
    return matchCidr(host, rule);
  }
  const cleanTarget = normalizeIpOrHost(host);
  if (rule.startsWith('*.')) {
    const suffix = normalizeIpOrHost(rule.slice(2));
    return cleanTarget.endsWith(`.${suffix}`) && cleanTarget.length > suffix.length + 1;
  }
  const ruleHost = extractHost(rule)?.host ?? normalizeIpOrHost(rule);
  if (ruleHost.startsWith('*.')) {
    const suffix = ruleHost.slice(2);
    return cleanTarget.endsWith(`.${suffix}`) && cleanTarget.length > suffix.length + 1;
  }
  return cleanTarget === normalizeIpOrHost(ruleHost);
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
    const parsed = parseTargetInput(targetOrUrl);
    if (!parsed.ok) {
      return { allowed: false, reasonCode: parsed.reasonCode, reason: parsed.reason };
    }

    const host = parsed.host;
    const warnings = parsed.warnings.length > 0 ? parsed.warnings : undefined;

    if (isCloudMetadataTarget(host)) {
      return {
        allowed: false,
        reasonCode: 'CLOUD_METADATA',
        reason: `Hard-blocked cloud metadata target (${host}).`,
        normalizedTarget: host,
        warnings,
      };
    }

    for (const denied of this.config.deniedTargets) {
      if (matchesTargetRule(host, denied)) {
        return {
          allowed: false,
          reasonCode: 'EXPLICIT_DENY',
          reason: `Matched explicit deny rule (${denied}).`,
          normalizedTarget: host,
          warnings,
        };
      }
    }

    const explicitlyAllowed = this.config.allowedTargets.some((rule) => matchesTargetRule(host, rule));
    if (isPrivateOrLoopbackIp(host) && !this.config.allowPrivateNetwork && !explicitlyAllowed) {
      return {
        allowed: false,
        reasonCode: 'PRIVATE_OR_LOOPBACK',
        reason: `Blocked private/loopback SSRF target (${host}); allowPrivateNetwork is false.`,
        normalizedTarget: host,
        warnings,
      };
    }

    if (this.config.allowedTargets.length === 0) {
      return {
        allowed: false,
        reasonCode: 'NOT_IN_SCOPE',
        reason: 'No allowedTargets configured in scope; deny-by-default.',
        normalizedTarget: host,
        warnings,
      };
    }

    if (!explicitlyAllowed) {
      const wildcardApex = this.config.allowedTargets.some(
        (rule) => rule.trim().toLowerCase().startsWith('*.') && normalizeIpOrHost(rule.trim().slice(2)) === host
      );
      return {
        allowed: false,
        reasonCode: wildcardApex ? 'APEX_NOT_LISTED' : 'NOT_IN_SCOPE',
        reason: wildcardApex
          ? `Apex domain ${host} is not matched by wildcard-only rule (*.${host}).`
          : `Target ${host} is outside allowedTargets.`,
        normalizedTarget: host,
        warnings,
      };
    }

    return {
      allowed: true,
      reasonCode: 'OK',
      reason: 'Matched authorized engagement scope.',
      normalizedTarget: host,
      scopedTarget: host as ScopedTarget,
      warnings,
    };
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
      if (/^https?:\/\//i.test(arg) || /^[a-zA-Z]+:\/\//.test(arg) || UNSAFE_SCHEME_RE.test(arg)) {
        const res = this.isTargetAllowed(arg);
        if (!res.allowed) return { allowed: false, reason: res.reason };
      } else if (
        NETWORK_TOOLS.has(exe) &&
        (net.isIP(normalizeIpOrHost(arg)) !== 0 ||
          normalizeIpOrHost(arg) === 'localhost' ||
          arg.includes('@') ||
          arg.includes(':') ||
          arg.startsWith('[') ||
          /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(arg))
      ) {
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
