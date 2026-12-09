/**
 * Verifiable evidence bundles.
 *
 * A bundle is a directory containing findings, the hash-chained audit ledger, worktree
 * diffs, and raw scoped-scanner output, plus a manifest that records the SHA-256 and size of every
 * file and is signed with the engagement's Ed25519 key. `verifyEvidenceBundle` recomputes all
 * hashes, re-walks the audit chain, and checks the signature using only the bundle contents.
 *
 * Trust model: the signature proves internal consistency and tamper-evidence after export. It does
 * not prove that the signing workspace was uncompromised before export; that requires an
 * independent audit of the host. To bind a bundle to an identity, pin the public key out of band
 * (e.g. commit `.karo/keys/evidence.pub`); an attacker who replaces every file and the manifest can
 * only re-sign with a key whose public key no longer matches the pinned one.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import * as ed from '@noble/ed25519';
import type { FindingItem, ScopeConfig } from '@shared/schemas';
import { AuditLedger } from '@core/audit/auditLedger';
import type { WorktreeManager } from '@core/git/worktreeManager';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';

import {
  buildCoverageGapReport,
  buildFindingReproScripts,
  type CoverageGapReport,
} from '@core/evidence/reproCompliance';
import {
  deriveSpkiFields,
  isMlDsa65Supported,
  loadOrCreatePqcSigningKey,
  signManifestPqc,
  verifyManifestPqc,
  type PqcSigningKeyBundle,
} from '@core/evidence/pqcSigning';

const FORMAT_V1 = 'karo-evidence/1' as const;
const FORMAT_V2 = 'karo-evidence/2' as const;
const MAX_PATCH_BYTES = 2 * 1024 * 1024;
const MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;
const SAFE_SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,47}$/;

function sha256(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function safeReadFile(filePath: string, maxBytes = MAX_SCAN_FILE_BYTES): Buffer {
  const stat = fs.statSync(filePath);
  const handle = fs.openSync(filePath, 'r');
  try {
    const length = Math.min(stat.size, maxBytes);
    const buf = Buffer.alloc(length);
    fs.readSync(handle, buf, 0, length, 0);
    return buf;
  } finally {
    fs.closeSync(handle);
  }
}

function htmlEscape(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Escapes HTML and Markdown control characters so untrusted findings cannot inject markup. */
function safeText(value: string, max = 2_000): string {
  return redactSecrets(value)
    .slice(0, max)
    .replace(/[\r\n]+/g, ' ')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/** Escapes Markdown control characters so untrusted findings cannot inject links, code, or tables. */
function safeMarkdown(value: string, max = 2_000): string {
  return safeText(value, max)
    .replace(/\\/g, '\\\\')
    .replace(/([`[\]()*_#|])/g, '\\$1');
}

export interface EvidenceFileEntry {
  path: string;
  sha256: string;
  bytes: number;
  kind: string;
}

export interface EvidenceManifest {
  format: typeof FORMAT_V1 | typeof FORMAT_V2;
  bundleId: string;
  createdAt: string;
  toolVersion: string;
  engagement: string;
  scope: {
    allowedTargets: string[];
    deniedTargets: string[];
    allowPrivateNetwork: boolean;
    browserCapability: string;
    screenshotEgress: string;
    scannerMode: string;
  };
  findings: { total: number; bySeverity: Record<string, number> };
  audit: { entries: number; chainValid: boolean; headHash: string };
  scans: Array<{ runId: string; scanner?: string; exitCode?: number; records?: number }>;
  files: EvidenceFileEntry[];
  signing: {
    algorithm: 'ed25519';
    publicKey: string;
    hybridPqc?: {
      algorithm: 'ml-dsa-65';
      publicKeySpki: string;
      fingerprintSha256: string;
    };
  };
}

export interface CreateEvidenceOptions {
  findings: FindingItem[];
  scope: ScopeConfig;
  worktrees: WorktreeManager;
  ledgerPath: string;
  toolVersion: string;
  /** Parent directory for the bundle; defaults to <repo>/.karo/evidence. */
  outDir?: string;
  now?: Date;
  /** Explicit 32-byte Ed25519 seed; defaults to the engagement key at .karo/keys/evidence.key. */
  signingKey?: Uint8Array;
  /** Optional explicit ML-DSA-65 hybrid signing bundle. */
  pqcKeyPair?: PqcSigningKeyBundle;
  /** Opt-out flag for classical-only karo-evidence/1 export (primarily for legacy tests). */
  disablePqc?: boolean;
}

export interface CreatedEvidenceBundle {
  bundleId: string;
  format: typeof FORMAT_V1 | typeof FORMAT_V2;
  dir: string;
  files: number;
  findings: number;
  scans: number;
  auditValid: boolean;
  publicKey: string;
  pqcPublicKey?: string;
}

export interface EvidenceSigningKey {
  seed: Uint8Array;
  publicKeyHex: string;
}

/** Loads or creates the engagement signing key; the seed never leaves the workspace. */
export async function loadOrCreateSigningKey(repoRoot: string): Promise<EvidenceSigningKey> {
  const keyDir = path.join(repoRoot, '.karo', 'keys');
  const keyPath = path.join(keyDir, 'evidence.key');
  let seed: Uint8Array;
  if (fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath, 'utf8').trim();
    seed = Buffer.from(raw, 'base64url');
    if (seed.length !== 32) {
      throw new Error('Evidence signing key is corrupt (expected 32-byte Ed25519 seed).');
    }
  } else {
    fs.mkdirSync(keyDir, { recursive: true });
    seed = crypto.randomBytes(32);
    fs.writeFileSync(keyPath, Buffer.from(seed).toString('base64url'), { encoding: 'utf8', mode: 0o600 });
  }
  const publicKey = await ed.getPublicKeyAsync(seed);
  const publicKeyHex = Buffer.from(publicKey).toString('hex');
  const pubPath = path.join(keyDir, 'evidence.pub');
  if (!fs.existsSync(pubPath)) {
    fs.writeFileSync(pubPath, `${publicKeyHex}\n`, 'utf8');
  }
  return { seed, publicKeyHex };
}

function sanitizeFinding(finding: FindingItem): FindingItem {
  return {
    ...finding,
    title: redactSecrets(finding.title).slice(0, 500),
    target: redactUrl(finding.target).slice(0, 1_000),
    description: finding.description ? redactSecrets(finding.description).slice(0, 4_000) : undefined,
    pocCommand: redactSecrets(finding.pocCommand).slice(0, 2_000),
    diffSummary: finding.diffSummary ? redactSecrets(finding.diffSummary).slice(0, 2_000) : undefined,
  };
}

function listWorktreeSlugs(repoRoot: string): string[] {
  const root = path.join(repoRoot, '.karo', 'worktrees');
  if (!fs.existsSync(root)) return [];
  return fs
    .readdirSync(root, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && SAFE_SLUG_RE.test(entry.name))
    .map((entry) => entry.name)
    .sort();
}

function listScanDirs(repoRoot: string): string[] {
  const root = path.join(repoRoot, '.karo', 'evidence', 'scans');
  if (!fs.existsSync(root)) return [];
  return fs
    .readdirSync(root, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && SAFE_SLUG_RE.test(entry.name))
    .map((entry) => entry.name)
    .sort();
}

function compactTimestamp(date: Date): string {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
}

function buildMarkdown(input: {
  manifest: Omit<EvidenceManifest, 'files' | 'signing'>;
  findings: FindingItem[];
  patches: Array<{ slug: string }>;
  coverage: CoverageGapReport;
  hybridPqcFingerprint?: string;
}): string {
  const lines: string[] = [];
  lines.push(`# Karo Evidence Bundle — ${safeMarkdown(input.manifest.engagement, 80)}`);
  lines.push('');
  lines.push(`- Bundle: \`${input.manifest.bundleId}\` (${input.manifest.format})`);
  lines.push(`- Created: ${input.manifest.createdAt}`);
  lines.push(`- Karo version: ${input.manifest.toolVersion}`);
  lines.push(`- Audit chain: ${input.manifest.audit.entries} entries, ${input.manifest.audit.chainValid ? 'VALID' : 'INVALID'}`);
  if (input.hybridPqcFingerprint) {
    lines.push(`- Hybrid PQC signature: Ed25519 + NIST FIPS 204 ML-DSA-65 (\`${input.hybridPqcFingerprint.slice(0, 24)}...\`)`);
  }
  lines.push(`- Findings: ${input.manifest.findings.total} (${input.coverage.rootCauses.length} root causes)`);
  lines.push('');
  lines.push('## Authorized scope');
  lines.push('');
  lines.push(`- Allowed: ${input.manifest.scope.allowedTargets.map((t) => `\`${safeMarkdown(t, 120)}\``).join(', ') || '(none)'}`);
  lines.push(`- Denied: ${input.manifest.scope.deniedTargets.map((t) => `\`${safeMarkdown(t, 120)}\``).join(', ') || '(none)'}`);
  lines.push(`- Private network: ${input.manifest.scope.allowPrivateNetwork ? 'allowed' : 'blocked'}`);
  lines.push(`- Browser: ${input.manifest.scope.browserCapability}; screenshot egress: ${input.manifest.scope.screenshotEgress}; scanners: ${input.manifest.scope.scannerMode}`);
  lines.push('');
  lines.push('## Findings');
  lines.push('');
  if (input.findings.length === 0) {
    lines.push('_No findings recorded._');
  } else {
    lines.push('| Severity | Title | Target | Verification | PoC verified | Test | Repro |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- |');
    for (const f of input.findings) {
      const title = safeMarkdown(f.title, 160);
      const target = safeMarkdown(f.target, 200);
      const status = safeMarkdown(f.verificationStatus ?? 'open', 30);
      const repro = safeMarkdown(`repro/${f.id.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 48)}.sh`, 80);
      lines.push(`| ${f.severity} | ${title} | ${target} | ${status} | ${f.pocVerified ? 'yes' : 'no'} | ${f.testStatus} | \`${repro}\` |`);
    }
    const withHistory = input.findings.filter((f) => (f.verificationHistory?.length ?? 0) > 0);
    if (withHistory.length > 0) {
      lines.push('');
      lines.push('### Verification Timeline');
      for (const f of withHistory) {
        for (const h of f.verificationHistory ?? []) {
          lines.push(
            `- \`${safeMarkdown(f.id, 60)}\` [${safeMarkdown(h.mode, 20)}/${safeMarkdown(h.kind, 24)}] -> \`${safeMarkdown(h.statusAfter, 20)}\` (${h.passed ? 'PASS' : 'FAIL'}): ${safeMarkdown(h.summary, 140)}`
          );
        }
      }
    }
    lines.push('');
    lines.push('### Root-Cause Clusters & Compliance Mapping');
    for (const cluster of input.coverage.rootCauses) {
      const tags = cluster.compliance.map((c) => `${c.framework} ${c.control}`).join('; ');
      lines.push(
        `- **${cluster.severity}** \`${safeMarkdown(cluster.title, 120)}\` (${cluster.findingIds.length} instance(s), verified=${cluster.verifiedCount}) — ${safeMarkdown(tags, 240)}`
      );
    }
  }
  lines.push('');
  lines.push('## Coverage Gap Map');
  lines.push('');
  for (const area of input.coverage.testedAreas) {
    lines.push(`- Tested: ${safeMarkdown(area, 180)}`);
  }
  for (const gap of input.coverage.gaps) {
    lines.push(`- Gap [${gap.impact}]: ${safeMarkdown(gap.area, 120)} — ${safeMarkdown(gap.reason, 200)}`);
  }
  lines.push('');
  lines.push('## Worktree patches');
  lines.push('');
  if (input.patches.length === 0) {
    lines.push('_No fix worktrees present._');
  } else {
    for (const patch of input.patches) {
      lines.push(`- \`patches/${patch.slug}.patch\``);
    }
  }
  if (input.manifest.scans.length > 0) {
    lines.push('');
    lines.push('## Scoped scanner runs');
    lines.push('');
    lines.push('| Run | Scanner | Exit | Records |');
    lines.push('| --- | --- | --- | --- |');
    for (const scan of input.manifest.scans) {
      lines.push(`| ${safeMarkdown(scan.runId, 80)} | ${safeMarkdown(scan.scanner ?? '?', 40)} | ${scan.exitCode ?? '?'} | ${scan.records ?? '?'} |`);
    }
  }
  lines.push('');
  lines.push('## Verification');
  lines.push('');
  lines.push('```');
  lines.push('karo evidence verify <this-directory>');
  lines.push('```');
  lines.push('');
  lines.push('The command recomputes every SHA-256, re-walks the audit hash chain, and verifies both Ed25519 and ML-DSA-65 signatures (for karo-evidence/2).');
  return lines.join('\n');
}

function buildHtml(input: {
  manifest: Omit<EvidenceManifest, 'files' | 'signing'>;
  findings: FindingItem[];
  patches: Array<{ slug: string }>;
  coverage: CoverageGapReport;
  hybridPqcFingerprint?: string;
}): string {
  const findingRows = input.findings
    .map(
      (f) => `<tr>
        <td><span class="sev sev-${htmlEscape(f.severity)}">${htmlEscape(f.severity)}</span></td>
        <td>${htmlEscape(f.title)}</td>
        <td><code>${htmlEscape(f.target)}</code></td>
        <td>${htmlEscape(f.verificationStatus ?? 'open')}</td>
        <td>${f.pocVerified ? 'Yes' : 'No'}</td>
        <td>${htmlEscape(f.testStatus)}</td>
      </tr>`
    )
    .join('\n');

  const clusterRows = input.coverage.rootCauses
    .map(
      (c) => `<tr>
        <td><span class="sev sev-${htmlEscape(c.severity)}">${htmlEscape(c.severity)}</span></td>
        <td>${htmlEscape(c.title)}</td>
        <td>${c.findingIds.length} (${c.verifiedCount} verified)</td>
        <td>${c.compliance.map((t) => `<code>${htmlEscape(t.framework)}: ${htmlEscape(t.control)}</code>`).join(' ')}</td>
      </tr>`
    )
    .join('\n');

  const gapRows = input.coverage.gaps
    .map(
      (g) => `<tr>
        <td><span class="sev sev-${g.impact === 'HIGH' ? 'CRIT' : g.impact === 'MED' ? 'MED' : 'LOW'}">${htmlEscape(g.impact)}</span></td>
        <td>${htmlEscape(g.area)}</td>
        <td>${htmlEscape(g.reason)}</td>
      </tr>`
    )
    .join('\n');

  const patchItems = input.patches.map((p) => `<li><code>patches/${htmlEscape(p.slug)}.patch</code></li>`).join('\n');
  const scanRows = input.manifest.scans
    .map(
      (s) => `<tr><td><code>${htmlEscape(s.runId)}</code></td><td>${htmlEscape(s.scanner ?? '?')}</td><td>${s.exitCode ?? '?'}</td><td>${s.records ?? '?'}</td></tr>`
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>Karo Evidence — ${htmlEscape(input.manifest.engagement)}</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; padding: 48px; background: #0A0A0A; color: #FAFAFA; font: 14px/1.6 ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif; }
  h1 { font-size: 24px; font-weight: 600; margin: 0 0 4px; letter-spacing: -0.02em; }
  h2 { font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.08em; color: #A1A1AA; margin: 40px 0 12px; }
  .meta { color: #A1A1AA; font-size: 13px; }
  .meta code, td code, li code { color: #D4D4D8; background: rgba(255,255,255,0.05); border: 1px solid rgba(255,255,255,0.08); border-radius: 4px; padding: 1px 5px; }
  table { width: 100%; border-collapse: collapse; border: 1px solid rgba(255,255,255,0.08); border-radius: 8px; overflow: hidden; }
  th { text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: #A1A1AA; padding: 10px 12px; background: rgba(255,255,255,0.03); border-bottom: 1px solid rgba(255,255,255,0.08); }
  td { padding: 10px 12px; border-bottom: 1px solid rgba(255,255,255,0.05); vertical-align: top; }
  tr:last-child td { border-bottom: 0; }
  .sev { font-size: 11px; font-weight: 600; letter-spacing: 0.04em; padding: 2px 7px; border-radius: 4px; border: 1px solid rgba(255,255,255,0.12); }
  .sev-CRIT { color: #FCA5A5; border-color: rgba(239,68,68,0.4); }
  .sev-HIGH { color: #FDBA74; border-color: rgba(249,115,22,0.35); }
  .sev-MED { color: #FDE68A; border-color: rgba(234,179,8,0.3); }
  .sev-LOW { color: #93C5FD; border-color: rgba(59,130,246,0.3); }
  .sev-INFO { color: #A1A1AA; }
  ul { margin: 0; padding-left: 20px; }
  .ok { color: #86EFAC; }
  .bad { color: #FCA5A5; }
  .verify { font-size: 12px; color: #A1A1AA; }
</style>
</head>
<body>
  <h1>Karo Evidence Bundle</h1>
  <div class="meta">
    ${htmlEscape(input.manifest.engagement)} · <code>${htmlEscape(input.manifest.bundleId)}</code> · <code>${htmlEscape(input.manifest.format)}</code> · ${htmlEscape(input.manifest.createdAt)} · Karo ${htmlEscape(input.manifest.toolVersion)}
  </div>

  <h2>Integrity &amp; Hybrid Cryptography</h2>
  <table>
    <tr><th>Audit chain</th><th>Entries</th><th>Head hash</th><th>Signature Suite</th></tr>
    <tr>
      <td class="${input.manifest.audit.chainValid ? 'ok' : 'bad'}">${input.manifest.audit.chainValid ? 'VALID' : 'INVALID'}</td>
      <td>${input.manifest.audit.entries}</td>
      <td><code>${htmlEscape(input.manifest.audit.headHash.slice(0, 32))}…</code></td>
      <td>${input.hybridPqcFingerprint ? `<code>Ed25519 + ML-DSA-65</code> (<code>${htmlEscape(input.hybridPqcFingerprint.slice(0, 16))}…</code>)` : '<code>Ed25519</code>'}</td>
    </tr>
  </table>

  <h2>Authorized scope</h2>
  <table>
    <tr><th>Allowed</th><td>${input.manifest.scope.allowedTargets.map((t) => `<code>${htmlEscape(t)}</code>`).join(' ') || '(none)'}</td></tr>
    <tr><th>Denied</th><td>${input.manifest.scope.deniedTargets.map((t) => `<code>${htmlEscape(t)}</code>`).join(' ') || '(none)'}</td></tr>
    <tr><th>Private network</th><td>${input.manifest.scope.allowPrivateNetwork ? 'Allowed' : 'Blocked'}</td></tr>
    <tr><th>Policies</th><td>Browser ${htmlEscape(input.manifest.scope.browserCapability)} · egress ${htmlEscape(input.manifest.scope.screenshotEgress)} · scanners ${htmlEscape(input.manifest.scope.scannerMode)}</td></tr>
  </table>

  <h2>Findings (${input.manifest.findings.total})</h2>
  ${
    input.findings.length === 0
      ? '<p class="verify">No findings recorded.</p>'
      : `<table>
    <tr><th>Severity</th><th>Title</th><th>Target</th><th>Verification</th><th>PoC verified</th><th>Test</th></tr>
    ${findingRows}
  </table>`
  }

  ${
    input.coverage.rootCauses.length > 0
      ? `<h2>Root-Cause Dedupe &amp; Compliance Mapping</h2>
  <table>
    <tr><th>Severity</th><th>Root Cause</th><th>Instances</th><th>DPDP / CERT-In / PCI / SOC2 / CNSA</th></tr>
    ${clusterRows}
  </table>`
      : ''
  }

  <h2>Coverage Gap Map</h2>
  <table>
    <tr><th>Impact</th><th>Untested / Bounded Area</th><th>Reason</th></tr>
    ${gapRows}
  </table>

  <h2>Worktree patches</h2>
  ${input.patches.length === 0 ? '<p class="verify">No fix worktrees present.</p>' : `<ul>${patchItems}</ul>`}

  ${
    input.manifest.scans.length > 0
      ? `<h2>Scoped scanner runs</h2>
  <table>
    <tr><th>Run</th><th>Scanner</th><th>Exit</th><th>Records</th></tr>
    ${scanRows}
  </table>`
      : ''
  }

  <h2>Verification</h2>
  <p class="verify">Run <code>karo evidence verify &lt;this-directory&gt;</code> to recompute every SHA-256, re-walk the audit chain, and verify both Ed25519 and ML-DSA-65 signatures.</p>
</body>
</html>`;
}

const README = `Karo evidence bundle
====================

Contents
- manifest.json     : file hashes, scope snapshot, audit summary, signing public keys
- manifest.sig      : Ed25519 signature over manifest.json
- manifest.pqc.sig  : NIST FIPS 204 ML-DSA-65 signature over domain-separated manifest.json (v2)
- findings.json     : redacted findings snapshot
- coverage.json     : root-cause clusters, compliance tags, and honest coverage gap map
- repro/            : standalone per-finding .sh and .ps1 replay scripts
- audit.jsonl       : hash-chained audit ledger
- patches/          : worktree status + git diff (truncated at 2 MiB per patch)
- scans/            : raw scoped-scanner output and command metadata
- report.md / report.html : human-readable script-free summaries

Verify with:
  karo evidence verify <this-directory>

Trust: signatures prove internal consistency and tamper-evidence after export. To bind an export
to an engagement identity, verify .karo/keys/evidence.pub and .karo/keys/evidence.pqc.pub out of band.
`;

function collectLedgerAnchoredArtifacts(
  dir: string,
  repoRoot: string,
  subDir: 'bypass' | 'cache' | 'secrets' | 'impact',
  ledgerBlob: string,
  record: (relPath: string, kind: string) => void
): void {
  const srcRoot = path.join(repoRoot, '.karo', subDir);
  if (!fs.existsSync(srcRoot)) return;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(srcRoot, { withFileTypes: true });
  } catch {
    return;
  }
  const destRoot = path.join(dir, subDir);
  for (const entry of entries) {
    if (entry.isSymbolicLink() || !entry.isFile() || !/^[a-zA-Z0-9._-]+\.json$/.test(entry.name)) continue;
    const runStem = entry.name.replace(/\.json$/, '');
    if (!ledgerBlob.includes(runStem)) continue;
    fs.mkdirSync(destRoot, { recursive: true });
    const body = safeReadFile(path.join(srcRoot, entry.name));
    fs.writeFileSync(path.join(destRoot, entry.name), body);
    record(`${subDir}/${entry.name}`, subDir);
  }
}

export async function createEvidenceBundle(
  repoRoot: string,
  opts: CreateEvidenceOptions
): Promise<CreatedEvidenceBundle> {
  const now = opts.now ?? new Date();
  const bundleId = `kev-${compactTimestamp(now)}-${crypto.randomBytes(3).toString('hex')}`;
  const parent = opts.outDir ?? path.join(repoRoot, '.karo', 'evidence');
  const scansRoot = path.resolve(repoRoot, '.karo', 'evidence', 'scans');
  const resolvedParent = path.resolve(parent);
  // Windows and macOS filesystems are case-insensitive, so compare normalized case there.
  const ignoreCase = process.platform === 'win32' || process.platform === 'darwin';
  const fold = (value: string): string => (ignoreCase ? value.toLowerCase() : value);
  const parentForCheck = fold(resolvedParent);
  const scansForCheck = fold(scansRoot);
  if (parentForCheck === scansForCheck || parentForCheck.startsWith(scansForCheck + path.sep)) {
    throw new Error('Evidence bundles cannot be written inside the scanner evidence directory.');
  }
  const dir = path.join(parent, bundleId);
  fs.mkdirSync(dir, { recursive: true });

  const files: EvidenceFileEntry[] = [];
  const record = (relPath: string, kind: string): void => {
    const abs = path.join(dir, relPath);
    if (!fs.existsSync(abs)) return;
    const buf = fs.readFileSync(abs);
    files.push({ path: relPath.replace(/\\/g, '/'), sha256: sha256(buf), bytes: buf.length, kind });
  };

  const sanitizedFindings = opts.findings.map(sanitizeFinding);

  // Findings snapshot.
  const findingsPath = path.join(dir, 'findings.json');
  fs.writeFileSync(findingsPath, JSON.stringify(sanitizedFindings, null, 2), 'utf8');
  record('findings.json', 'findings');

  // Audit ledger copy + chain verification.
  let auditValid = true;
  let auditEntries = 0;
  let headHash = '0'.repeat(64);
  if (fs.existsSync(opts.ledgerPath)) {
    const auditRaw = fs.readFileSync(opts.ledgerPath);
    fs.writeFileSync(path.join(dir, 'audit.jsonl'), auditRaw);
    record('audit.jsonl', 'audit');
    const verification = new AuditLedger(path.join(dir, 'audit.jsonl')).verify();
    auditValid = verification.valid;
    auditEntries = verification.count;
    const lines = auditRaw.toString('utf8').trim().split(/\r?\n/).filter(Boolean);
    if (lines.length > 0) {
      try {
        headHash = (JSON.parse(lines[lines.length - 1]!) as { entryHash?: string }).entryHash ?? headHash;
      } catch {
        headHash = 'unparseable';
      }
    }
  } else {
    fs.writeFileSync(path.join(dir, 'audit.jsonl'), '', 'utf8');
    record('audit.jsonl', 'audit');
  }

  // Worktree patches.
  const patches: Array<{ slug: string }> = [];
  const patchesDir = path.join(dir, 'patches');
  fs.mkdirSync(patchesDir, { recursive: true });
  for (const slug of listWorktreeSlugs(repoRoot)) {
    try {
      const diff = opts.worktrees.getDiff(slug);
      const buf = Buffer.from(diff, 'utf8');
      const truncated = buf.length > MAX_PATCH_BYTES;
      const body = truncated
        ? Buffer.concat([buf.subarray(0, MAX_PATCH_BYTES), Buffer.from('\n# TRUNCATED AT 2 MiB\n')])
        : buf;
      const rel = `patches/${slug}.patch`;
      fs.writeFileSync(path.join(dir, rel), body);
      record(rel, 'patch');
      patches.push({ slug });
    } catch {
      // Skip unreadable worktrees; the manifest simply lists fewer patches.
    }
  }

  // Scanner evidence: only runs recorded in the audit ledger are exportable (runId provenance),
  // copied via lstat so symlinks are never followed or included.
  const scans: EvidenceManifest['scans'] = [];
  const scansDir = path.join(dir, 'scans');
  fs.mkdirSync(scansDir, { recursive: true });
  const ledgerRunIds = new Set<string>();
  if (fs.existsSync(opts.ledgerPath)) {
    for (const line of fs.readFileSync(opts.ledgerPath, 'utf8').split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const entry = JSON.parse(line);
        if (entry.action === 'scan.start' && typeof entry.reason === 'string') {
          const runMatch = entry.reason.match(/runId=([\w-]+)/);
          if (runMatch) ledgerRunIds.add(runMatch[1]);
        }
      } catch {
        // Skip unparseable lines; chain validity is verified separately.
      }
    }
  }

  for (const runId of listScanDirs(repoRoot)) {
    if (!ledgerRunIds.has(runId)) continue;
    const runDir = path.join(repoRoot, '.karo', 'evidence', 'scans', runId);
    const targetDir = path.join(scansDir, runId);
    fs.mkdirSync(targetDir, { recursive: true });
    let command: { scanner?: string; exitCode?: number; recordCount?: number } = {};
    for (const name of fs.readdirSync(runDir)) {
      if (!/^[a-zA-Z0-9._-]+$/.test(name)) continue;
      const src = path.join(runDir, name);
      let srcStat: fs.Stats;
      try {
        srcStat = fs.lstatSync(src);
      } catch {
        continue;
      }
      if (srcStat.isSymbolicLink() || !srcStat.isFile()) continue;
      const body = safeReadFile(src);
      fs.writeFileSync(path.join(targetDir, name), body);
      record(`scans/${runId}/${name}`, 'scan');
      if (name === 'command.json') {
        try {
          command = JSON.parse(body.toString('utf8')) as typeof command;
        } catch {
          command = {};
        }
      }
    }
    scans.push({
      runId,
      scanner: typeof command.scanner === 'string' ? command.scanner : undefined,
      exitCode: typeof command.exitCode === 'number' ? command.exitCode : undefined,
      records: typeof command.recordCount === 'number' ? command.recordCount : undefined,
    });
  }

  // Ledger-anchored v0.2.0 artifacts (bypass sweeps, cache probes, secret validations, changed-impact reports).
  const ledgerRawText = fs.existsSync(opts.ledgerPath) ? fs.readFileSync(opts.ledgerPath, 'utf8') : '';
  for (const kindDir of ['bypass', 'cache', 'secrets', 'impact'] as const) {
    collectLedgerAnchoredArtifacts(dir, repoRoot, kindDir, ledgerRawText, record);
  }

  const bySeverity: Record<string, number> = {};
  for (const finding of sanitizedFindings) {
    bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
  }

  const usePqc = !opts.disablePqc && isMlDsa65Supported();
  const format = usePqc ? FORMAT_V2 : FORMAT_V1;
  const pqcKeys = usePqc ? (opts.pqcKeyPair ?? loadOrCreatePqcSigningKey(repoRoot)) : undefined;

  // Per-finding standalone replay scripts (repro/<id>.sh & .ps1).
  if (sanitizedFindings.length > 0) {
    fs.mkdirSync(path.join(dir, 'repro'), { recursive: true });
    for (const f of sanitizedFindings) {
      const repro = buildFindingReproScripts(f, opts.scope);
      fs.writeFileSync(path.join(dir, repro.shPath), repro.shContent, 'utf8');
      record(repro.shPath, 'repro');
      fs.writeFileSync(path.join(dir, repro.ps1Path), repro.ps1Content, 'utf8');
      record(repro.ps1Path, 'repro');
    }
  }

  // Coverage Gap Map, root-cause clusters, and compliance mapping.
  const coverage = buildCoverageGapReport({
    scope: opts.scope,
    findings: sanitizedFindings,
    scans,
    now,
  });
  fs.writeFileSync(path.join(dir, 'coverage.json'), JSON.stringify(coverage, null, 2), 'utf8');
  record('coverage.json', 'coverage');

  const overview = {
    format,
    bundleId,
    createdAt: now.toISOString(),
    toolVersion: opts.toolVersion,
    engagement: opts.scope.engagementName,
    scope: {
      allowedTargets: opts.scope.allowedTargets,
      deniedTargets: opts.scope.deniedTargets,
      allowPrivateNetwork: opts.scope.allowPrivateNetwork,
      browserCapability: opts.scope.browserCapability,
      screenshotEgress: opts.scope.screenshotEgress,
      scannerMode: opts.scope.scannerMode,
    },
    findings: { total: sanitizedFindings.length, bySeverity },
    audit: { entries: auditEntries, chainValid: auditValid, headHash },
    scans,
  };

  // Reports (script-free HTML; Markdown with HTML escaped).
  const reportMd = buildMarkdown({
    manifest: overview,
    findings: sanitizedFindings,
    patches,
    coverage,
    hybridPqcFingerprint: pqcKeys?.fingerprintSha256,
  });
  fs.writeFileSync(path.join(dir, 'report.md'), reportMd, 'utf8');
  record('report.md', 'report');

  const reportHtml = buildHtml({
    manifest: overview,
    findings: sanitizedFindings,
    patches,
    coverage,
    hybridPqcFingerprint: pqcKeys?.fingerprintSha256,
  });
  fs.writeFileSync(path.join(dir, 'report.html'), reportHtml, 'utf8');
  record('report.html', 'report');

  fs.writeFileSync(path.join(dir, 'README.txt'), README, 'utf8');
  record('README.txt', 'readme');

  // Signing key: explicit seed wins; otherwise the engagement key is loaded/created.
  const signingKey = opts.signingKey ?? (await loadOrCreateSigningKey(repoRoot)).seed;
  const publicKey = await ed.getPublicKeyAsync(signingKey);

  const manifest: EvidenceManifest = {
    ...overview,
    files: files.sort((a, b) => a.path.localeCompare(b.path)),
    signing: {
      algorithm: 'ed25519',
      publicKey: Buffer.from(publicKey).toString('base64url'),
      ...(pqcKeys
        ? {
            hybridPqc: {
              algorithm: 'ml-dsa-65',
              publicKeySpki: pqcKeys.publicKeySpkiBase64,
              fingerprintSha256: pqcKeys.fingerprintSha256,
            },
          }
        : {}),
    },
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest, null, 2), 'utf8');
  fs.writeFileSync(path.join(dir, 'manifest.json'), manifestBytes);

  const signature = await ed.signAsync(manifestBytes, signingKey);
  fs.writeFileSync(path.join(dir, 'manifest.sig'), `${Buffer.from(signature).toString('base64')}\n`, 'utf8');

  if (pqcKeys) {
    const pqcSig = signManifestPqc(manifestBytes, pqcKeys.privateKeyPem);
    fs.writeFileSync(path.join(dir, 'manifest.pqc.sig'), `${pqcSig}\n`, 'utf8');
  }

  return {
    bundleId,
    format,
    dir,
    files: files.length + 1,
    findings: sanitizedFindings.length,
    scans: scans.length,
    auditValid,
    publicKey: Buffer.from(publicKey).toString('hex'),
    pqcPublicKey: pqcKeys?.fingerprintSha256,
  };
}

export interface EvidenceVerification {
  valid: boolean;
  format?: string;
  manifestValid: boolean;
  signatureValid: boolean;
  pqcSignatureValid?: boolean;
  filesValid: boolean;
  auditValid: boolean;
  errors: string[];
  bundleId?: string;
  publicKey?: string;
  pqcPublicKey?: string;
}

function isSafeRelativePath(relPath: string): boolean {
  if (!relPath || path.isAbsolute(relPath)) return false;
  const normalized = path.normalize(relPath).replace(/\\/g, '/');
  if (normalized === '..' || normalized.startsWith('../')) return false;
  return !normalized.split('/').includes('..');
}

/** Lists every file (and symlink) in a bundle so unlisted additions cannot hide inside a "valid" bundle.
 * Iterative with a depth cap to prevent stack overflow on adversarially deep trees. */
function walkBundleFiles(root: string, maxDepth = 32): string[] {
  const out: string[] = [];
  const stack: [string, number][] = [['', 0]];
  while (stack.length > 0) {
    const [prefix, depth] = stack.pop()!;
    if (depth > maxDepth) continue;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(path.join(root, prefix), { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isSymbolicLink()) {
        out.push(rel);
        continue;
      }
      if (entry.isDirectory()) {
        stack.push([rel, depth + 1]);
      } else if (entry.isFile()) {
        out.push(rel);
      }
    }
  }
  return out;
}

/** Independently verifies a bundle using only its contents (v1 Ed25519 or v2 hybrid Ed25519 + ML-DSA-65). */
export async function verifyEvidenceBundle(
  dir: string,
  opts: { expectedPublicKeyHex?: string; expectedPqcKeyHex?: string; requirePqc?: boolean } = {}
): Promise<EvidenceVerification> {
  const errors: string[] = [];
  let manifestValid = false;
  let signatureValid = false;
  let pqcSignatureValid: boolean | undefined;
  let filesValid = false;
  let auditValid = false;
  let bundleId: string | undefined;
  let format: string | undefined;
  let publicKeyHex: string | undefined;
  let pqcPublicKey: string | undefined;

  const manifestPath = path.join(dir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    return { valid: false, manifestValid, signatureValid, filesValid, auditValid, errors: ['manifest.json is missing.'] };
  }

  const manifestBytes = fs.readFileSync(manifestPath);
  if (manifestBytes.length > 4 * 1024 * 1024) {
    return { valid: false, manifestValid, signatureValid, filesValid, auditValid, errors: ['manifest.json exceeds 4 MiB.'] };
  }
  let manifest: EvidenceManifest;
  try {
    manifest = JSON.parse(manifestBytes.toString('utf8')) as EvidenceManifest;
    const isKnownFormat = manifest.format === FORMAT_V1 || manifest.format === FORMAT_V2;
    format = typeof manifest.format === 'string' ? manifest.format : undefined;
    manifestValid =
      isKnownFormat &&
      typeof manifest.bundleId === 'string' &&
      Array.isArray(manifest.files) &&
      Boolean(manifest.signing) &&
      manifest.signing.algorithm === 'ed25519' &&
      typeof manifest.signing.publicKey === 'string';
    bundleId = manifest.bundleId;
    if (!manifestValid) errors.push('Manifest format is invalid or unsupported.');
  } catch {
    return { valid: false, manifestValid, signatureValid, filesValid, auditValid, errors: ['manifest.json is not valid JSON.'] };
  }

  try {
    const publicKey = Buffer.from(manifest.signing?.publicKey ?? '', 'base64url');
    publicKeyHex = publicKey.length === 32 ? publicKey.toString('hex') : undefined;
    const sigPath = path.join(dir, 'manifest.sig');
    if (!fs.existsSync(sigPath)) {
      errors.push('manifest.sig is missing.');
    } else if (publicKey.length !== 32) {
      errors.push('Manifest public key is not a 32-byte Ed25519 key.');
    } else {
      const signature = Buffer.from(fs.readFileSync(sigPath, 'utf8').trim(), 'base64');
      signatureValid = await ed.verifyAsync(signature, manifestBytes, publicKey);
      if (!signatureValid) errors.push('Manifest signature verification failed.');
      const expected = opts.expectedPublicKeyHex?.trim().toLowerCase().replace(/^0x/, '');
      if (expected && publicKeyHex !== expected) {
        signatureValid = false;
        errors.push('Manifest public key does not match the pinned expected key.');
      }
    }
  } catch (err) {
    errors.push(`Signature check error: ${String(err)}`);
  }

  // Hybrid NIST FIPS 204 verification: karo-evidence/2 never allows downgrade to Ed25519-only.
  if (manifest.format === FORMAT_V2) {
    pqcSignatureValid = false;
    const pqcSpec = manifest.signing?.hybridPqc;
    const pqcSigPath = path.join(dir, 'manifest.pqc.sig');
    if (!pqcSpec || pqcSpec.algorithm !== 'ml-dsa-65' || typeof pqcSpec.publicKeySpki !== 'string') {
      errors.push('karo-evidence/2 manifest is missing hybrid ML-DSA-65 signing metadata.');
    } else if (!fs.existsSync(pqcSigPath)) {
      errors.push('manifest.pqc.sig is missing (downgrade rejected).');
    } else {
      try {
        const derived = deriveSpkiFields(
          crypto
            .createPublicKey({ key: Buffer.from(pqcSpec.publicKeySpki, 'base64'), format: 'der', type: 'spki' })
            .export({ format: 'pem', type: 'spki' })
            .toString()
        );
        pqcPublicKey = derived.fingerprintSha256;
        const pqcSigB64 = fs.readFileSync(pqcSigPath, 'utf8').trim();
        const verifiedPqc = verifyManifestPqc(manifestBytes, pqcSigB64, pqcSpec.publicKeySpki);
        if (!verifiedPqc) {
          errors.push('Manifest ML-DSA-65 PQC signature verification failed.');
        } else if (derived.fingerprintSha256 !== pqcSpec.fingerprintSha256) {
          errors.push('Manifest ML-DSA-65 public key fingerprint mismatch.');
        } else {
          pqcSignatureValid = true;
        }
        const expectedPqc = opts.expectedPqcKeyHex?.trim().toLowerCase().replace(/^0x/, '');
        if (expectedPqc && pqcPublicKey !== expectedPqc) {
          pqcSignatureValid = false;
          errors.push('Manifest ML-DSA-65 public key does not match the pinned expected PQC key.');
        }
      } catch (err) {
        pqcSignatureValid = false;
        errors.push(`PQC signature check error: ${String(err)}`);
      }
    }
  } else if (opts.requirePqc || opts.expectedPqcKeyHex) {
    pqcSignatureValid = false;
    errors.push('Bundle uses legacy karo-evidence/1 without hybrid ML-DSA-65 signature.');
  }

  const manifestFiles = Array.isArray(manifest.files) ? manifest.files : [];
  filesValid = Array.isArray(manifest.files);
  if (!filesValid) errors.push('Manifest files list is missing or not an array.');
  if (manifestFiles.length > 10_000) {
    filesValid = false;
    errors.push(`Manifest lists too many files (${manifestFiles.length}); capped at 10,000.`);
  }
  const visibleManifestFiles = manifestFiles.slice(0, 10_000);
  for (const entry of visibleManifestFiles) {
    if (!entry || typeof entry.path !== 'string' || !isSafeRelativePath(entry.path)) {
      filesValid = false;
      errors.push(`Unsafe or invalid manifest file path: ${String(entry?.path)}`);
      continue;
    }
    const abs = path.join(dir, entry.path);
    let fileStat: fs.Stats;
    try {
      fileStat = fs.lstatSync(abs);
    } catch {
      filesValid = false;
      errors.push(`Missing file: ${entry.path}`);
      continue;
    }
    if (fileStat.isSymbolicLink()) {
      filesValid = false;
      errors.push(`Symlink not allowed in evidence bundle: ${entry.path}`);
      continue;
    }
    if (!fileStat.isFile()) {
      filesValid = false;
      errors.push(`Not a regular file: ${entry.path}`);
      continue;
    }
    const buf = fs.readFileSync(abs);
    if (buf.length !== entry.bytes) {
      filesValid = false;
      errors.push(`Size mismatch: ${entry.path} (manifest ${entry.bytes}, actual ${buf.length}).`);
    }
    if (sha256(buf) !== entry.sha256) {
      filesValid = false;
      errors.push(`SHA-256 mismatch: ${entry.path}.`);
    }
  }

  const listedPaths = new Set(
    visibleManifestFiles
      .filter((entry) => entry && typeof entry.path === 'string')
      .map((entry) => entry.path.replace(/\\/g, '/'))
  );
  for (const relPath of walkBundleFiles(dir)) {
    if (relPath === 'manifest.json' || relPath === 'manifest.sig') continue;
    if (manifest.format === FORMAT_V2 && relPath === 'manifest.pqc.sig') continue;
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(path.join(dir, relPath));
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) {
      filesValid = false;
      errors.push(`Symlink not allowed in evidence bundle: ${relPath}`);
      continue;
    }
    if (stat.isFile() && !listedPaths.has(relPath)) {
      filesValid = false;
      errors.push(`Unlisted file in evidence bundle: ${relPath}`);
    }
  }

  const auditPath = path.join(dir, 'audit.jsonl');
  if (fs.existsSync(auditPath)) {
    const auditResult = new AuditLedger(auditPath).verify();
    auditValid = auditResult.valid;
    if (!auditValid) errors.push(`Audit chain invalid: ${auditResult.error ?? 'unknown error'}`);
  } else {
    errors.push('audit.jsonl is missing.');
  }

  const pqcOk = manifest.format === FORMAT_V2 ? pqcSignatureValid === true : pqcSignatureValid !== false;
  const valid = manifestValid && signatureValid && pqcOk && filesValid && auditValid;
  return {
    valid,
    format,
    manifestValid,
    signatureValid,
    pqcSignatureValid,
    filesValid,
    auditValid,
    errors,
    bundleId,
    publicKey: publicKeyHex,
    pqcPublicKey,
  };
}
