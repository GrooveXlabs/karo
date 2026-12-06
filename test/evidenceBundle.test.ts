import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as ed from '@noble/ed25519';
import { afterEach, describe, expect, it } from 'vitest';
import type { FindingItem, ScopeConfig } from '@shared/schemas';
import { AuditLedger } from '@core/audit/auditLedger';
import { WorktreeManager } from '@core/git/worktreeManager';
import { createEvidenceBundle, verifyEvidenceBundle } from '@core/evidence/evidenceBundle';

const SEED = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-evidence-'));
  fs.mkdirSync(path.join(dir, '.karo'), { recursive: true });
  dirs.push(dir);
  return dir;
}

function makeScope(repoRoot: string): ScopeConfig {
  return {
    version: 1,
    engagementName: 'acme-q4',
    repoRoot,
    allowedTargets: ['staging.acme.com'],
    deniedTargets: ['db.staging.acme.com'],
    allowPrivateNetwork: false,
    browserCapability: 'interactive',
    screenshotEgress: 'deny',
    scannerMode: 'presets',
    scannerBinaries: { httpx: 'C:\\tools\\httpx.exe' },
    nucleiTemplatesDir: 'C:\\tools\\nuclei-templates',
    createdAt: new Date().toISOString(),
  };
}

function makeFinding(): FindingItem {
  return {
    id: 'f-1',
    severity: 'HIGH',
    title: '<script>alert(1)</script> reflected XSS',
    target: 'https://staging.acme.com/search?token=supersecret',
    description: 'Payload reflected without encoding. token=supersecret must never leak.',
    pocCommand: 'curl "https://staging.acme.com/search?q=<script>alert(1)</script>"',
    pocVerified: true,
    testStatus: 'passed',
    verificationStatus: 'verified',
    verificationHistory: [],
    createdAt: new Date().toISOString(),
  };
}

async function createFixture(opts: { ledger?: boolean } = {}) {
  const repoRoot = makeRepo();
  const ledger = new AuditLedger(path.join(repoRoot, '.karo', 'audit.jsonl'));
  if (opts.ledger !== false) {
    ledger.append({
      actor: 'cli',
      action: 'engagement.init',
      target: 'staging.acme.com',
      decision: 'info',
      reason: 'Initialized engagement.',
    });
  }
  const created = await createEvidenceBundle(repoRoot, {
    findings: [makeFinding()],
    scope: makeScope(repoRoot),
    worktrees: new WorktreeManager(repoRoot),
    ledgerPath: ledger.getPath(),
    toolVersion: '0.1.2',
    signingKey: SEED,
  });
  return { repoRoot, created };
}

describe('evidence bundles', () => {
  it('creates a signed bundle whose file hashes and audit chain verify', async () => {
    const { created } = await createFixture();
    expect(created.auditValid).toBe(true);
    expect(created.findings).toBe(1);
    expect(fs.existsSync(path.join(created.dir, 'manifest.json'))).toBe(true);
    expect(fs.existsSync(path.join(created.dir, 'manifest.sig'))).toBe(true);
    expect(fs.existsSync(path.join(created.dir, 'audit.jsonl'))).toBe(true);

    const result = await verifyEvidenceBundle(created.dir);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
    expect(result.publicKey).toBe(created.publicKey);
    expect(result.bundleId).toBe(created.bundleId);
  });

  it('renders a script-free HTML report and redacts secrets in evidence', async () => {
    const { created } = await createFixture();
    const html = fs.readFileSync(path.join(created.dir, 'report.html'), 'utf8');
    expect(html).toContain('&lt;script&gt;');
    expect(html).not.toContain('<script>');

    const findings = fs.readFileSync(path.join(created.dir, 'findings.json'), 'utf8');
    expect(findings).not.toContain('supersecret');
    expect(findings).toContain('[REDACTED]');
  });

  it('detects content tampering in an evidence file', async () => {
    const { created } = await createFixture();
    fs.appendFileSync(path.join(created.dir, 'findings.json'), '\n');
    const result = await verifyEvidenceBundle(created.dir);
    expect(result.valid).toBe(false);
    expect(result.filesValid).toBe(false);
    expect(result.signatureValid).toBe(true);
  });

  it('detects an unsigned manifest change and a mismatched pinned key', async () => {
    const { created } = await createFixture();
    const manifestPath = path.join(created.dir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as { engagement: string };
    manifest.engagement = 'tampered-engagement';
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    const tampered = await verifyEvidenceBundle(created.dir);
    expect(tampered.valid).toBe(false);
    expect(tampered.signatureValid).toBe(false);

    const pinned = await verifyEvidenceBundle(created.dir, { expectedPublicKeyHex: '00'.repeat(32) });
    expect(pinned.valid).toBe(false);
    expect(pinned.signatureValid).toBe(false);
  });

  it('rejects manifest path traversal even when the manifest is re-signed', async () => {
    const { created } = await createFixture();
    const manifestPath = path.join(created.dir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      files: Array<{ path: string; sha256: string; bytes: number; kind: string }>;
    };
    manifest.files.push({ path: '../outside.txt', sha256: '0'.repeat(64), bytes: 0, kind: 'escape' });
    const bytes = Buffer.from(JSON.stringify(manifest, null, 2));
    fs.writeFileSync(manifestPath, bytes);
    const signature = await ed.signAsync(bytes, SEED);
    fs.writeFileSync(path.join(created.dir, 'manifest.sig'), `${Buffer.from(signature).toString('base64')}\n`);

    const result = await verifyEvidenceBundle(created.dir);
    expect(result.signatureValid).toBe(true);
    expect(result.filesValid).toBe(false);
    expect(result.valid).toBe(false);
    expect(result.errors.join(' ')).toMatch(/Unsafe or invalid manifest file path/);
  });

  it('detects an edited audit chain', async () => {
    const { created } = await createFixture();
    const auditPath = path.join(created.dir, 'audit.jsonl');
    const lines = fs.readFileSync(auditPath, 'utf8').trim().split(/\r?\n/);
    const entry = JSON.parse(lines[0]!) as { reason: string };
    entry.reason = 'forged reason';
    lines[0] = JSON.stringify(entry);
    fs.writeFileSync(auditPath, `${lines.join('\n')}\n`);

    const result = await verifyEvidenceBundle(created.dir);
    expect(result.auditValid).toBe(false);
    expect(result.valid).toBe(false);
  });

  it('rejects files dropped into a bundle after signing', async () => {
    const { created } = await createFixture();
    fs.writeFileSync(path.join(created.dir, 'dropped.exe'), 'MZ');
    const result = await verifyEvidenceBundle(created.dir);
    expect(result.valid).toBe(false);
    expect(result.filesValid).toBe(false);
    expect(result.errors.join(' ')).toMatch(/Unlisted file in evidence bundle/);
  });

  it('escapes Markdown link injection in reports', async () => {
    const repoRoot = makeRepo();
    const ledger = new AuditLedger(path.join(repoRoot, '.karo', 'audit.jsonl'));
    const finding: FindingItem = {
      ...makeFinding(),
      title: '[click](https://evil.example)',
      target: '[t](javascript:alert(1))',
    };
    const created = await createEvidenceBundle(repoRoot, {
      findings: [finding],
      scope: makeScope(repoRoot),
      worktrees: new WorktreeManager(repoRoot),
      ledgerPath: ledger.getPath(),
      toolVersion: '0.1.2',
      signingKey: SEED,
    });
    const markdown = fs.readFileSync(path.join(created.dir, 'report.md'), 'utf8');
    expect(markdown).not.toContain('](https://evil.example)');
    expect(markdown).toContain('\\[click\\]');
    const html = fs.readFileSync(path.join(created.dir, 'report.html'), 'utf8');
    expect(html).not.toContain('<a href="https://evil.example"');
  });

  it('fails closed on a malformed manifest without throwing', async () => {
    const { created } = await createFixture();
    const manifestPath = path.join(created.dir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as Record<string, unknown>;
    manifest.files = { 'findings.json': 'nope' };
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    const result = await verifyEvidenceBundle(created.dir);
    expect(result.valid).toBe(false);
    expect(result.filesValid).toBe(false);
    expect(result.errors.join(' ')).toMatch(/files list/);
  });

  it('rejects signing/output paths inside scanner evidence regardless of Windows path case', async () => {
    const { repoRoot } = await createFixture({ ledger: false });
    const base = {
      findings: [],
      scope: makeScope(repoRoot),
      worktrees: new WorktreeManager(repoRoot),
      ledgerPath: path.join(repoRoot, '.karo', 'audit.jsonl'),
      toolVersion: '0.1.2',
      signingKey: SEED,
    };
    if (process.platform === 'win32') {
      await expect(
        createEvidenceBundle(repoRoot, {
          ...base,
          outDir: path.join(repoRoot, '.KARO', 'EVIDENCE', 'SCANS'),
        })
      ).rejects.toThrow(/scanner evidence directory/);
    } else {
      await expect(
        createEvidenceBundle(repoRoot, {
          ...base,
          outDir: path.join(repoRoot, '.karo', 'evidence', 'scans', 'nested'),
        })
      ).rejects.toThrow(/scanner evidence directory/);
    }
  });

  it('exports only scan runs recorded in the audit ledger', async () => {
    const { repoRoot } = await createFixture();
    const ledger = new AuditLedger(path.join(repoRoot, '.karo', 'audit.jsonl'));

    // Planted scan evidence with no matching audit entry must be excluded.
    const planted = path.join(repoRoot, '.karo', 'evidence', 'scans', 'scan-planted01');
    fs.mkdirSync(planted, { recursive: true });
    fs.writeFileSync(path.join(planted, 'results.jsonl'), '{"url":"https://evil.example"}');
    fs.writeFileSync(path.join(planted, 'command.json'), JSON.stringify({ scanner: 'httpx' }));

    // A legitimate run recorded in the ledger (runId appears in scan.start reason) is included.
    ledger.append({
      actor: 'agent',
      action: 'scan.start',
      target: 'https://staging.acme.com',
      decision: 'allow',
      reason: 'runId=scan-recorded01 httpx probe targets=1 rate=10/s timeout=10s',
    });
    const recorded = path.join(repoRoot, '.karo', 'evidence', 'scans', 'scan-recorded01');
    fs.mkdirSync(recorded, { recursive: true });
    fs.writeFileSync(path.join(recorded, 'results.jsonl'), '{"url":"https://staging.acme.com"}');
    fs.writeFileSync(path.join(recorded, 'command.json'), JSON.stringify({ scanner: 'httpx', recordCount: 1 }));

    const created = await createEvidenceBundle(repoRoot, {
      findings: [],
      scope: makeScope(repoRoot),
      worktrees: new WorktreeManager(repoRoot),
      ledgerPath: ledger.getPath(),
      toolVersion: '0.1.2',
      signingKey: SEED,
    });
    expect(created.scans).toBe(1);
    const manifest = JSON.parse(fs.readFileSync(path.join(created.dir, 'manifest.json'), 'utf8')) as {
      scans: Array<{ runId: string }>;
    };
    expect(manifest.scans.map((s) => s.runId)).toEqual(['scan-recorded01']);
    expect(fs.existsSync(path.join(created.dir, 'scans', 'scan-planted01'))).toBe(false);
    expect(fs.existsSync(path.join(created.dir, 'scans', 'scan-recorded01'))).toBe(true);
  });

  it('supports an empty engagement and refuses to nest bundles inside scanner evidence', async () => {
    const { repoRoot } = await createFixture({ ledger: false });
    const empty = await createEvidenceBundle(repoRoot, {
      findings: [],
      scope: makeScope(repoRoot),
      worktrees: new WorktreeManager(repoRoot),
      ledgerPath: path.join(repoRoot, '.karo', 'audit.jsonl'),
      toolVersion: '0.1.2',
      signingKey: SEED,
    });
    const verified = await verifyEvidenceBundle(empty.dir);
    expect(verified.valid).toBe(true);

    await expect(
      createEvidenceBundle(repoRoot, {
        findings: [],
        scope: makeScope(repoRoot),
        worktrees: new WorktreeManager(repoRoot),
        ledgerPath: path.join(repoRoot, '.karo', 'audit.jsonl'),
        toolVersion: '0.1.2',
        signingKey: SEED,
        outDir: path.join(repoRoot, '.karo', 'evidence', 'scans'),
      })
    ).rejects.toThrow(/scanner evidence directory/);
  });

  it('includes additive verification timeline inside report.md and escaped script-free report.html', async () => {
    const { repoRoot } = await createFixture();
    const created = await createEvidenceBundle(repoRoot, {
      findings: [
        {
          ...makeFinding(),
          verificationStatus: 'verified',
          verificationHistory: [
            {
              mode: 'replay',
              kind: 'http_poc',
              passed: true,
              statusAfter: 'verified',
              summary: 'HTTP 403 <script>alert(1)</script>',
              executedAt: new Date().toISOString(),
            },
          ],
        },
      ],
      scope: makeScope(repoRoot),
      worktrees: new WorktreeManager(repoRoot),
      ledgerPath: path.join(repoRoot, '.karo', 'audit.jsonl'),
      toolVersion: '0.1.3',
      signingKey: SEED,
    });
    const verified = await verifyEvidenceBundle(created.dir);
    expect(verified.valid).toBe(true);
    const md = fs.readFileSync(path.join(created.dir, 'report.md'), 'utf8');
    const html = fs.readFileSync(path.join(created.dir, 'report.html'), 'utf8');
    expect(md).toContain('### Verification Timeline');
    expect(md).toContain('verified');
    expect(html).toContain('<th>Verification</th>');
    expect(html).not.toContain('<script>alert(1)</script>');
  });
});
