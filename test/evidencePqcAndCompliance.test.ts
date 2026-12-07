import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { FindingItem, ScopeConfig } from '@shared/schemas';
import { AuditLedger } from '@core/audit/auditLedger';
import { WorktreeManager } from '@core/git/worktreeManager';
import { createEvidenceBundle, verifyEvidenceBundle } from '@core/evidence/evidenceBundle';

const SEED = Uint8Array.from({ length: 32 }, (_, idx) => idx + 11);
const tmpDirs: string[] = [];

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop();
    if (dir && fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeRepo(): { repoRoot: string; scope: ScopeConfig; ledger: AuditLedger } {
  const repoRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-ev2-'));
  fs.mkdirSync(path.join(repoRoot, '.karo'), { recursive: true });
  tmpDirs.push(repoRoot);
  const scope: ScopeConfig = {
    version: 1,
    engagementName: 'gurgaon-fintech-audit',
    repoRoot,
    allowedTargets: ['staging.acme.in'],
    deniedTargets: ['db.staging.acme.in'],
    allowPrivateNetwork: false,
    browserCapability: 'read-only',
    screenshotEgress: 'deny',
    scannerMode: 'off',
    scannerBinaries: {},
    createdAt: new Date().toISOString(),
  };
  const ledger = new AuditLedger(path.join(repoRoot, '.karo', 'audit.jsonl'));
  ledger.append({
    actor: 'cli',
    action: 'engagement.init',
    target: 'staging.acme.in',
    decision: 'info',
    reason: 'Initialized engagement.',
  });
  return { repoRoot, scope, ledger };
}

describe('karo-evidence/2 Hybrid PQC, Repro Scripts, Dedupe & Coverage Gap Map', () => {
  it('signs with Ed25519 + ML-DSA-65, prevents PQC downgrade, and enforces pinned PQC key', async () => {
    const { repoRoot, scope, ledger } = makeRepo();
    const findings: FindingItem[] = [
      {
        id: 'f-jwt-1',
        severity: 'HIGH',
        title: 'Exposed secret token and weak RSA key in staging API',
        target: 'https://staging.acme.in/api/token?token=supersecret99',
        description: 'Classic RSA signature without PQC agility; token=supersecret99 must be masked.',
        pocCommand: 'curl https://staging.acme.in/api/token',
        pocVerified: true,
        testStatus: 'passed',
        verificationStatus: 'verified',
        pocSpec: {
          kind: 'http_poc',
          method: 'GET',
          url: 'https://staging.acme.in/api/token?token=supersecret99',
          expectVulnerable: { status: 200 },
          expectPatched: { status: 403 },
        },
        verificationHistory: [],
        createdAt: new Date().toISOString(),
      },
      {
        id: 'f-jwt-2',
        severity: 'HIGH',
        title: 'Exposed secret token and weak RSA key in staging API',
        target: 'https://staging.acme.in/v2/token',
        description: 'Duplicate root cause endpoint.',
        pocCommand: 'curl https://staging.acme.in/v2/token',
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'open',
        verificationHistory: [],
        createdAt: new Date().toISOString(),
      },
    ];

    const created = await createEvidenceBundle(repoRoot, {
      findings,
      scope,
      worktrees: new WorktreeManager(repoRoot),
      ledgerPath: ledger.getPath(),
      toolVersion: '0.1.5',
      signingKey: SEED,
    });

    expect(created.format).toBe('karo-evidence/2');
    expect(created.pqcPublicKey).toMatch(/^[0-9a-f]{64}$/);
    expect(fs.existsSync(path.join(created.dir, 'manifest.pqc.sig'))).toBe(true);
    expect(fs.existsSync(path.join(created.dir, 'coverage.json'))).toBe(true);
    expect(fs.existsSync(path.join(created.dir, 'repro', 'f-jwt-1.sh'))).toBe(true);
    expect(fs.existsSync(path.join(created.dir, 'repro', 'f-jwt-1.ps1'))).toBe(true);

    const reproSh = fs.readFileSync(path.join(created.dir, 'repro', 'f-jwt-1.sh'), 'utf8');
    expect(reproSh).not.toContain('supersecret99');
    expect(reproSh).toContain('[REDACTED]');

    const cov = JSON.parse(fs.readFileSync(path.join(created.dir, 'coverage.json'), 'utf8')) as {
      rootCauses: Array<{ findingIds: string[]; compliance: Array<{ framework: string }> }>;
      gaps: Array<{ area: string }>;
    };
    expect(cov.rootCauses).toHaveLength(1);
    expect(cov.rootCauses[0]!.findingIds).toEqual(['f-jwt-1', 'f-jwt-2']);
    expect(cov.rootCauses[0]!.compliance.some((c) => c.framework === 'DPDP-2023')).toBe(true);
    expect(cov.gaps.some((g) => /External SAST/.test(g.area))).toBe(true);

    const verified = await verifyEvidenceBundle(created.dir, {
      expectedPqcKeyHex: created.pqcPublicKey,
      requirePqc: true,
    });
    expect(verified.valid).toBe(true);
    expect(verified.signatureValid).toBe(true);
    expect(verified.pqcSignatureValid).toBe(true);

    // Mismatched pinned PQC key fails closed
    const badPin = await verifyEvidenceBundle(created.dir, { expectedPqcKeyHex: 'ff'.repeat(32) });
    expect(badPin.valid).toBe(false);
    expect(badPin.pqcSignatureValid).toBe(false);

    // Deleting manifest.pqc.sig triggers hard downgrade failure
    fs.unlinkSync(path.join(created.dir, 'manifest.pqc.sig'));
    const downgraded = await verifyEvidenceBundle(created.dir);
    expect(downgraded.valid).toBe(false);
    expect(downgraded.pqcSignatureValid).toBe(false);
    expect(downgraded.errors.join(' ')).toMatch(/downgrade rejected/i);
  });

  it('rejects legacy karo-evidence/1 bundles when requirePqc is true', async () => {
    const { repoRoot, scope, ledger } = makeRepo();
    const legacy = await createEvidenceBundle(repoRoot, {
      findings: [],
      scope,
      worktrees: new WorktreeManager(repoRoot),
      ledgerPath: ledger.getPath(),
      toolVersion: '0.1.5',
      signingKey: SEED,
      disablePqc: true,
    });
    expect(legacy.format).toBe('karo-evidence/1');
    expect((await verifyEvidenceBundle(legacy.dir)).valid).toBe(true);

    const strict = await verifyEvidenceBundle(legacy.dir, { requirePqc: true });
    expect(strict.valid).toBe(false);
    expect(strict.pqcSignatureValid).toBe(false);
  });
});
