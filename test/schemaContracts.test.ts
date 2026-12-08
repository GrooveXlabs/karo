import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildSchemaContractArtifacts,
  emitSchemaContracts,
  verifySchemaContracts,
} from '@core/config/schemaContracts';
import {
  AssertionMatcherSchema,
  AssertionSpecSchema,
  CURRENT_SCHEMA_VERSION,
  FindingItemSchema,
  ScopeConfigSchema,
  VerificationStatusSchema,
} from '@shared/schemas';

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Unified v2 schemas and JSON/SARIF schema contracts', () => {
  it('supports both v1 and v2 ScopeConfig objects while rejecting configs without a version marker', () => {
    const v1 = ScopeConfigSchema.parse({
      version: 1,
      engagementName: 'v1-repo',
      repoRoot: 'D:\\repo',
      createdAt: new Date().toISOString(),
    });
    expect(v1.version).toBe(1);

    const v2 = ScopeConfigSchema.parse({
      schemaVersion: CURRENT_SCHEMA_VERSION,
      engagementName: 'v2-repo',
      repoRoot: 'D:\\repo',
      locale: 'en-IN',
      budgets: { assertionTimeoutMs: 30_000, bypassMaxVariants: 40 },
      plugins: ['acme.header-scanner'],
      createdAt: new Date().toISOString(),
    });
    expect(v2.schemaVersion).toBe(2);
    expect(v2.locale).toBe('en-IN');

    expect(() =>
      ScopeConfigSchema.parse({
        engagementName: 'missing-version',
        repoRoot: 'D:\\repo',
        createdAt: new Date().toISOString(),
      })
    ).toThrow();
  });

  it('validates all 7 verification states, deterministic assertion matchers, and additive FindingItem fields', () => {
    for (const state of ['open', 'patched', 'asserting', 'verified', 'partial', 'regression', 'inconclusive']) {
      expect(VerificationStatusSchema.parse(state)).toBe(state);
    }

    expect(() => AssertionMatcherSchema.parse({})).toThrow(/at least one deterministic matcher/);

    const spec = AssertionSpecSchema.parse({
      kind: 'exploit_fails',
      repeats: 5,
      method: 'GET',
      url: 'http://127.0.0.1:4199/api/orders/102',
      matcher: { status: 403, bodyExcludes: 'secret' },
    });

    const finding = FindingItemSchema.parse({
      id: 'f-v2-1',
      severity: 'HIGH',
      title: 'IDOR order endpoint',
      target: 'http://127.0.0.1:4199/api/orders/102',
      pocCommand: 'curl http://127.0.0.1:4199/api/orders/102',
      pocVerified: false,
      verificationStatus: 'asserting',
      assertions: [spec],
      impactMeta: {
        baseRef: 'HEAD~1',
        changedFiles: ['routes/orders.ts'],
        affectedEndpoints: ['/api/orders/:id'],
        targetedTests: ['test/orders.test.ts'],
        importerCount: 2,
        truncated: false,
        scannedAt: new Date().toISOString(),
      },
    });
    expect(finding.assertions).toHaveLength(1);
    expect(finding.impactMeta?.affectedEndpoints).toEqual(['/api/orders/:id']);
  });

  it('generates and verifies JSON schemas for scope v2, findings v2, and SARIF 2.1.0 with drift detection', () => {
    const artifacts = buildSchemaContractArtifacts();
    expect(artifacts.map((a) => a.filename)).toEqual([
      'karo-scope-v2.schema.json',
      'karo-findings-v2.schema.json',
      'karo-sarif-2.1.0.schema.json',
    ]);

    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-m1-schemas-'));
    tempDirs.push(tempDir);
    const written = emitSchemaContracts(tempDir);
    expect(written).toHaveLength(3);
    expect(verifySchemaContracts(tempDir)).toEqual({ valid: true, diffs: [] });

    fs.appendFileSync(written[0]!, '\n// drift\n', 'utf8');
    const drifted = verifySchemaContracts(tempDir);
    expect(drifted.valid).toBe(false);
    expect(drifted.diffs[0]).toContain('karo-scope-v2.schema.json');

    const repoSchemasDir = path.resolve(process.cwd(), 'schemas');
    if (fs.existsSync(path.join(repoSchemasDir, 'karo-scope-v2.schema.json'))) {
      expect(verifySchemaContracts(repoSchemasDir)).toEqual({ valid: true, diffs: [] });
    }
  });
});
