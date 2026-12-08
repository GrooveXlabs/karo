import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { AuditLedger } from '@core/audit/auditLedger';
import {
  DEPRECATION_WINDOW_MINORS,
  loadConfigWithMigrationCheck,
  migrateWorkspaceConfig,
} from '@core/config/configMigration';
import { KaroRuntime, getLedgerPath, getScopePath } from '@core/karoRuntime';
import { createLogger } from '@core/logging/logger';
import { saveFindingsSqlite, getSqlitePath } from '@core/agent/findingsSqliteStore';
import { FindingItemSchema } from '@shared/schemas';

const tempDirs: string[] = [];

function makeTempRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-m1-migrate-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Config versioning, 2-minor deprecation warning, and idempotent migration', () => {
  it('emits a 2-minor deprecation warning when loading a legacy v1 config and preserves compatibility', () => {
    const repoRoot = makeTempRepo();
    const karoDir = path.join(repoRoot, '.karo');
    fs.mkdirSync(karoDir, { recursive: true });
    fs.writeFileSync(
      getScopePath(repoRoot),
      JSON.stringify(
        {
          version: 1,
          engagementName: 'legacy-app',
          repoRoot,
          allowedTargets: ['staging.acme.test'],
          deniedTargets: [],
          allowPrivateNetwork: false,
          createdAt: '2026-01-01T00:00:00.000Z',
        },
        null,
        2
      ),
      'utf8'
    );

    const logLines: string[] = [];
    const logger = createLogger({ component: 'test', sink: (line) => logLines.push(line) });
    const loaded = loadConfigWithMigrationCheck(repoRoot, { logger });

    expect(loaded.schemaVersion).toBe(1);
    expect(loaded.needsMigration).toBe(true);
    expect(loaded.warnings).toHaveLength(1);
    expect(loaded.warnings[0]?.deprecated).toBe(true);
    expect(loaded.warnings[0]?.deprecationWindowMinors).toBe(DEPRECATION_WINDOW_MINORS);
    expect(loaded.warnings[0]?.fix).toContain('karo migrate');
    expect(logLines).toHaveLength(1);

    const runtime = new KaroRuntime(repoRoot, { logger });
    expect(runtime.getMigrationWarnings()).toHaveLength(1);
    expect(runtime.getScope().engagementName).toBe('legacy-app');
  });

  it('backs up workspace state, upgrades v1 config and SQLite schema_version to 2, records audit entry, and is idempotent', () => {
    const repoRoot = makeTempRepo();
    const karoDir = path.join(repoRoot, '.karo');
    fs.mkdirSync(karoDir, { recursive: true });
    fs.writeFileSync(
      getScopePath(repoRoot),
      JSON.stringify(
        {
          version: 1,
          engagementName: 'upgrade-me',
          repoRoot,
          allowedTargets: ['app.acme.test'],
          deniedTargets: [],
          allowPrivateNetwork: false,
          createdAt: '2026-02-01T00:00:00.000Z',
        },
        null,
        2
      ),
      'utf8'
    );
    saveFindingsSqlite(repoRoot, [
      FindingItemSchema.parse({
        id: 'f-1',
        severity: 'HIGH',
        title: 'Seed finding',
        target: 'https://app.acme.test/api',
        pocCommand: 'curl https://app.acme.test/api',
        pocVerified: false,
      }),
    ]);

    const first = migrateWorkspaceConfig(repoRoot);
    expect(first.migrated).toBe(true);
    expect(first.alreadyCurrent).toBe(false);
    expect(first.backupDir).toBeDefined();
    expect(fs.existsSync(path.join(first.backupDir!, 'karo.scope.json'))).toBe(true);
    expect(fs.existsSync(path.join(first.backupDir!, 'karo.sqlite'))).toBe(true);
    expect(fs.existsSync(path.join(first.backupDir!, 'findings.json'))).toBe(true);
    expect(first.config.schemaVersion).toBe(2);
    expect(first.sqliteUpdated).toBe(true);

    const db = new DatabaseSync(getSqlitePath(repoRoot));
    try {
      const row = db.prepare("SELECT value FROM store_meta WHERE key = 'schema_version'").get() as {
        value: string;
      };
      expect(row.value).toBe('2');
    } finally {
      db.close();
    }

    const ledger = new AuditLedger(getLedgerPath(repoRoot));
    expect(ledger.verify()).toEqual({ valid: true, count: 1 });
    const auditRaw = fs.readFileSync(getLedgerPath(repoRoot), 'utf8');
    expect(auditRaw).toContain('config.migrate');

    const reloaded = loadConfigWithMigrationCheck(repoRoot);
    expect(reloaded.schemaVersion).toBe(2);
    expect(reloaded.needsMigration).toBe(false);
    expect(reloaded.warnings).toEqual([]);

    const second = migrateWorkspaceConfig(repoRoot);
    expect(second.migrated).toBe(false);
    expect(second.alreadyCurrent).toBe(true);
    expect(second.backupDir).toBeUndefined();
  });
});
