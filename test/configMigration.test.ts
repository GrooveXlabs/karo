import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { KaroError } from '@errors/codes';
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

  it('validates missing, corrupt, invalid-schema, legacy version=2 configs, missing sqlite, backup collisions, and rename failures', () => {
    const missingRoot = makeTempRepo();
    try {
      loadConfigWithMigrationCheck(missingRoot);
      throw new Error('expected missing config error');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_MISSING');
      expect(k.errorClass).toBe('config');
      expect(k.what).toContain(missingRoot);
      expect(k.why).toContain('initialized');
      expect(k.fix).toContain(`karo init --repo ${missingRoot}`);
    }

    const badJsonRoot = makeTempRepo();
    fs.mkdirSync(path.join(badJsonRoot, '.karo'), { recursive: true });
    fs.writeFileSync(getScopePath(badJsonRoot), '{bad json', 'utf8');
    try {
      loadConfigWithMigrationCheck(badJsonRoot);
      throw new Error('expected parse error');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_PARSE_ERROR');
      expect(k.errorClass).toBe('config');
      expect(k.what).toContain('karo.scope.json');
      expect(k.fix).toContain('karo init');
    }

    fs.writeFileSync(
      getScopePath(badJsonRoot),
      JSON.stringify({ engagementName: 'missing-ver', repoRoot: badJsonRoot, createdAt: '2026-01-01T00:00:00.000Z' }),
      'utf8'
    );
    try {
      loadConfigWithMigrationCheck(badJsonRoot);
      throw new Error('expected schema error');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_INVALID');
      expect(k.errorClass).toBe('config');
      expect(k.what).toBe('Scope configuration failed schema validation.');
      expect(k.why).toContain('root:');
      expect(k.why).toContain('version or schemaVersion');
      expect(k.fix).toContain('karo migrate');
    }

    fs.writeFileSync(getScopePath(badJsonRoot), JSON.stringify({ version: 1 }), 'utf8');
    try {
      loadConfigWithMigrationCheck(badJsonRoot);
      throw new Error('expected multi-field schema error');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_INVALID');
      expect(k.why).toContain('; ');
    }

    // Legacy version: 2 (without schemaVersion property) returns version 2 directly
    const v2LegacyRoot = makeTempRepo();
    fs.mkdirSync(path.join(v2LegacyRoot, '.karo'), { recursive: true });
    fs.writeFileSync(
      getScopePath(v2LegacyRoot),
      JSON.stringify({
        version: 2,
        engagementName: 'v2-legacy-key',
        repoRoot: v2LegacyRoot,
        allowedTargets: ['app.acme.test'],
        deniedTargets: [],
        allowPrivateNetwork: false,
        createdAt: '2026-03-01T00:00:00.000Z',
      }),
      'utf8'
    );
    const v2Loaded = loadConfigWithMigrationCheck(v2LegacyRoot);
    expect(v2Loaded.schemaVersion).toBe(2);
    expect(v2Loaded.needsMigration).toBe(false);

    // Migrating workspace with NO sqlite file sets sqliteUpdated=false; logger records config.migrated; backup dir collision increments suffix
    const noSqliteRoot = makeTempRepo();
    fs.mkdirSync(path.join(noSqliteRoot, '.karo'), { recursive: true });
    const v1Body = {
      version: 1,
      engagementName: 'no-sqlite',
      repoRoot: noSqliteRoot,
      allowedTargets: ['app.acme.test'],
      deniedTargets: [],
      allowPrivateNetwork: false,
      createdAt: '2026-03-01T00:00:00.000Z',
    };
    const logs: string[] = [];
    const logger = createLogger({ component: 'mig', sink: (l) => logs.push(l) });

    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-09T12:00:00.000Z'));
    try {
      fs.writeFileSync(getScopePath(noSqliteRoot), JSON.stringify(v1Body), 'utf8');
      const res1 = migrateWorkspaceConfig(noSqliteRoot, { logger });
      expect(res1.sqliteUpdated).toBe(false);
      expect(logs.some((l) => l.includes('config.migrated') && l.includes('schemaVersion 2'))).toBe(true);

      // Re-seed v1 within exact same second -> collision appends -1 and -2
      fs.writeFileSync(getScopePath(noSqliteRoot), JSON.stringify(v1Body), 'utf8');
      const res2 = migrateWorkspaceConfig(noSqliteRoot);
      expect(res2.backupDir).toMatch(/-1$/);
      fs.writeFileSync(getScopePath(noSqliteRoot), JSON.stringify(v1Body), 'utf8');
      const res3 = migrateWorkspaceConfig(noSqliteRoot);
      expect(res3.backupDir).toMatch(/-2$/);
    } finally {
      vi.useRealTimers();
    }

    // SQLite file missing store_meta table -> creates/upgrades store_meta cleanly (sqliteUpdated=true)
    const emptySqliteRoot = makeTempRepo();
    fs.mkdirSync(path.join(emptySqliteRoot, '.karo'), { recursive: true });
    fs.writeFileSync(getScopePath(emptySqliteRoot), JSON.stringify({ ...v1Body, repoRoot: emptySqliteRoot }), 'utf8');
    const emptyDb = new DatabaseSync(getSqlitePath(emptySqliteRoot));
    emptyDb.exec('CREATE TABLE other_tbl (id TEXT)');
    emptyDb.close();
    expect(migrateWorkspaceConfig(emptySqliteRoot).sqliteUpdated).toBe(true);

    // Transient EPERM retry & fatal EIO cleanup during atomic scope write
    const retryRoot = makeTempRepo();
    fs.mkdirSync(path.join(retryRoot, '.karo'), { recursive: true });
    fs.writeFileSync(getScopePath(retryRoot), JSON.stringify({ ...v1Body, repoRoot: retryRoot }), 'utf8');
    const origRename = fs.renameSync;
    let permAttempts = 0;
    const permSpy = vi.spyOn(fs, 'renameSync').mockImplementation((src, dest) => {
      permAttempts += 1;
      if (permAttempts === 1) {
        const e = new Error('busy') as NodeJS.ErrnoException;
        e.code = 'EPERM';
        throw e;
      }
      return origRename(src, dest);
    });
    try {
      expect(migrateWorkspaceConfig(retryRoot).migrated).toBe(true);
      expect(permAttempts).toBe(2);
    } finally {
      permSpy.mockRestore();
    }

    const eioRoot = makeTempRepo();
    fs.mkdirSync(path.join(eioRoot, '.karo'), { recursive: true });
    fs.writeFileSync(getScopePath(eioRoot), JSON.stringify({ ...v1Body, repoRoot: eioRoot }), 'utf8');
    let eioAttempts = 0;
    const eioSpy = vi.spyOn(fs, 'renameSync').mockImplementation(() => {
      eioAttempts += 1;
      const e = new Error('disk io err') as NodeJS.ErrnoException;
      e.code = 'EIO';
      throw e;
    });
    try {
      expect(() => migrateWorkspaceConfig(eioRoot)).toThrow(/disk io err/);
      expect(eioAttempts).toBe(1);
      expect(fs.readdirSync(path.join(eioRoot, '.karo')).filter((n) => n.includes('.tmp-'))).toEqual([]);
    } finally {
      eioSpy.mockRestore();
    }
  });
});
