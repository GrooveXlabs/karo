import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { KaroError } from '@errors/codes';
import { AuditLedger } from '@core/audit/auditLedger';
import type { KaroLogger } from '@core/logging/logger';
import {
  CURRENT_SCHEMA_VERSION,
  ScopeConfigSchema,
  type ScopeConfig,
} from '@shared/schemas';

export const DEPRECATION_WINDOW_MINORS = 2;
const RENAME_MAX_RETRIES = 3;
const COMPACT_ISO_MS_RE = /\.\d{3}Z$/;

export interface ConfigDeprecationWarning {
  code: string;
  deprecated: true;
  deprecationWindowMinors: number;
  message: string;
  fix: string;
}

export interface ConfigLoadResult {
  config: ScopeConfig;
  schemaVersion: 1 | 2;
  needsMigration: boolean;
  warnings: ConfigDeprecationWarning[];
}

export interface MigrationResult {
  migrated: boolean;
  alreadyCurrent: boolean;
  backupDir?: string;
  scopePath: string;
  config: ScopeConfig;
  sqliteUpdated: boolean;
}

function getScopeFilePath(repoRoot: string): string {
  return path.join(repoRoot, '.karo', 'karo.scope.json');
}

function getSqliteFilePath(repoRoot: string): string {
  return path.join(repoRoot, '.karo', 'karo.sqlite');
}

function getFindingsFilePath(repoRoot: string): string {
  return path.join(repoRoot, '.karo', 'findings.json');
}

function getLedgerFilePath(repoRoot: string): string {
  return path.join(repoRoot, '.karo', 'audit.jsonl');
}

function readEffectiveSchemaVersion(config: ScopeConfig): 1 | 2 {
  if (config.schemaVersion === 2 || config.schemaVersion === 1) {
    return config.schemaVersion;
  }
  if (config.version === 2) {
    return 2;
  }
  return 1;
}

function renameFileWithRetry(src: string, dest: string): void {
  let lastErr: unknown;
  for (let attempt = 0; attempt < RENAME_MAX_RETRIES; attempt += 1) {
    try {
      fs.renameSync(src, dest);
      return;
    } catch (err) {
      lastErr = err;
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'EPERM' && code !== 'EACCES') {
        throw err;
      }
    }
  }
  throw lastErr;
}

function writeFileAtomic(targetPath: string, content: string): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${targetPath}.tmp-${process.pid}-${Date.now()}`;
  try {
    fs.writeFileSync(tmpPath, content, 'utf8');
    renameFileWithRetry(tmpPath, targetPath);
  } finally {
    if (fs.existsSync(tmpPath)) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore temp cleanup errors
      }
    }
  }
}

function createCompactBackupDir(repoRoot: string, now: Date): string {
  const compactIso = now.toISOString().replace(/[-:]/g, '').replace(COMPACT_ISO_MS_RE, 'Z');
  const backupsRoot = path.join(repoRoot, '.karo', 'backups');
  fs.mkdirSync(backupsRoot, { recursive: true });
  let candidate = path.join(backupsRoot, compactIso);
  let suffix = 1;
  while (fs.existsSync(candidate)) {
    candidate = path.join(backupsRoot, `${compactIso}-${suffix}`);
    suffix += 1;
  }
  fs.mkdirSync(candidate, { recursive: true });
  return candidate;
}

function copyIfExists(srcPath: string, destDir: string): void {
  if (!fs.existsSync(srcPath)) {
    return;
  }
  const destPath = path.join(destDir, path.basename(srcPath));
  fs.copyFileSync(srcPath, destPath);
}

function readSqliteSchemaVersion(dbPath: string): string | undefined {
  if (!fs.existsSync(dbPath)) {
    return undefined;
  }
  const db = new DatabaseSync(dbPath);
  try {
    const tableRow = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'store_meta'")
      .get() as { name?: string } | undefined;
    if (!tableRow?.name) {
      return undefined;
    }
    const row = db
      .prepare("SELECT value FROM store_meta WHERE key = 'schema_version'")
      .get() as { value?: string } | undefined;
    return row?.value;
  } finally {
    db.close();
  }
}

function upgradeSqliteSchemaVersion(dbPath: string): boolean {
  if (!fs.existsSync(dbPath)) {
    return false;
  }
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`
      CREATE TABLE IF NOT EXISTS store_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);
    db.prepare(
      `INSERT INTO store_meta (key, value) VALUES ('schema_version', '2')
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`
    ).run();
    return true;
  } finally {
    db.close();
  }
}

export function loadConfigWithMigrationCheck(
  repoRoot: string,
  opts: { logger?: KaroLogger } = {}
): ConfigLoadResult {
  const scopePath = getScopeFilePath(repoRoot);
  if (!fs.existsSync(scopePath)) {
    throw new KaroError({
      code: 'KARO_CONFIG_MISSING',
      errorClass: 'config',
      what: `Scope configuration not found at ${scopePath}.`,
      why: 'The workspace has not been initialized with a Karo engagement config.',
      fix: `Run "karo init --repo ${repoRoot}" to create .karo/karo.scope.json.`,
    });
  }

  let rawJson: unknown;
  try {
    rawJson = JSON.parse(fs.readFileSync(scopePath, 'utf8'));
  } catch (err) {
    throw new KaroError({
      code: 'KARO_CONFIG_PARSE_ERROR',
      errorClass: 'config',
      what: `Could not parse ${scopePath}.`,
      why: err instanceof Error ? err.message : String(err),
      fix: 'Fix the JSON syntax in .karo/karo.scope.json or re-run "karo init".',
      cause: err,
    });
  }

  const parsedResult = ScopeConfigSchema.safeParse({
    ...(rawJson !== null && typeof rawJson === 'object' ? rawJson : {}),
    repoRoot,
  });
  if (!parsedResult.success) {
    throw new KaroError({
      code: 'KARO_CONFIG_INVALID',
      errorClass: 'config',
      what: 'Scope configuration failed schema validation.',
      why: parsedResult.error.issues.map((issue) => `${issue.path.join('.') || 'root'}: ${issue.message}`).join('; '),
      fix: 'Update .karo/karo.scope.json to match schema v1 or v2, or run "karo migrate".',
    });
  }

  const config = parsedResult.data;
  const schemaVersion = readEffectiveSchemaVersion(config);
  const warnings: ConfigDeprecationWarning[] = [];
  const needsMigration = schemaVersion < CURRENT_SCHEMA_VERSION;

  if (needsMigration) {
    const warning: ConfigDeprecationWarning = {
      code: 'KARO_CONFIG_V1_DEPRECATED',
      deprecated: true,
      deprecationWindowMinors: DEPRECATION_WINDOW_MINORS,
      message: `Legacy scope config (schemaVersion ${schemaVersion}) is deprecated and will be dropped after ${DEPRECATION_WINDOW_MINORS} minor releases.`,
      fix: 'Run "karo migrate" to back up .karo/ state and upgrade to schemaVersion 2.',
    };
    warnings.push(warning);
    opts.logger?.warn('config.deprecated', warning.message, {
      code: warning.code,
      schemaVersion,
      deprecationWindowMinors: DEPRECATION_WINDOW_MINORS,
      fix: warning.fix,
    });
  }

  return { config, schemaVersion, needsMigration, warnings };
}

export function migrateWorkspaceConfig(
  repoRoot: string,
  opts: { now?: Date; logger?: KaroLogger } = {}
): MigrationResult {
  const scopePath = getScopeFilePath(repoRoot);
  const loaded = loadConfigWithMigrationCheck(repoRoot, { logger: opts.logger });
  const sqlitePath = getSqliteFilePath(repoRoot);
  const sqliteVersion = readSqliteSchemaVersion(sqlitePath);
  const sqliteNeedsUpgrade = fs.existsSync(sqlitePath) && sqliteVersion !== String(CURRENT_SCHEMA_VERSION);

  if (!loaded.needsMigration && !sqliteNeedsUpgrade) {
    return {
      migrated: false,
      alreadyCurrent: true,
      scopePath,
      config: loaded.config,
      sqliteUpdated: false,
    };
  }

  const backupDir = createCompactBackupDir(repoRoot, opts.now ?? new Date());
  copyIfExists(scopePath, backupDir);
  copyIfExists(sqlitePath, backupDir);
  copyIfExists(`${sqlitePath}-wal`, backupDir);
  copyIfExists(`${sqlitePath}-shm`, backupDir);
  copyIfExists(getFindingsFilePath(repoRoot), backupDir);

  const upgradedConfig = ScopeConfigSchema.parse({
    ...loaded.config,
    schemaVersion: CURRENT_SCHEMA_VERSION,
    version: loaded.config.version ?? 1,
    repoRoot,
  });

  if (loaded.needsMigration) {
    writeFileAtomic(scopePath, `${JSON.stringify(upgradedConfig, null, 2)}\n`);
  }

  const sqliteUpdated = sqliteNeedsUpgrade ? upgradeSqliteSchemaVersion(sqlitePath) : false;

  const ledger = new AuditLedger(getLedgerFilePath(repoRoot));
  ledger.append({
    actor: 'cli',
    action: 'config.migrate',
    target: 'karo.scope.json',
    decision: 'info',
    reason: `Migrated workspace config to schemaVersion=${CURRENT_SCHEMA_VERSION} (sqliteUpdated=${String(sqliteUpdated)}, backup=${path.basename(backupDir)}).`,
  });

  opts.logger?.info('config.migrated', 'Workspace configuration upgraded to schemaVersion 2.', {
    backupDir,
    sqliteUpdated,
  });

  return {
    migrated: true,
    alreadyCurrent: false,
    backupDir,
    scopePath,
    config: upgradedConfig,
    sqliteUpdated,
  };
}
