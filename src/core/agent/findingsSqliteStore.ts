import { DatabaseSync } from 'node:sqlite';
import { existsSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { FindingItemSchema, type FindingItem } from '@shared/schemas';
import {
  loadFindings as loadJsonFindings,
  saveFindingsAtomic as saveJsonFindingsAtomic,
} from '@core/agent/findingsStore';

const DB_FILENAME = 'karo.sqlite';
const FINDINGS_JSON_FILENAME = 'findings.json';

export function getSqlitePath(repoRoot: string): string {
  return path.join(repoRoot, '.karo', DB_FILENAME);
}

function initSchema(db: DatabaseSync): void {
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec(`
    CREATE TABLE IF NOT EXISTS findings (
      id TEXT PRIMARY KEY,
      position INTEGER NOT NULL,
      payload_json TEXT NOT NULL,
      verification_status TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS verification_history (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      finding_id TEXT NOT NULL,
      executed_at TEXT NOT NULL,
      mode TEXT NOT NULL,
      kind TEXT NOT NULL,
      passed INTEGER NOT NULL,
      status_after TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS store_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);
}

function writeItemsInTx(db: DatabaseSync, items: FindingItem[]): void {
  db.exec('BEGIN IMMEDIATE;');
  try {
    db.exec('DELETE FROM findings;');
    const insertFinding = db.prepare(`
      INSERT INTO findings (id, position, payload_json, verification_status, updated_at)
      VALUES (?, ?, ?, ?, ?)
    `);
    const insertHistory = db.prepare(`
      INSERT INTO verification_history (finding_id, executed_at, mode, kind, passed, status_after, payload_json)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    const now = new Date().toISOString();
    items.forEach((item, index) => {
      const validated = FindingItemSchema.parse(item);
      insertFinding.run(
        validated.id,
        index,
        JSON.stringify(validated),
        validated.verificationStatus,
        now
      );
      for (const h of validated.verificationHistory) {
        insertHistory.run(
          validated.id,
          h.executedAt,
          h.mode,
          h.kind,
          h.passed ? 1 : 0,
          h.statusAfter,
          JSON.stringify(h)
        );
      }
    });
    db.prepare(`
      INSERT INTO store_meta (key, value) VALUES ('schema_version', '1')
      ON CONFLICT(key) DO UPDATE SET value = excluded.value
    `).run();
    db.exec('COMMIT;');
  } catch (err) {
    try {
      db.exec('ROLLBACK;');
    } catch {
      // Transaction already aborted
    }
    throw err;
  }
}

/** Loads findings from WAL SQLite, auto-importing legacy .karo/findings.json on first open. */
export function loadFindingsSqlite(repoRoot: string): FindingItem[] {
  const dbPath = getSqlitePath(repoRoot);
  mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  try {
    initSchema(db);
    const countRow = db.prepare('SELECT COUNT(*) AS count FROM findings').get() as { count: number };
    if (countRow.count === 0) {
      const jsonPath = path.join(repoRoot, '.karo', FINDINGS_JSON_FILENAME);
      if (existsSync(jsonPath)) {
        const legacyItems = loadJsonFindings(repoRoot);
        if (legacyItems.length > 0) {
          writeItemsInTx(db, legacyItems);
        }
      }
    }
    const rows = db.prepare('SELECT payload_json FROM findings ORDER BY position ASC').all() as Array<{
      payload_json: string;
    }>;
    return rows.map((row) => FindingItemSchema.parse(JSON.parse(row.payload_json)));
  } finally {
    db.close();
  }
}

/** Saves findings transactionally to SQLite WAL and mirrors legacy findings.json atomically. */
export function saveFindingsSqlite(repoRoot: string, items: FindingItem[]): void {
  const dbPath = getSqlitePath(repoRoot);
  mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  try {
    initSchema(db);
    writeItemsInTx(db, items);
  } finally {
    db.close();
  }
  saveJsonFindingsAtomic(repoRoot, items);
}

/** Reports WAL mode and row counts without leaving open SQLite handles. */
export function getStorageStatus(repoRoot: string): {
  sqlitePath: string;
  sqliteWal: boolean;
  findingsCount: number;
} {
  const dbPath = getSqlitePath(repoRoot);
  if (!existsSync(dbPath)) {
    return { sqlitePath: dbPath, sqliteWal: false, findingsCount: 0 };
  }
  const db = new DatabaseSync(dbPath);
  try {
    initSchema(db);
    const walRow = db.prepare('PRAGMA journal_mode;').get() as { journal_mode: string };
    const countRow = db.prepare('SELECT COUNT(*) AS count FROM findings').get() as { count: number };
    return {
      sqlitePath: dbPath,
      sqliteWal: String(walRow.journal_mode).toLowerCase() === 'wal',
      findingsCount: countRow.count,
    };
  } finally {
    db.close();
  }
}
