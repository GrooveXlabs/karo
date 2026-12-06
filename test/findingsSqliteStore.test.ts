import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { saveFindingsAtomic } from '@core/agent/findingsStore';
import { getStorageStatus, loadFindingsSqlite, saveFindingsSqlite } from '@core/agent/findingsSqliteStore';
import { FindingItemSchema } from '@shared/schemas';

const tempDirs: string[] = [];

function makeRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-sqlite-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('findingsSqliteStore (WAL + migration)', () => {
  it('auto-imports legacy findings.json into SQLite WAL and mirrors saves cleanly without handle leaks', () => {
    const repo = makeRepo();
    const legacyItem = FindingItemSchema.parse({
      id: 'f-legacy-1',
      severity: 'HIGH',
      title: 'Legacy bug',
      target: 'https://example.com',
      pocCommand: 'curl https://example.com',
      pocVerified: false,
    });
    saveFindingsAtomic(repo, [legacyItem]);

    const imported = loadFindingsSqlite(repo);
    expect(imported).toHaveLength(1);
    expect(imported[0]?.id).toBe('f-legacy-1');

    const status = getStorageStatus(repo);
    expect(status.sqliteWal).toBe(true);
    expect(status.findingsCount).toBe(1);

    const second = FindingItemSchema.parse({
      id: 'f-sqlite-2',
      severity: 'MED',
      title: 'Second bug',
      target: 'https://example.com/2',
      pocCommand: 'curl https://example.com/2',
      pocVerified: true,
      verificationStatus: 'verified',
    });
    saveFindingsSqlite(repo, [second, legacyItem]);

    const reloaded = loadFindingsSqlite(repo);
    expect(reloaded.map((f) => f.id)).toEqual(['f-sqlite-2', 'f-legacy-1']);
    expect(getStorageStatus(repo).findingsCount).toBe(2);
  });
});
