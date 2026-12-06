import fs from 'node:fs';
import path from 'node:path';
import { FindingItemSchema, type FindingItem } from '@shared/schemas';

const VERIFY_LOCK_TTL_MS = 5 * 60 * 1000;
const RENAME_MAX_RETRIES = 3;

interface LockEntry {
  promise: Promise<unknown>;
  expiresAt: number;
}

const verifyInFlight = new Map<string, LockEntry>();

export function getFindingsPath(repoRoot: string): string {
  return path.join(repoRoot, '.karo', 'findings.json');
}

/** Loads persisted findings; backs up corrupt files instead of silently overwriting them. */
export function loadFindings(repoRoot: string): FindingItem[] {
  const file = getFindingsPath(repoRoot);
  if (!fs.existsSync(file)) return [];
  try {
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!Array.isArray(raw)) {
      throw new Error('findings.json root is not an array');
    }
    return raw.map((item) => FindingItemSchema.parse(item));
  } catch {
    try {
      const backupPath = `${file}.corrupt-${Date.now()}`;
      fs.copyFileSync(file, backupPath);
    } catch {
      // Best-effort backup
    }
    return [];
  }
}

/** Atomically writes findings.json via temp file + rename with bounded Windows EPERM retry. */
export function saveFindingsAtomic(repoRoot: string, items: FindingItem[]): void {
  const dir = path.join(repoRoot, '.karo');
  fs.mkdirSync(dir, { recursive: true });
  const target = getFindingsPath(repoRoot);
  const tmp = path.join(dir, `findings.json.tmp-${process.pid}-${Date.now()}`);
  const payload = JSON.stringify(items, null, 2);

  try {
    fs.writeFileSync(tmp, payload, 'utf8');
    let lastErr: unknown;
    for (let attempt = 0; attempt < RENAME_MAX_RETRIES; attempt += 1) {
      try {
        fs.renameSync(tmp, target);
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
  } finally {
    if (fs.existsSync(tmp)) {
      try {
        fs.unlinkSync(tmp);
      } catch {
        // Ignore cleanup failure
      }
    }
  }
}

/** Deduplicates/serializes concurrent verification runs per finding ID with a safety TTL. */
export async function withFindingVerifyLock<T>(findingId: string, fn: () => Promise<T>): Promise<T> {
  const now = Date.now();
  const existing = verifyInFlight.get(findingId);
  if (existing && existing.expiresAt > now) {
    return existing.promise as Promise<T>;
  }

  const run = fn().finally(() => {
    const current = verifyInFlight.get(findingId);
    if (current?.promise === run) {
      verifyInFlight.delete(findingId);
    }
  });
  verifyInFlight.set(findingId, { promise: run, expiresAt: now + VERIFY_LOCK_TTL_MS });
  return run;
}

export function isFindingVerifyInFlight(findingId: string): boolean {
  const entry = verifyInFlight.get(findingId);
  return Boolean(entry && entry.expiresAt > Date.now());
}
