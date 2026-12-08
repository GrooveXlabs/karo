import fs from 'node:fs';
import path from 'node:path';
import { KaroError } from '@errors/codes';
import {
  RunCheckpointSchema,
  type ResumableCommand,
  type RunCheckpoint,
} from '@shared/schemas';

export type { ResumableCommand, RunCheckpoint };

const SAFE_RUN_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/;
const RENAME_MAX_RETRIES = 3;
const CHECKPOINT_SUFFIX = '.checkpoint.json';

function assertSafeRunId(runId: string): void {
  if (!SAFE_RUN_ID_RE.test(runId)) {
    throw new KaroError({
      code: 'KARO_CONFIG_INVALID_RUN_ID',
      errorClass: 'config',
      what: `Invalid checkpoint runId '${runId}'.`,
      why: 'runId must match /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/ to prevent path traversal.',
      fix: 'Pass a safe alphanumeric runId (2-64 chars, letters/digits/_/-) such as "run-01".',
    });
  }
}

export function getCheckpointsDir(repoRoot: string): string {
  return path.join(repoRoot, '.karo', 'runs');
}

export function getCheckpointPath(repoRoot: string, runId: string): string {
  assertSafeRunId(runId);
  return path.join(getCheckpointsDir(repoRoot), `${runId}${CHECKPOINT_SUFFIX}`);
}

function renameWithRetry(src: string, dest: string): void {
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

export function saveRunCheckpoint(repoRoot: string, cp: RunCheckpoint): string {
  assertSafeRunId(cp.runId);
  const validated = RunCheckpointSchema.parse(cp);
  const dir = getCheckpointsDir(repoRoot);
  fs.mkdirSync(dir, { recursive: true });
  const target = getCheckpointPath(repoRoot, validated.runId);
  const tmp = path.join(dir, `${validated.runId}.tmp-${process.pid}-${Date.now()}`);
  const payload = JSON.stringify(validated, null, 2);

  try {
    fs.writeFileSync(tmp, payload, 'utf8');
    renameWithRetry(tmp, target);
    return target;
  } finally {
    if (fs.existsSync(tmp)) {
      try {
        fs.unlinkSync(tmp);
      } catch {
        // Ignore temp cleanup errors
      }
    }
  }
}

export function loadRunCheckpoint(repoRoot: string, runId: string): RunCheckpoint {
  const target = getCheckpointPath(repoRoot, runId);
  if (!fs.existsSync(target)) {
    throw new KaroError({
      code: 'KARO_CONFIG_CHECKPOINT_NOT_FOUND',
      errorClass: 'config',
      what: `Checkpoint for run '${runId}' was not found.`,
      why: `Expected file does not exist: ${target}`,
      fix: 'Run a resumable command first or inspect available runs under .karo/runs/.',
    });
  }
  try {
    const raw = JSON.parse(fs.readFileSync(target, 'utf8'));
    return RunCheckpointSchema.parse(raw);
  } catch (err) {
    throw new KaroError({
      code: 'KARO_CONFIG_CHECKPOINT_CORRUPT',
      errorClass: 'config',
      what: `Checkpoint for run '${runId}' is malformed.`,
      why: err instanceof Error ? err.message : String(err),
      fix: `Inspect or remove ${target} and start a fresh run.`,
      cause: err,
    });
  }
}

export function listRunCheckpoints(repoRoot: string): RunCheckpoint[] {
  const dir = getCheckpointsDir(repoRoot);
  if (!fs.existsSync(dir)) {
    return [];
  }
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const results: RunCheckpoint[] = [];
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(CHECKPOINT_SUFFIX)) {
      continue;
    }
    const fullPath = path.join(dir, entry.name);
    try {
      const stat = fs.lstatSync(fullPath);
      if (stat.isSymbolicLink()) continue;
      const parsed = RunCheckpointSchema.safeParse(JSON.parse(fs.readFileSync(fullPath, 'utf8')));
      if (parsed.success) {
        results.push(parsed.data);
      }
    } catch {
      // Skip unreadable or corrupt checkpoint files when listing
    }
  }
  return results.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}
