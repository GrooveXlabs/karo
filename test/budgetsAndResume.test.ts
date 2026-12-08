import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { KaroError } from '@errors/codes';
import {
  KARO_BUDGETS,
  createBudgetController,
  throwIfAborted,
  withBoundedRetry,
} from '@core/execution/budgets';
import {
  listRunCheckpoints,
  loadRunCheckpoint,
  saveRunCheckpoint,
  type RunCheckpoint,
} from '@core/execution/runCheckpoint';

const tempDirs: string[] = [];

function makeTempRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-m1-budgets-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Central budgets, AbortSignal propagation, bounded retries, and run checkpoints', () => {
  it('exposes all §15 central budget constants and cancels cleanly on timeout or parent abort', async () => {
    expect(KARO_BUDGETS.ASSERTION_TIMEOUT_MS).toBe(30_000);
    expect(KARO_BUDGETS.BYPASS_SWEEP_TIMEOUT_MS).toBe(120_000);
    expect(KARO_BUDGETS.BYPASS_MAX_VARIANTS).toBe(40);
    expect(KARO_BUDGETS.CACHE_PROBE_MAX_PER_PATH).toBe(3);
    expect(KARO_BUDGETS.SECRET_PROBE_TIMEOUT_MS).toBe(5_000);
    expect(KARO_BUDGETS.SECRET_PROBE_CONCURRENCY).toBe(2);
    expect(KARO_BUDGETS.REGRESSION_TEST_TIMEOUT_MS).toBe(10_000);
    expect(KARO_BUDGETS.VERIFY_ALL_TIMEOUT_MS).toBe(300_000);
    expect(KARO_BUDGETS.IMPACT_MAX_IMPORTERS).toBe(50);

    const budget = createBudgetController({ timeoutMs: 20, reason: 'Probe timeout' });
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(budget.signal.aborted).toBe(true);
    expect(budget.isTimedOut()).toBe(true);
    expect(() => throwIfAborted(budget.signal, 'probe')).toThrow(KaroError);
    try {
      throwIfAborted(budget.signal, 'probe');
    } catch (err) {
      expect((err as KaroError).exitCode).toBe(5);
    }
    budget.dispose();

    const parent = new AbortController();
    const linked = createBudgetController({ timeoutMs: 5_000, parentSignal: parent.signal });
    expect(linked.signal.aborted).toBe(false);
    parent.abort(new Error('Kill switch triggered'));
    expect(linked.signal.aborted).toBe(true);
    expect(linked.isTimedOut()).toBe(false);
    linked.dispose();
  });

  it('retries transient failures within bounds and halts immediately on non-retryable KaroError or abort', async () => {
    let attempts = 0;
    const result = await withBoundedRetry(
      async (attempt) => {
        attempts += 1;
        if (attempt < 2) {
          throw new Error('transient network blip');
        }
        return 'ok';
      },
      { maxRetries: 2, baseDelayMs: 1 }
    );
    expect(result).toBe('ok');
    expect(attempts).toBe(3);

    let scopeAttempts = 0;
    await expect(
      withBoundedRetry(
        async () => {
          scopeAttempts += 1;
          throw new KaroError({
            code: 'KARO_SCOPE_DENY',
            errorClass: 'scope',
            what: 'Blocked target.',
            why: 'Not in allowedTargets.',
            fix: 'Update allowedTargets.',
          });
        },
        { maxRetries: 3, baseDelayMs: 1 }
      )
    ).rejects.toThrow(/Blocked target/);
    expect(scopeAttempts).toBe(1);

    const controller = new AbortController();
    controller.abort();
    await expect(
      withBoundedRetry(async () => 'never', { maxRetries: 2, signal: controller.signal })
    ).rejects.toThrow(KaroError);
  });

  it('persists, loads, and lists run checkpoints atomically while blocking path-traversal runIds', () => {
    const repoRoot = makeTempRepo();

    const firstCp: RunCheckpoint = {
      schemaVersion: 2,
      runId: 'verify-run-01',
      command: 'verify-all',
      status: 'cancelled',
      createdAt: '2026-12-08T10:00:00.000Z',
      updatedAt: '2026-12-08T10:05:00.000Z',
      totalItems: 3,
      completedIds: ['f-1'],
      pendingIds: ['f-2', 'f-3'],
      metadata: { reason: 'kill-switch' },
    };
    const secondCp: RunCheckpoint = {
      schemaVersion: 2,
      runId: 'bypass-run-02',
      command: 'fix-bypass',
      status: 'paused',
      createdAt: '2026-12-08T11:00:00.000Z',
      updatedAt: '2026-12-08T11:10:00.000Z',
      totalItems: 10,
      completedIds: ['v-1', 'v-2'],
      pendingIds: ['v-3'],
      metadata: {},
    };

    const savedPath = saveRunCheckpoint(repoRoot, firstCp);
    expect(fs.existsSync(savedPath)).toBe(true);
    saveRunCheckpoint(repoRoot, secondCp);

    const loaded = loadRunCheckpoint(repoRoot, 'verify-run-01');
    expect(loaded).toEqual(firstCp);

    const listed = listRunCheckpoints(repoRoot);
    expect(listed.map((c) => c.runId)).toEqual(['bypass-run-02', 'verify-run-01']);

    expect(() => loadRunCheckpoint(repoRoot, '../escape')).toThrow(KaroError);
    expect(() => loadRunCheckpoint(repoRoot, 'missing-run')).toThrow(KaroError);
  });
});
