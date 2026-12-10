import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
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

    const budget = createBudgetController({ timeoutMs: 20 });
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(budget.signal.aborted).toBe(true);
    expect(budget.isTimedOut()).toBe(true);
    try {
      throwIfAborted(budget.signal, 'probe-ctx');
      throw new Error('expected throw');
    } catch (err) {
      const k = err as KaroError;
      expect(k).toBeInstanceOf(KaroError);
      expect(k.code).toBe('KARO_BUDGET_TIMEOUT');
      expect(k.exitCode).toBe(5);
      expect(k.what).toContain('20ms');
      expect(k.why).toContain('elapsed');
      expect(k.fix).toContain('karo resume');
    }
    budget.dispose();

    const parent = new AbortController();
    const linked = createBudgetController({ timeoutMs: 5_000, parentSignal: parent.signal });
    expect(linked.signal.aborted).toBe(false);
    parent.abort();
    expect(linked.signal.aborted).toBe(true);
    expect(linked.isTimedOut()).toBe(false);
    try {
      throwIfAborted(linked.signal, 'linked');
      throw new Error('expected throw');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CANCELLED');
      expect(k.what).toContain('linked');
      expect(k.fix).toContain('karo resume');
    }
    linked.dispose();

    // Pre-aborted parentSignal preserves custom reason or falls back to KARO_CANCELLED
    const preAborted = new AbortController();
    preAborted.abort();
    const preBudget = createBudgetController({ timeoutMs: 5_000, parentSignal: preAborted.signal });
    expect(preBudget.signal.aborted).toBe(true);
    expect(preBudget.isTimedOut()).toBe(false);
    preBudget.dispose();

    const plainAbort = new AbortController();
    plainAbort.abort('custom abort string');
    try {
      throwIfAborted(plainAbort.signal, 'custom-ctx');
      throw new Error('expected throw');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CANCELLED');
      expect(k.what).toContain('custom-ctx');
      expect(k.why).toBe('custom abort string');
      expect(k.fix).toContain('karo resume');
    }
    // Pre-aborted parentSignal with undefined reason exercises default KARO_CANCELLED construction
    const fakePreAborted = {
      aborted: true,
      reason: undefined,
      addEventListener: () => {},
      removeEventListener: () => {},
    } as unknown as AbortSignal;
    const fakeBudget = createBudgetController({ timeoutMs: 5_000, parentSignal: fakePreAborted });
    expect(fakeBudget.signal.aborted).toBe(true);
    expect(fakeBudget.isTimedOut()).toBe(false);
    try {
      throwIfAborted(fakeBudget.signal);
      throw new Error('expected throw');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CANCELLED');
      expect(k.errorClass).toBe('cancelled');
      expect(k.what).toBe('Operation cancelled by caller signal.');
      expect(k.why).toBe('Parent AbortSignal transitioned to aborted.');
      expect(k.fix).toContain('karo resume <runId>');
    }
    fakeBudget.dispose();

    // Pre-aborted signal with undefined or empty reason triggers throwIfAborted default strings
    try {
      throwIfAborted({ aborted: true, reason: undefined } as unknown as AbortSignal);
      throw new Error('expected throw');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CANCELLED');
      expect(k.what).toContain('operation');
      expect(k.why).toBe('Aborted');
    }
    try {
      throwIfAborted({ aborted: true, reason: '' } as unknown as AbortSignal, 'ctx');
      throw new Error('expected throw');
    } catch (err) {
      const k = err as KaroError;
      expect(k.why).toBe('AbortSignal was triggered.');
    }

    // dispose() clears timer and removes abort listener cleanly
    const parentDispose = new AbortController();
    const removeSpy = vi.spyOn(parentDispose.signal, 'removeEventListener');
    vi.useFakeTimers();
    try {
      const cleanBudget = createBudgetController({ timeoutMs: 30, parentSignal: parentDispose.signal });
      cleanBudget.dispose();
      await vi.advanceTimersByTimeAsync(100);
      expect(cleanBudget.signal.aborted).toBe(false);
      expect(cleanBudget.isTimedOut()).toBe(false);
      expect(removeSpy).toHaveBeenCalledWith('abort', expect.any(Function));
      // Triggering once option: parentAbort listener fires only once if not disposed first
      const onceController = new AbortController();
      const onceBudget = createBudgetController({ timeoutMs: 1_000, parentSignal: onceController.signal });
      onceController.abort(new Error('first'));
      expect(onceBudget.signal.aborted).toBe(true);
      onceBudget.dispose();
    } finally {
      vi.useRealTimers();
      removeSpy.mockRestore();
    }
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

    // Non-retryable config KaroError fails after 1 attempt; retryable target KaroError retries; exhaustion throws original err
    let cfgCalls = 0;
    await expect(
      withBoundedRetry(
        async () => {
          cfgCalls += 1;
          throw new KaroError({ code: 'K_CFG', errorClass: 'config', what: 'bad cfg', why: 'missing', fix: 'init' });
        },
        { maxRetries: 2, baseDelayMs: 0 }
      )
    ).rejects.toThrow(/bad cfg/);
    expect(cfgCalls).toBe(1);

    let targetCalls = 0;
    await expect(
      withBoundedRetry(
        async () => {
          targetCalls += 1;
          throw new KaroError({ code: 'K_TGT', errorClass: 'target', what: 'flaky 503', why: 'down', fix: 'retry' });
        },
        { maxRetries: 1, baseDelayMs: 1 }
      )
    ).rejects.toThrow(/flaky 503/);
    expect(targetCalls).toBe(2);

    let predCalls = 0;
    await expect(
      withBoundedRetry(
        async () => {
          predCalls += 1;
          throw new Error('non-retryable');
        },
        { maxRetries: 3, baseDelayMs: 1, shouldRetry: () => false }
      )
    ).rejects.toThrow(/non-retryable/);
    expect(predCalls).toBe(1);

    // Cancel during backoff sleep
    const midAbort = new AbortController();
    setTimeout(() => midAbort.abort(new Error('mid-sleep stop')), 15);
    await expect(
      withBoundedRetry(
        async () => {
          throw new Error('retry me');
        },
        { maxRetries: 2, baseDelayMs: 500, signal: midAbort.signal }
      )
    ).rejects.toThrow(/retry backoff/i);

    // Non-retryable 'cancelled' KaroError stops at attempt 1; exponential backoff scales baseDelayMs * 2^attempt
    let cancelCalls = 0;
    await expect(
      withBoundedRetry(
        async () => {
          cancelCalls += 1;
          throw new KaroError({ code: 'K_CAN', errorClass: 'cancelled', what: 'stopped', why: 'user', fix: 'resume' });
        },
        { maxRetries: 3, baseDelayMs: 10 }
      )
    ).rejects.toThrow(/stopped/);
    expect(cancelCalls).toBe(1);

    vi.useFakeTimers();
    try {
      let timedAttempts = 0;
      const promise = withBoundedRetry(
        async () => {
          timedAttempts += 1;
          if (timedAttempts <= 2) {
            throw new Error('slow retry');
          }
          return 'recovered';
        },
        { maxRetries: 2, baseDelayMs: 100 }
      );
      await vi.advanceTimersByTimeAsync(99);
      expect(timedAttempts).toBe(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(timedAttempts).toBe(2);
      await vi.advanceTimersByTimeAsync(199);
      expect(timedAttempts).toBe(2);
      await vi.advanceTimersByTimeAsync(1);
      expect(await promise).toBe('recovered');
    } finally {
      vi.useRealTimers();
    }

    // Signal aborted right after shouldRetry (inside waitWithSignal entry guard)
    const lateAbort = new AbortController();
    await expect(
      withBoundedRetry(
        async () => {
          throw new Error('trigger late abort');
        },
        {
          maxRetries: 1,
          baseDelayMs: 50,
          signal: lateAbort.signal,
          shouldRetry: () => {
            lateAbort.abort(new Error('late abort in shouldRetry'));
            return true;
          },
        }
      )
    ).rejects.toThrow(/retry backoff/i);
  });

  it('persists, loads, and lists run checkpoints atomically while blocking path-traversal runIds', () => {
    const repoRoot = makeTempRepo();
    expect(listRunCheckpoints(repoRoot)).toEqual([]);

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
    expect(savedPath).toContain(path.join('.karo', 'runs'));
    expect(fs.existsSync(savedPath)).toBe(true);
    saveRunCheckpoint(repoRoot, secondCp);

    const loaded = loadRunCheckpoint(repoRoot, 'verify-run-01');
    expect(loaded).toEqual(firstCp);

    // Write stray non-checkpoint file, directory named *.checkpoint.json, invalid schema checkpoint, & corrupt checkpoint
    const runsDir = path.dirname(savedPath);
    fs.writeFileSync(path.join(runsDir, 'notes.txt'), 'ignore', 'utf8');
    fs.mkdirSync(path.join(runsDir, 'dir.checkpoint.json'), { recursive: true });
    fs.writeFileSync(path.join(runsDir, 'bad-schema.checkpoint.json'), JSON.stringify({ schemaVersion: 999 }), 'utf8');
    fs.writeFileSync(path.join(runsDir, 'broken-run.checkpoint.json'), '{not-json', 'utf8');

    const thirdCp: RunCheckpoint = {
      ...firstCp,
      runId: 'middle-run-03',
      updatedAt: '2026-12-08T10:07:00.000Z',
    };
    saveRunCheckpoint(repoRoot, thirdCp);

    const listed = listRunCheckpoints(repoRoot);
    expect(listed.map((c) => c.runId)).toEqual(['bypass-run-02', 'middle-run-03', 'verify-run-01']);

    try {
      loadRunCheckpoint(repoRoot, 'broken-run');
      throw new Error('expected corrupt checkpoint');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_CHECKPOINT_CORRUPT');
      expect(k.errorClass).toBe('config');
      expect(k.what).toContain('broken-run');
      expect(k.fix).toContain('broken-run.checkpoint.json');
    }

    try {
      saveRunCheckpoint(repoRoot, { ...firstCp, runId: '../escape' });
      throw new Error('expected invalid runId');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_INVALID_RUN_ID');
      expect(k.errorClass).toBe('config');
      expect(k.what).toContain('../escape');
      expect(k.why).toContain('path traversal');
      expect(k.fix).toContain('run-01');
    }

    expect(() => loadRunCheckpoint(repoRoot, '../escape')).toThrow(/Invalid checkpoint runId/);

    try {
      loadRunCheckpoint(repoRoot, 'missing-run');
      throw new Error('expected missing checkpoint');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_CHECKPOINT_NOT_FOUND');
      expect(k.errorClass).toBe('config');
      expect(k.what).toContain('missing-run');
      expect(k.why).toContain('does not exist');
      expect(k.fix).toContain('.karo/runs/');
    }

    // Transient EPERM during atomic rename retries and succeeds; fatal non-EPERM fails fast and cleans up tmp file
    const origRename = fs.renameSync;
    let permCount = 0;
    const spyEperm = vi.spyOn(fs, 'renameSync').mockImplementation((src, dest) => {
      permCount += 1;
      if (permCount === 1) {
        const e = new Error('transient perm lock') as NodeJS.ErrnoException;
        e.code = 'EPERM';
        throw e;
      }
      return origRename(src, dest);
    });
    try {
      saveRunCheckpoint(repoRoot, { ...firstCp, runId: 'eperm-retry-ok' });
      expect(permCount).toBe(2);
      expect(loadRunCheckpoint(repoRoot, 'eperm-retry-ok').runId).toBe('eperm-retry-ok');
    } finally {
      spyEperm.mockRestore();
    }

    let eioCount = 0;
    const spyEio = vi.spyOn(fs, 'renameSync').mockImplementation(() => {
      eioCount += 1;
      const e = new Error('fatal disk IO') as NodeJS.ErrnoException;
      e.code = 'EIO';
      throw e;
    });
    try {
      expect(() => saveRunCheckpoint(repoRoot, { ...firstCp, runId: 'eio-fail-fast' })).toThrow(/fatal disk IO/);
      expect(eioCount).toBe(1);
      const leftoverTmps = fs.readdirSync(runsDir).filter((n) => n.includes('.tmp-'));
      expect(leftoverTmps).toEqual([]);
    } finally {
      spyEio.mockRestore();
    }
  });
});
