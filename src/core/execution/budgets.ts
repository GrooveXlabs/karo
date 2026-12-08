import { KaroError } from '@errors/codes';

export const KARO_BUDGETS = {
  ASSERTION_TIMEOUT_MS: 30_000,
  BYPASS_SWEEP_TIMEOUT_MS: 120_000,
  BYPASS_MAX_VARIANTS: 40,
  CACHE_PROBE_MAX_PER_PATH: 3,
  CACHE_PROBE_REQUEST_TIMEOUT_MS: 10_000,
  SECRET_PROBE_TIMEOUT_MS: 5_000,
  SECRET_PROBE_CONCURRENCY: 2,
  REGRESSION_TEST_TIMEOUT_MS: 10_000,
  VERIFY_ALL_TIMEOUT_MS: 300_000,
  IMPACT_MAX_IMPORTERS: 50,
  DEFAULT_MAX_RESPONSE_BYTES: 256 * 1024,
  DEFAULT_MAX_RETRIES: 2,
} as const;

const DEFAULT_BASE_DELAY_MS = 50;
const MAX_RETRY_CAP = 5;
const MIN_TIMEOUT_MS = 1;

export interface BudgetController {
  signal: AbortSignal;
  dispose: () => void;
  isTimedOut: () => boolean;
}

export function createBudgetController(opts: {
  timeoutMs: number;
  parentSignal?: AbortSignal;
  reason?: string;
}): BudgetController {
  const controller = new AbortController();
  const safeTimeoutMs = Math.max(MIN_TIMEOUT_MS, opts.timeoutMs);
  const timeoutReason = opts.reason ?? `Operation exceeded central budget of ${safeTimeoutMs}ms.`;
  let timedOut = false;

  const onParentAbort = (): void => {
    controller.abort(
      opts.parentSignal?.reason ??
        new KaroError({
          code: 'KARO_CANCELLED',
          errorClass: 'cancelled',
          what: 'Operation cancelled by caller signal.',
          why: 'Parent AbortSignal transitioned to aborted.',
          fix: 'Re-run the command or execute "karo resume <runId>" if a checkpoint exists.',
        })
    );
  };

  if (opts.parentSignal) {
    if (opts.parentSignal.aborted) {
      onParentAbort();
      return {
        signal: controller.signal,
        dispose: () => {},
        isTimedOut: () => false,
      };
    }
    opts.parentSignal.addEventListener('abort', onParentAbort, { once: true });
  }

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(
      new KaroError({
        code: 'KARO_BUDGET_TIMEOUT',
        errorClass: 'cancelled',
        what: timeoutReason,
        why: `Wall-clock budget (${safeTimeoutMs}ms) elapsed before completion.`,
        fix: 'Scope the target set or resume progress with "karo resume <runId>".',
      })
    );
  }, safeTimeoutMs);

  return {
    signal: controller.signal,
    dispose: () => {
      clearTimeout(timer);
      opts.parentSignal?.removeEventListener('abort', onParentAbort);
    },
    isTimedOut: () => timedOut,
  };
}

export function throwIfAborted(signal?: AbortSignal, context = 'operation'): void {
  if (!signal?.aborted) {
    return;
  }
  const rawReason = signal.reason;
  if (rawReason instanceof KaroError) {
    throw rawReason;
  }
  const detail = rawReason instanceof Error ? rawReason.message : String(rawReason ?? 'Aborted');
  throw new KaroError({
    code: 'KARO_CANCELLED',
    errorClass: 'cancelled',
    what: `Cancelled during ${context}.`,
    why: detail || 'AbortSignal was triggered.',
    fix: 'Retry the operation or run "karo resume <runId>" to continue from saved progress.',
    cause: rawReason,
  });
}

function waitWithSignal(delayMs: number, signal?: AbortSignal): Promise<void> {
  if (delayMs <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      try {
        throwIfAborted(signal, 'retry backoff');
      } catch (err) {
        reject(err);
      }
      return;
    }
    const onAbort = (): void => {
      clearTimeout(timer);
      try {
        throwIfAborted(signal, 'retry backoff');
      } catch (err) {
        reject(err);
      }
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, delayMs);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function isNonRetryableKaroError(err: unknown): boolean {
  if (!(err instanceof KaroError)) {
    return false;
  }
  return err.errorClass === 'cancelled' || err.errorClass === 'scope' || err.errorClass === 'config';
}

export async function withBoundedRetry<T>(
  fn: (attempt: number, signal?: AbortSignal) => Promise<T>,
  opts: {
    maxRetries: number;
    baseDelayMs?: number;
    signal?: AbortSignal;
    shouldRetry?: (err: unknown) => boolean;
  }
): Promise<T> {
  const maxRetries = Math.max(0, Math.min(opts.maxRetries, MAX_RETRY_CAP));
  const baseDelayMs = Math.max(0, opts.baseDelayMs ?? DEFAULT_BASE_DELAY_MS);

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    throwIfAborted(opts.signal, 'bounded retry');
    try {
      return await fn(attempt, opts.signal);
    } catch (err) {
      throwIfAborted(opts.signal, 'bounded retry');
      if (isNonRetryableKaroError(err)) {
        throw err;
      }
      const canRetry = attempt < maxRetries && (!opts.shouldRetry || opts.shouldRetry(err));
      if (!canRetry) {
        throw err;
      }
      const backoffMs = baseDelayMs * Math.pow(2, attempt);
      await waitWithSignal(backoffMs, opts.signal);
    }
  }
  throw new KaroError({
    code: 'KARO_RETRY_EXHAUSTED',
    errorClass: 'internal',
    what: 'Bounded retry loop exited unexpectedly.',
    why: 'All retry attempts finished without returning or throwing.',
    fix: 'Inspect the underlying operation and retry.',
  });
}
