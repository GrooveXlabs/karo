const SECRET_SCRUB_PATTERNS: ReadonlyArray<{ pattern: RegExp; replacement: string }> = [
  { pattern: /\bsk-[a-zA-Z0-9_-]{10,}\b/g, replacement: '[REDACTED_KEY]' },
  { pattern: /\bgh[pousr]_[A-Za-z0-9_]{12,}\b/g, replacement: '[REDACTED_GH_TOKEN]' },
  { pattern: /\bgithub_pat_[A-Za-z0-9_]{16,}\b/g, replacement: '[REDACTED_GH_PAT]' },
  { pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { pattern: /\bxox[bpa]-[A-Za-z0-9-]{10,}\b/g, replacement: '[REDACTED_SLACK_TOKEN]' },
  { pattern: /\bglpat-[A-Za-z0-9_-]{12,}\b/g, replacement: '[REDACTED_GITLAB_TOKEN]' },
  { pattern: /\bnpm_[A-Za-z0-9]{16,}\b/g, replacement: '[REDACTED_NPM_TOKEN]' },
  { pattern: /\bpypi-[A-Za-z0-9_-]{16,}\b/g, replacement: '[REDACTED_PYPI_TOKEN]' },
  { pattern: /\bdckr_pat_[A-Za-z0-9_-]{12,}\b/g, replacement: '[REDACTED_DOCKER_TOKEN]' },
  { pattern: /\bSG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/g, replacement: '[REDACTED_SENDGRID_KEY]' },
  { pattern: /\bAIza[0-9A-Za-z_-]{20,}\b/g, replacement: '[REDACTED_GCP_KEY]' },
  { pattern: /(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, replacement: '$1[REDACTED_TOKEN]' },
  { pattern: /((?:authorization|cookie|set-cookie|x-api-key)\s*[:=]\s*)([^\r\n;]+)/gi, replacement: '$1[REDACTED]' },
  { pattern: /([#?&](?:token|key|secret|session|auth|code|sig|password|jwt|bearer|credential)=)[^&\s"'<>#]+/gi, replacement: '$1[REDACTED]' },
  {
    pattern:
      /\b((?:token|secret|password|passwd|api[_-]?key|access[_-]?key|client[_-]?secret|session(?:[_-]?id)?|credential)\s*[=:]\s*)([^\s"'<>&;]{6,})/gi,
    replacement: '$1[REDACTED]',
  },
  { pattern: /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi, replacement: '$1[REDACTED]$3' },
];

const DEFAULT_WHAT = 'Karo could not complete the requested operation.';
const DEFAULT_WHY = 'An unexpected runtime condition occurred.';
const DEFAULT_FIX = 'Run "karo doctor" to inspect your environment and retry with --repo pointing to your workspace.';
const MAX_ERROR_FIELD_LEN = 1000;

export type KaroErrorClass =
  | 'config'
  | 'scope'
  | 'network'
  | 'target'
  | 'tool'
  | 'internal'
  | 'cancelled';

export const EXIT_CODES = {
  CLEAN: 0,
  OVER_THRESHOLD: 1,
  OPERATIONAL_ERROR: 2,
  VERIFICATION_REGRESSION: 3,
  SCOPE_VIOLATION: 4,
  CANCELLED: 5,
} as const;

export type KaroExitCode = (typeof EXIT_CODES)[keyof typeof EXIT_CODES];

export function errorClassToExitCode(errorClass: KaroErrorClass): KaroExitCode {
  if (errorClass === 'scope') return EXIT_CODES.SCOPE_VIOLATION;
  if (errorClass === 'cancelled') return EXIT_CODES.CANCELLED;
  return EXIT_CODES.OPERATIONAL_ERROR;
}

function scrubErrorText(raw: string, fallback: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  let scrubbed = trimmed;
  for (const { pattern, replacement } of SECRET_SCRUB_PATTERNS) {
    scrubbed = scrubbed.replace(pattern, replacement);
  }
  const clean = scrubbed.trim().slice(0, MAX_ERROR_FIELD_LEN);
  return clean || fallback;
}

function sanitizeDetailValue(value: unknown, depth: number): unknown {
  if (depth > 2) return '[TRUNCATED]';
  if (typeof value === 'string') {
    return scrubErrorText(value, '');
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeDetailValue(item, depth + 1));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = sanitizeDetailValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

export interface KaroErrorDetails {
  code: string;
  errorClass: KaroErrorClass;
  what: string;
  why: string;
  fix: string;
  cause?: unknown;
  details?: Record<string, unknown>;
}

export interface KaroErrorJson {
  code: string;
  errorClass: KaroErrorClass;
  exitCode: KaroExitCode;
  what: string;
  why: string;
  fix: string;
  details?: Record<string, unknown>;
}

export class KaroError extends Error {
  readonly code: string;
  readonly errorClass: KaroErrorClass;
  readonly exitCode: KaroExitCode;
  readonly what: string;
  readonly why: string;
  readonly fix: string;
  readonly details?: Record<string, unknown>;

  constructor(input: KaroErrorDetails) {
    const what = scrubErrorText(input.what, DEFAULT_WHAT);
    const why = scrubErrorText(input.why, DEFAULT_WHY);
    const fix = scrubErrorText(input.fix, DEFAULT_FIX);
    super(what, input.cause !== undefined ? { cause: input.cause } : undefined);
    this.name = 'KaroError';
    this.code = input.code.trim() || 'KARO_INTERNAL';
    this.errorClass = input.errorClass;
    this.exitCode = errorClassToExitCode(input.errorClass);
    this.what = what;
    this.why = why;
    this.fix = fix;
    if (input.details !== undefined) {
      this.details = sanitizeDetailValue(input.details, 0) as Record<string, unknown>;
    }
  }

  toJSON(): KaroErrorJson {
    return {
      code: this.code,
      errorClass: this.errorClass,
      exitCode: this.exitCode,
      what: this.what,
      why: this.why,
      fix: this.fix,
      ...(this.details !== undefined ? { details: this.details } : {}),
    };
  }
}

function defaultFixForClass(errorClass: KaroErrorClass): string {
  switch (errorClass) {
    case 'config':
      return 'Run "karo init" or inspect .karo/karo.scope.json and re-run with valid configuration.';
    case 'scope':
      return 'Add the authorized target to allowedTargets in .karo/karo.scope.json or run "karo scope show".';
    case 'network':
      return 'Verify target reachability, DNS resolution, and local proxy/firewall rules, then retry.';
    case 'target':
      return 'Confirm the target service is running and returning expected HTTP/command responses.';
    case 'tool':
      return 'Run "karo doctor" to verify required local binaries and runtime dependencies.';
    case 'cancelled':
      return 'Re-run the command or execute "karo resume <runId>" to continue from the last checkpoint.';
    case 'internal':
      return 'Run "karo doctor" and inspect the audit ledger with "karo ledger verify".';
  }
}

function defaultCodeForClass(errorClass: KaroErrorClass): string {
  return `KARO_${errorClass.toUpperCase()}`;
}

function inferErrorClass(err: unknown, fallbackClass: KaroErrorClass): KaroErrorClass {
  if (err instanceof Error) {
    if (err.name === 'AbortError' || err.name === 'TimeoutError') {
      return 'cancelled';
    }
    const lower = err.message.toLowerCase();
    if (lower.includes('aborted') || lower.includes('cancelled') || lower.includes('canceled')) {
      return 'cancelled';
    }
    if (lower.includes('scope') || lower.includes('outside allowedtargets') || lower.includes('ssrf')) {
      return 'scope';
    }
  }
  return fallbackClass;
}

export function toKaroError(err: unknown, fallbackClass: KaroErrorClass = 'internal'): KaroError {
  if (err instanceof KaroError) {
    return err;
  }
  const errorClass = inferErrorClass(err, fallbackClass);
  const rawMessage = err instanceof Error ? err.message : String(err);
  const what = scrubErrorText(rawMessage, DEFAULT_WHAT);
  const why = err instanceof Error && err.name !== 'Error'
    ? `Raised ${err.name}: ${what}`
    : what;
  return new KaroError({
    code: defaultCodeForClass(errorClass),
    errorClass,
    what,
    why,
    fix: defaultFixForClass(errorClass),
    cause: err,
  });
}

export function formatKaroError(err: KaroError, opts?: { noColor?: boolean }): string {
  const useColor = opts?.noColor === false && Boolean(process.stderr?.isTTY);
  if (useColor) {
    return [
      `\x1b[31mWhat:\x1b[0m ${err.what}`,
      `\x1b[33mWhy:\x1b[0m ${err.why}`,
      `\x1b[36mFix:\x1b[0m ${err.fix}`,
    ].join('\n');
  }
  return [`What: ${err.what}`, `Why: ${err.why}`, `Fix: ${err.fix}`].join('\n');
}
