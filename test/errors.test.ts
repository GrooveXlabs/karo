import { describe, expect, it } from 'vitest';
import {
  EXIT_CODES,
  KaroError,
  errorClassToExitCode,
  formatKaroError,
  toKaroError,
  type KaroErrorClass,
} from '@errors/codes';

describe('KaroError taxonomy and exit code contract', () => {
  it('maps every error class deterministically to the documented 0-5 exit code contract', () => {
    expect(EXIT_CODES.CLEAN).toBe(0);
    expect(EXIT_CODES.OVER_THRESHOLD).toBe(1);
    expect(EXIT_CODES.OPERATIONAL_ERROR).toBe(2);
    expect(EXIT_CODES.VERIFICATION_REGRESSION).toBe(3);
    expect(EXIT_CODES.SCOPE_VIOLATION).toBe(4);
    expect(EXIT_CODES.CANCELLED).toBe(5);

    const operational: KaroErrorClass[] = ['config', 'network', 'target', 'tool', 'internal'];
    for (const errorClass of operational) {
      expect(errorClassToExitCode(errorClass)).toBe(2);
    }
    expect(errorClassToExitCode('scope')).toBe(4);
    expect(errorClassToExitCode('cancelled')).toBe(5);
  });

  it('enforces a non-empty, secret-redacted 3-part what/why/fix contract on every KaroError', () => {
    const err = new KaroError({
      code: 'KARO_AUTH_FAIL',
      errorClass: 'network',
      what: ('Request to https://admin:superpass@api.acme.test?token=tok123456 failed with sk-' + 'live-secret1234567890.'),
      why: 'Header Authorization: Bearer mysecrettokenvalue999 was rejected.',
      fix: 'Rotate token=anothersecret123 and re-run karo doctor.',
      details: {
        nested: {
          gh: ('gh' + 'p_1234567890abcdef1234567890'),
        },
      },
    });

    expect(err.exitCode).toBe(2);
    expect(err.what).not.toContain('superpass');
    expect(err.what).not.toContain('tok123456');
    expect(err.what).not.toContain(('sk-' + 'live-secret1234567890'));
    expect(err.why).not.toContain('mysecrettokenvalue999');
    expect(err.fix).not.toContain('anothersecret123');
    expect(JSON.stringify(err.toJSON())).not.toContain(('gh' + 'p_1234567890abcdef1234567890'));

    const blankErr = new KaroError({
      code: '',
      errorClass: 'internal',
      what: '   ',
      why: '',
      fix: ' ',
    });
    expect(blankErr.code).toBe('KARO_INTERNAL');
    expect(blankErr.what.length).toBeGreaterThan(0);
    expect(blankErr.why.length).toBeGreaterThan(0);
    expect(blankErr.fix.length).toBeGreaterThan(0);
  });

  it('formats errors deterministically into What, Why, and Fix sections without ANSI escapes when noColor is enabled', () => {
    const err = new KaroError({
      code: 'KARO_SCOPE_BLOCKED',
      errorClass: 'scope',
      what: 'Target evil.example is outside allowedTargets.',
      why: 'Deny-by-default scope policy blocked outbound egress.',
      fix: 'Add evil.example to allowedTargets in .karo/karo.scope.json.',
    });

    const formatted = formatKaroError(err, { noColor: true });
    expect(formatted).toBe(
      [
        'What: Target evil.example is outside allowedTargets.',
        'Why: Deny-by-default scope policy blocked outbound egress.',
        'Fix: Add evil.example to allowedTargets in .karo/karo.scope.json.',
      ].join('\n')
    );
  });

  it('converts AbortError, TimeoutError, scope messages, and primitive throws via toKaroError', () => {
    const existing = new KaroError({
      code: 'KARO_TOOL_MISSING',
      errorClass: 'tool',
      what: 'Missing binary.',
      why: 'Binary not found on disk.',
      fix: 'Configure an absolute path.',
    });
    expect(toKaroError(existing)).toBe(existing);

    const abortErr = new Error('Operation aborted by user');
    abortErr.name = 'AbortError';
    const mappedAbort = toKaroError(abortErr);
    expect(mappedAbort.errorClass).toBe('cancelled');
    expect(mappedAbort.exitCode).toBe(5);

    const timeoutErr = new Error('Request timed out');
    timeoutErr.name = 'TimeoutError';
    expect(toKaroError(timeoutErr).exitCode).toBe(5);

    const scopeErr = toKaroError(new Error('Target blocked: outside allowedTargets'));
    expect(scopeErr.errorClass).toBe('scope');
    expect(scopeErr.exitCode).toBe(4);

    const primitiveErr = toKaroError('plain error with sk-secret1234567890abcdef', 'target');
    expect(primitiveErr.errorClass).toBe('target');
    expect(primitiveErr.what).not.toContain('sk-secret1234567890abcdef');
  });
});
