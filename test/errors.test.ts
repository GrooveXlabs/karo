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
    expect(scopeErr.fix).toContain('karo scope show');

    const ssrfErr = toKaroError(new Error('Blocked by ssrf guard'));
    expect(ssrfErr.errorClass).toBe('scope');

    const canceledErr = toKaroError(new Error('Run was canceled mid-flight'));
    expect(canceledErr.errorClass).toBe('cancelled');
    expect(canceledErr.fix).toContain('karo resume');

    const primitiveErr = toKaroError('plain error with sk-secret1234567890abcdef', 'target');
    expect(primitiveErr.errorClass).toBe('target');
    expect(primitiveErr.what).not.toContain('sk-secret1234567890abcdef');
    expect(primitiveErr.fix).toContain('target service');

    for (const [cls, snippet] of [
      ['config', 'karo init'],
      ['network', 'DNS resolution'],
      ['tool', 'karo doctor'],
      ['internal', 'karo ledger verify'],
    ] as const) {
      const mapped = toKaroError('failure', cls);
      expect(mapped.code).toBe(`KARO_${cls.toUpperCase()}`);
      expect(mapped.fix).toContain(snippet);
      expect(mapped.why).toBe('failure');
    }

    const namedErr = new TypeError('bad arg');
    expect(toKaroError(namedErr).why).toContain('Raised TypeError:');

    // Scrubbing every pattern & depth truncation in details
    const multi = new KaroError({
      code: 'KARO_MULTI',
      errorClass: 'config',
      what: [
        ('github_' + 'pat_1234567890abcdef12345'),
        ('AK' + 'IAIOSFODNN7EXAMPLE'),
        ('xo' + 'xb-123456-abcdef1234'),
        ('gl' + 'pat-abcdef1234567890'),
        ('np' + 'm_1234567890abcdef1234'),
        ('py' + 'pi-AgEIcHlwaS5vcmcTest123456'),
        ('dckr_' + 'pat_offlineTest123456'),
        ('SG.' + 'abcdefghijkl.mnopqrstuvwxyz'),
        ('AIz' + 'aSyDummyKeyForOfflineTests1234567'),
        'cookie=secretcookieval',
        'secret=mysecretval123',
      ].join(' '),
      why: 'check arrays & depth',
      fix: 'retry',
      details: {
        arr: [('sk-' + 'live-secret1234567890'), { deep: { tooDeep: 'truncated-leaf' } }],
        num: 42,
      },
    });
    for (const leaked of [
      ('github_' + 'pat_1234567890abcdef12345'),
      ('AK' + 'IAIOSFODNN7EXAMPLE'),
      ('xo' + 'xb-123456-abcdef1234'),
      ('gl' + 'pat-abcdef1234567890'),
      ('np' + 'm_1234567890abcdef1234'),
      ('py' + 'pi-AgEIcHlwaS5vcmcTest123456'),
      ('dckr_' + 'pat_offlineTest123456'),
      ('SG.' + 'abcdefghijkl.mnopqrstuvwxyz'),
      ('AIz' + 'aSyDummyKeyForOfflineTests1234567'),
      'secretcookieval',
      'mysecretval123',
      ('sk-' + 'live-secret1234567890'),
    ]) {
      expect(multi.what).not.toContain(leaked);
      expect(JSON.stringify(multi.details)).not.toContain(leaked);
    }
    expect(JSON.stringify(multi.details)).toContain('[TRUNCATED]');
    expect(multi.details?.num).toBe(42);
  });

  it('formats colored output when stderr.isTTY is true and noColor is false', () => {
    const err = new KaroError({ code: 'K', errorClass: 'config', what: 'w', why: 'y', fix: 'f' });
    const origTty = process.stderr.isTTY;
    Object.defineProperty(process.stderr, 'isTTY', { value: true, configurable: true });
    try {
      const colored = formatKaroError(err, { noColor: false });
      expect(colored).toBe(
        ['\x1b[31mWhat:\x1b[0m w', '\x1b[33mWhy:\x1b[0m y', '\x1b[36mFix:\x1b[0m f'].join('\n')
      );
      // noColor omitted (undefined) or true must stay plain even on a TTY
      expect(formatKaroError(err)).toBe('What: w\nWhy: y\nFix: f');
      expect(formatKaroError(err, {})).toBe('What: w\nWhy: y\nFix: f');
      expect(formatKaroError(err, { noColor: true })).toBe('What: w\nWhy: y\nFix: f');
      Object.defineProperty(process.stderr, 'isTTY', { value: false, configurable: true });
      expect(formatKaroError(err, { noColor: false })).toBe('What: w\nWhy: y\nFix: f');
    } finally {
      Object.defineProperty(process.stderr, 'isTTY', { value: origTty, configurable: true });
    }
  });

  it('serializes toJSON exactly, preserves cause and name, trims fields, and bounds field length and detail depth', () => {
    const root = new Error('root cause');
    const err = new KaroError({
      code: '  KARO_PADDED  ',
      errorClass: 'tool',
      what: '   padded what   ',
      why: 'why',
      fix: 'fix',
      cause: root,
    });
    expect(err.name).toBe('KaroError');
    expect(err.code).toBe('KARO_PADDED');
    expect(err.what).toBe('padded what');
    expect(err.message).toBe('padded what');
    expect(err.cause).toBe(root);
    expect(err.details).toBeUndefined();
    expect(err.toJSON()).toEqual({
      code: 'KARO_PADDED',
      errorClass: 'tool',
      exitCode: 2,
      what: 'padded what',
      why: 'why',
      fix: 'fix',
    });
    expect(Object.keys(err.toJSON())).not.toContain('details');

    const noCause = new KaroError({ code: 'K', errorClass: 'tool', what: 'w', why: 'y', fix: 'f' });
    expect(noCause.cause).toBeUndefined();
    expect('cause' in noCause).toBe(false);

    const long = new KaroError({ code: 'K', errorClass: 'tool', what: 'A'.repeat(1500), why: 'y', fix: 'f' });
    expect(long.what).toHaveLength(1000);

    // Scrubbing that leaves only whitespace at the edges is trimmed after replacement
    const edge = new KaroError({ code: 'K', errorClass: 'tool', what: ('x sk-' + 'live-secret1234567890 '), why: 'y', fix: 'f' });
    expect(edge.what).toBe('x [REDACTED_KEY]');

    const withDetails = new KaroError({
      code: 'K',
      errorClass: 'tool',
      what: 'w',
      why: 'y',
      fix: 'f',
      details: { level1: { level2: 'kept', level2obj: { level3: 'cut' } }, list: ['a', ['b']], nil: null, flag: true, emptyStr: '' },
    });
    expect(withDetails.toJSON().details).toEqual({
      level1: { level2: 'kept', level2obj: { level3: '[TRUNCATED]' } },
      list: ['a', ['[TRUNCATED]']],
      nil: null,
      flag: true,
      emptyStr: '',
    });
  });

  it('infers error classes from exact names and individual message keywords', () => {
    const abortNamed = new Error('stopped');
    abortNamed.name = 'AbortError';
    expect(toKaroError(abortNamed).errorClass).toBe('cancelled');
    expect(toKaroError(abortNamed).why).toBe('Raised AbortError: stopped');

    const timeoutNamed = new Error('slow');
    timeoutNamed.name = 'TimeoutError';
    expect(toKaroError(timeoutNamed).errorClass).toBe('cancelled');

    const otherNamed = new Error('slow');
    otherNamed.name = 'RangeError';
    expect(toKaroError(otherNamed).errorClass).toBe('internal');

    expect(toKaroError(new Error('job was cancelled by operator')).errorClass).toBe('cancelled');
    expect(toKaroError(new Error('request aborted upstream')).errorClass).toBe('cancelled');
    expect(toKaroError(new Error('host is outside allowedTargets')).errorClass).toBe('scope');
    expect(toKaroError(new Error('blocked by SSRF policy')).errorClass).toBe('scope');
    expect(toKaroError(new Error('target out of scope')).errorClass).toBe('scope');
    expect(toKaroError(new Error('plain failure')).errorClass).toBe('internal');
    expect(toKaroError('primitive scope string').errorClass).toBe('internal');

    const plain = toKaroError(new Error('plain failure'));
    expect(plain.why).toBe('plain failure');
    expect(plain.code).toBe('KARO_INTERNAL');

    const tool = toKaroError('x', 'tool');
    expect(tool.fix).toBe('Run "karo doctor" to verify required local binaries and runtime dependencies.');
  });
});
