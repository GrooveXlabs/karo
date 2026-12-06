import { describe, expect, it } from 'vitest';
import type { ScopeConfig } from '@shared/schemas';
import { ScopeEngine } from '@core/scope/scopeEngine';
import {
  SCANNER_LIMITS,
  buildScannerArgs,
  clampScanOptions,
  normalizeScanTarget,
  parseScannerJsonl,
  sanitizeSeverities,
  summarizeScanRecords,
} from '@core/scanners/scannerPresets';

function makeScope(patch: Partial<ScopeConfig> = {}): ScopeConfig {
  return {
    version: 1,
    engagementName: 'scanner-test',
    repoRoot: process.cwd(),
    allowedTargets: ['staging.acme.com'],
    deniedTargets: [],
    allowPrivateNetwork: false,
    browserCapability: 'read-only',
    screenshotEgress: 'deny',
    scannerMode: 'presets',
    scannerBinaries: {},
    createdAt: new Date().toISOString(),
    ...patch,
  };
}

describe('normalizeScanTarget', () => {
  it('normalizes bare hosts to https and strips fragments', () => {
    const result = normalizeScanTarget('staging.acme.com');
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.url).toBe('https://staging.acme.com/');

    const withFragment = normalizeScanTarget('http://staging.acme.com/path#section');
    expect(withFragment.ok).toBe(true);
    if (withFragment.ok) expect(withFragment.url).toBe('http://staging.acme.com/path');
  });

  it('rejects credentials, non-HTTP schemes, control characters, and oversize input', () => {
    expect(normalizeScanTarget('https://user:pass@staging.acme.com').ok).toBe(false);
    expect(normalizeScanTarget('file:///etc/passwd').ok).toBe(false);
    expect(normalizeScanTarget('javascript:alert(1)').ok).toBe(false);
    expect(normalizeScanTarget('staging.acme.com\n--extra-flag').ok).toBe(false);
    expect(normalizeScanTarget('a'.repeat(SCANNER_LIMITS.maxTargetLength + 1)).ok).toBe(false);
  });
});

describe('clampScanOptions', () => {
  it('applies defaults and clamps out-of-range knobs', () => {
    expect(clampScanOptions({})).toEqual({
      rateLimit: SCANNER_LIMITS.defaultRateLimit,
      timeoutSec: SCANNER_LIMITS.defaultTimeoutSec,
    });
    expect(clampScanOptions({ rateLimit: 9_999, timeoutSec: 9_999 })).toEqual({
      rateLimit: SCANNER_LIMITS.maxRateLimit,
      timeoutSec: SCANNER_LIMITS.maxTimeoutSec,
    });
    expect(clampScanOptions({ rateLimit: -5, timeoutSec: 0 })).toEqual({
      rateLimit: 1,
      timeoutSec: SCANNER_LIMITS.minTimeoutSec,
    });
    expect(clampScanOptions({ rateLimit: Number.NaN, timeoutSec: Number.POSITIVE_INFINITY })).toEqual({
      rateLimit: SCANNER_LIMITS.defaultRateLimit,
      timeoutSec: SCANNER_LIMITS.defaultTimeoutSec,
    });
  });
});

describe('sanitizeSeverities', () => {
  it('deduplicates valid values and falls back to all severities', () => {
    expect(sanitizeSeverities(['HIGH', 'high', 'critical'])).toEqual(['high', 'critical']);
    expect(sanitizeSeverities(['bogus', 42])).toEqual(['info', 'low', 'medium', 'high', 'critical']);
    expect(sanitizeSeverities(undefined)).toEqual(['info', 'low', 'medium', 'high', 'critical']);
  });
});

describe('buildScannerArgs', () => {
  const base = {
    targetFile: 'C:\\tmp\\karo-targets.txt',
    rateLimit: 7,
    timeoutSec: 12,
    severities: ['high', 'critical'] as const,
  };

  it('keeps targets out of argv and pins httpx output to JSON', () => {
    const args = buildScannerArgs('httpx', { ...base, severities: [...base.severities] });
    expect(args).toContain('-json');
    expect(args[args.indexOf('-l') + 1]).toBe(base.targetFile);
    expect(args[args.indexOf('-rate-limit') + 1]).toBe('7');
    expect(args[args.indexOf('-timeout') + 1]).toBe('12');
    expect(args.join(' ')).not.toContain('staging.acme.com');
  });

  it('disables Interactsh and redirects for nuclei and requires a local templates directory', () => {
    const args = buildScannerArgs('nuclei', {
      ...base,
      severities: [...base.severities],
      templatesDir: 'C:\\tmp\\nuclei-templates',
    });
    expect(args).toContain('-no-interactsh');
    expect(args).toContain('-disable-redirects');
    expect(args[args.indexOf('-t') + 1]).toBe('C:\\tmp\\nuclei-templates');
    expect(args[args.indexOf('-severity') + 1]).toBe('high,critical');
    expect(() =>
      buildScannerArgs('nuclei', { ...base, severities: [...base.severities] })
    ).toThrow(/templates/i);
  });
});

describe('parseScannerJsonl', () => {
  it('maps only whitelisted fields, counts malformed lines, and redacts evidence', () => {
    const text = [
      JSON.stringify({
        url: 'https://staging.acme.com/?token=supersecret',
        status_code: 200,
        title: 'Home',
        body: 'secret-response-body',
        header: { authorization: 'Bearer abcdefghijklmnop' },
      }),
      'not json',
      JSON.stringify({ url: 'https://staging.acme.com/x', info: { name: 'XSS', severity: 'high' }, 'template-id': 'xss' }),
    ].join('\n');

    const parsed = parseScannerJsonl(text);
    expect(parsed.records).toHaveLength(2);
    expect(parsed.parseErrors).toBe(1);
    expect(parsed.records[0]?.raw).toContain('[REDACTED]');
    expect(parsed.records[0]?.raw).not.toContain('supersecret');
    expect(parsed.records[0]?.raw).not.toContain('secret-response-body');
    expect(parsed.records[0]?.raw).not.toContain('abcdefghijklmnop');
    expect(parsed.records[1]?.templateId).toBe('xss');
    expect(parsed.records[1]?.severity).toBe('high');
  });

  it('enforces the line cap', () => {
    const text = Array.from({ length: 10 }, (_, i) => JSON.stringify({ url: `https://staging.acme.com/${i}` })).join('\n');
    const parsed = parseScannerJsonl(text, { maxLines: 3 });
    expect(parsed.records).toHaveLength(3);
    expect(parsed.truncated).toBe(true);
  });
});

describe('summarizeScanRecords', () => {
  it('withholds off-scope and malformed results from the model payload', () => {
    const engine = new ScopeEngine(makeScope());
    const summary = summarizeScanRecords(
      [
        { url: 'https://staging.acme.com/a', raw: '' },
        { url: 'https://evil.example/b', raw: '' },
        { url: 'not a url', raw: '' },
      ],
      engine
    );
    expect(summary.results).toHaveLength(1);
    expect(summary.results[0]?.url).toBe('https://staging.acme.com/a');
    expect(summary.outOfScopeCount).toBe(2);
  });

  it('caps the model payload and counts omissions', () => {
    const engine = new ScopeEngine(makeScope());
    const records = Array.from({ length: 5 }, (_, i) => ({ url: `https://staging.acme.com/${i}`, raw: '' }));
    const summary = summarizeScanRecords(records, engine, 2);
    expect(summary.results).toHaveLength(2);
    expect(summary.omittedCount).toBe(3);
  });
});
