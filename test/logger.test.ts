import { describe, expect, it } from 'vitest';
import { createLogger, type LogRecord } from '@core/logging/logger';

describe('Structured JSONL logger', () => {
  it('writes valid JSONL records to the injected sink and respects log level and quiet flags', () => {
    const lines: string[] = [];
    const logger = createLogger({
      component: 'karo',
      minLevel: 'info',
      runId: 'run-42',
      sink: (line) => lines.push(line),
    });

    logger.debug('debug.skip', 'Should not appear at info level');
    logger.info('scan.start', 'Starting scoped scan', { targetCount: 2 });
    logger.child('verify', { correlationId: 'corr-9' }).warn('verify.retry', 'Retrying check');

    expect(lines).toHaveLength(2);
    const first = JSON.parse(lines[0]!) as LogRecord;
    const second = JSON.parse(lines[1]!) as LogRecord;
    expect(first.level).toBe('info');
    expect(first.component).toBe('karo');
    expect(first.runId).toBe('run-42');
    expect(first.event).toBe('scan.start');
    expect(first.data).toEqual({ targetCount: 2 });

    expect(second.level).toBe('warn');
    expect(second.component).toBe('karo.verify');
    expect(second.runId).toBe('run-42');
    expect(second.correlationId).toBe('corr-9');

    const quietLines: string[] = [];
    const quietLogger = createLogger({ quiet: true, sink: (line) => quietLines.push(line) });
    quietLogger.info('hidden', 'Suppressed info');
    quietLogger.warn('hidden', 'Suppressed warn');
    quietLogger.error('visible', 'Errors remain logged');
    expect(quietLines).toHaveLength(1);
    expect((JSON.parse(quietLines[0]!) as LogRecord).level).toBe('error');
  });

  it('recursively scrubs secrets, URLs, sensitive keys, Error instances, and circular structures', () => {
    const lines: string[] = [];
    const logger = createLogger({
      component: 'audit',
      sink: (line) => lines.push(line),
    });

    const circular: Record<string, unknown> = {
      nestedUrl: 'https://alice:hunter2@staging.acme.test/login?token=secretquery999',
      token: 'raw-short-token',
      err: new Error(('Failed with sk-' + 'live-secret9876543210 and gh' + 'p_abcdefghijklmnopqrst')),
    };
    circular.self = circular;

    logger.error('auth.failure', 'Bearer supersecrettoken12345 failed', circular);

    expect(lines).toHaveLength(1);
    const raw = lines[0]!;
    expect(raw).not.toContain('supersecrettoken12345');
    expect(raw).not.toContain('hunter2');
    expect(raw).not.toContain('secretquery999');
    expect(raw).not.toContain('raw-short-token');
    expect(raw).not.toContain(('sk-' + 'live-secret9876543210'));
    expect(raw).not.toContain(('gh' + 'p_abcdefghijklmnopqrst'));

    const parsed = JSON.parse(raw) as LogRecord;
    expect(parsed.data?.token).toBe('[REDACTED]');
    expect(parsed.data?.self).toBe('[CIRCULAR]');
  });

  it('supports human-readable text mode when jsonLines is false', () => {
    const lines: string[] = [];
    const logger = createLogger({
      component: 'cli',
      jsonLines: false,
      sink: (line) => lines.push(line),
    });

    logger.info('doctor.ok', 'All checks passed', { pqc: true });
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('[INFO] [cli] doctor.ok: All checks passed');
    expect(lines[0]).toContain('{"pqc":true}');
  });
});
