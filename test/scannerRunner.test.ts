import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { resolveScannerBinary, runScannerProcess, buildScannerEnv } from '@core/scanners/scannerRunner';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-scanner-runner-'));

afterAll(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

describe('buildScannerEnv', () => {
  it('drops API keys, isolates config dirs to runDir, and keeps operational variables', () => {
    const runDir = path.join(tmpRoot, 'run');
    const env = buildScannerEnv(runDir, {
      PATH: 'C:\\bin',
      SystemRoot: 'C:\\Windows',
      TEMP: 'C:\\tmp',
      APPDATA: 'C:\\Users\\real\\AppData\\Roaming',
      KARO_API_KEY: 'secret',
      OPENAI_API_KEY: 'sk-should-not-leak',
    });
    expect(env.PATH).toBe('C:\\bin');
    expect(env.SystemRoot).toBe('C:\\Windows');
    expect(env.NO_COLOR).toBe('1');
    expect(env.KARO_API_KEY).toBeUndefined();
    expect(env.OPENAI_API_KEY).toBeUndefined();
    expect(env.APPDATA).toBe(runDir);
    expect(env.USERPROFILE).toBe(runDir);
    expect(env.HOME).toBe(runDir);
    expect(env.XDG_CONFIG_HOME).toBe(runDir);
    expect(env.TEMP).toBe(runDir);
    expect(env.TMP).toBe(runDir);
  });
});

describe('resolveScannerBinary', () => {
  it('rejects unconfigured, relative, missing, and directory paths', () => {
    expect(resolveScannerBinary('httpx', undefined).ok).toBe(false);
    expect(resolveScannerBinary('httpx', 'httpx.exe').ok).toBe(false);
    expect(resolveScannerBinary('httpx', path.join(tmpRoot, 'missing.exe')).ok).toBe(false);
    expect(resolveScannerBinary('httpx', tmpRoot).ok).toBe(false);
  });

  it('hashes an absolute executable path without PATH lookup', () => {
    const result = resolveScannerBinary('httpx', process.execPath);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.binary.sha256).toMatch(/^[a-f0-9]{64}$/);
      expect(result.binary.bytes).toBeGreaterThan(0);
      expect(result.binary.path).toBe(process.execPath);
    }
  });
});

describe('runScannerProcess', () => {
  it('captures stdout and a zero exit code', async () => {
    const result = await runScannerProcess({
      binaryPath: process.execPath,
      args: ['-e', 'console.log("scanner-ok")'],
      cwd: tmpRoot,
      timeoutMs: 10_000,
    });
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('scanner-ok');
    expect(result.timedOut).toBe(false);
    expect(result.aborted).toBe(false);
    expect(result.outputCapExceeded).toBe(false);
  });

  it('kills the process tree on timeout', async () => {
    const started = Date.now();
    const result = await runScannerProcess({
      binaryPath: process.execPath,
      args: ['-e', 'setInterval(() => {}, 1000)'],
      cwd: tmpRoot,
      timeoutMs: 400,
    });
    expect(result.timedOut).toBe(true);
    expect(Date.now() - started).toBeLessThan(15_000);
  });

  it('kills the process when a stream exceeds its byte cap', async () => {
    const result = await runScannerProcess({
      binaryPath: process.execPath,
      args: ['-e', 'process.stderr.write("x".repeat(200000)); setInterval(() => {}, 1000)'],
      cwd: tmpRoot,
      timeoutMs: 10_000,
      maxStderrBytes: 1_024,
    });
    expect(result.outputCapExceeded).toBe(true);
  });

  it('honors an abort signal', async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 150);
    const result = await runScannerProcess({
      binaryPath: process.execPath,
      args: ['-e', 'setInterval(() => {}, 1000)'],
      cwd: tmpRoot,
      timeoutMs: 10_000,
      signal: controller.signal,
    });
    clearTimeout(timer);
    expect(result.aborted).toBe(true);
    expect(result.timedOut).toBe(false);
  });

  it('reports spawn failures without throwing', async () => {
    const result = await runScannerProcess({
      binaryPath: path.join(tmpRoot, 'does-not-exist.exe'),
      args: [],
      cwd: tmpRoot,
      timeoutMs: 5_000,
    });
    expect(result.exitCode).toBeNull();
    expect(result.spawnError).toBeTruthy();
  });
});
