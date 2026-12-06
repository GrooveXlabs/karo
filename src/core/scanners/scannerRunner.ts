/**
 * Process isolation for scoped scanners.
 *
 * Guarantees enforced here, independent of the preset module:
 * - binaries must be operator-configured absolute paths (no PATH lookup; `httpx` on PATH is
 *   commonly Python's HTTP client, not ProjectDiscovery's scanner)
 * - argv is passed as an array with `shell: false`
 * - stdout/stderr are capped and the process tree is killed on timeout or overflow
 * - the binary's SHA-256 and reported version are recorded for the audit ledger
 */
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { redactSecrets } from '@core/security/sanitizer';
import { SCANNER_LIMITS, type ScannerId } from './scannerPresets';

export interface ResolvedBinary {
  path: string;
  sha256: string;
  bytes: number;
}

export type BinaryResolution =
  | { ok: true; binary: ResolvedBinary }
  | { ok: false; reason: string };

/** Resolves an operator-configured scanner binary. Rejects PATH-relative names and directories. */
export function resolveScannerBinary(scanner: ScannerId, configuredPath: string | undefined): BinaryResolution {
  if (!configuredPath) {
    return {
      ok: false,
      reason: `No ${scanner} binary configured. Set an absolute path to the ProjectDiscovery ${scanner} executable in Scope settings (PATH lookup is rejected).`,
    };
  }
  if (!path.isAbsolute(configuredPath)) {
    return {
      ok: false,
      reason: `${scanner} binary path must be absolute; got '${configuredPath}'. PATH resolution is rejected to avoid binary name collisions.`,
    };
  }
  let stat: fs.Stats;
  try {
    stat = fs.statSync(configuredPath);
  } catch {
    return { ok: false, reason: `${scanner} binary not found at '${configuredPath}'.` };
  }
  if (!stat.isFile()) {
    return { ok: false, reason: `${scanner} binary path is not a regular file: '${configuredPath}'.` };
  }
  const MAX_BINARY_BYTES = 200 * 1024 * 1024;
  try {
    const bytes = fs.readFileSync(configuredPath);
    if (bytes.length > MAX_BINARY_BYTES) {
      return { ok: false, reason: `${scanner} binary exceeds ${MAX_BINARY_BYTES} bytes; refusing to hash.` };
    }
    return {
      ok: true,
      binary: {
        path: configuredPath,
        sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
        bytes: stat.size,
      },
    };
  } catch (err) {
    return { ok: false, reason: `Unable to hash ${scanner} binary: ${redactSecrets(String(err))}` };
  }
}

const SCANNER_ENV_ALLOWLIST = [
  'PATH',
  'Path',
  'SystemRoot',
  'SYSTEMROOT',
  'SystemDrive',
  'NUMBER_OF_PROCESSORS',
  'PROCESSOR_ARCHITECTURE',
  'OS',
  'LANG',
] as const;

/**
 * Builds a minimal, isolated environment so scanners never inherit API keys, proxy settings, or
 * per-user config that could reroute or enrich scan traffic.
 *
 * APPDATA/USERPROFILE/HOME/XDG_CONFIG_HOME are redirected to `runDir` so httpx/nuclei cannot read
 * the operator's real `~/.config/nuclei/config.yaml` (which can set proxy, headers, or templates).
 * TEMP/TMP are also redirected to `runDir` so scratch/cache writes stay inside the scan directory.
 */
export function buildScannerEnv(
  runDir: string,
  source: NodeJS.ProcessEnv = process.env,
  extraEnv?: Record<string, string>
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of SCANNER_ENV_ALLOWLIST) {
    if (source[key] !== undefined) env[key] = source[key];
  }
  if (extraEnv) {
    for (const [k, v] of Object.entries(extraEnv)) {
      env[k] = v;
    }
  }
  // Security isolation keys always win and cannot be overwritten by extraEnv.
  env.NO_COLOR = '1';
  env.TERM = 'dumb';
  env.APPDATA = runDir;
  env.USERPROFILE = runDir;
  env.HOME = runDir;
  env.XDG_CONFIG_HOME = runDir;
  env.TEMP = runDir;
  env.TMP = runDir;
  return env;
}

function killTree(pid: number | undefined): void {
  if (!pid) return;
  if (process.platform === 'win32') {
    // Invoke taskkill by absolute, verified system path so a repo-planted taskkill.exe cannot be
    // executed with Karo's full environment when a scan times out.
    const systemRoot = process.env.SystemRoot || process.env.SYSTEMROOT || 'C:\\Windows';
    const taskkill = path.join(systemRoot, 'System32', 'taskkill.exe');
    spawnSync(taskkill, ['/pid', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    return;
  }
  try {
    // Negative pid targets the detached process group, including scanner child processes.
    process.kill(-pid, 'SIGKILL');
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Already exited.
    }
  }
}

export interface ScannerProcessResult {
  exitCode: number | null;
  spawnError?: string;
  timedOut: boolean;
  aborted: boolean;
  outputCapExceeded: boolean;
  stdout: string;
  stderr: string;
  durationMs: number;
}

/** Runs a scanner with a hard wall-clock timeout and hard byte caps on both streams. */
export function runScannerProcess(opts: {
  binaryPath: string;
  args: string[];
  cwd: string;
  timeoutMs: number;
  maxStdoutBytes?: number;
  maxStderrBytes?: number;
  extraEnv?: Record<string, string>;
  signal?: AbortSignal;
}): Promise<ScannerProcessResult> {
  const maxStdout = Math.min(opts.maxStdoutBytes ?? SCANNER_LIMITS.maxStdoutBytes, SCANNER_LIMITS.maxStdoutBytes);
  const maxStderr = Math.min(opts.maxStderrBytes ?? SCANNER_LIMITS.maxStderrBytes, SCANNER_LIMITS.maxStderrBytes);
  const startedAt = Date.now();

  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let outputCapExceeded = false;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;

    const child = spawn(opts.binaryPath, opts.args, {
      cwd: opts.cwd,
      shell: false,
      windowsHide: true,
      detached: process.platform !== 'win32',
      stdio: ['ignore', 'pipe', 'pipe'],
      env: buildScannerEnv(opts.cwd ?? process.cwd(), process.env, opts.extraEnv),
    });

    const cleanup = (): void => {
      clearTimeout(timer);
      opts.signal?.removeEventListener('abort', onAbort);
    };

    const finish = (exitCode: number | null, spawnError?: string): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({
        exitCode,
        spawnError,
        timedOut,
        aborted,
        outputCapExceeded,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        durationMs: Date.now() - startedAt,
      });
    };

    const terminate = (reason: 'timeout' | 'cap' | 'abort'): void => {
      if (reason === 'timeout') timedOut = true;
      if (reason === 'cap') outputCapExceeded = true;
      if (reason === 'abort') aborted = true;
      killTree(child.pid);
    };

    const onAbort = (): void => terminate('abort');
    if (opts.signal) {
      if (opts.signal.aborted) {
        terminate('abort');
      } else {
        opts.signal.addEventListener('abort', onAbort, { once: true });
      }
    }

    const timer = setTimeout(() => terminate('timeout'), Math.min(opts.timeoutMs, SCANNER_LIMITS.maxProcessTimeoutMs));

    child.stdout?.on('data', (chunk: Buffer) => {
      if (settled) return;
      stdoutBytes += chunk.length;
      if (stdoutBytes > maxStdout) {
        terminate('cap');
        return;
      }
      stdoutChunks.push(chunk);
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      if (settled) return;
      stderrBytes += chunk.length;
      if (stderrBytes > maxStderr) {
        terminate('cap');
        return;
      }
      stderrChunks.push(chunk);
    });

    child.on('error', (err) => {
      finish(null, redactSecrets(String(err)));
    });

    child.on('close', (code) => {
      finish(code);
    });
  });
}

/** Probes a scanner's self-reported version, bounded and redacted; never fatal. */
export async function probeScannerVersion(
  binaryPath: string,
  scanner: 'httpx' | 'nuclei' | 'ffuf' | 'nmap' | 'semgrep' | 'gitleaks' | 'osv' = 'httpx'
): Promise<string> {
  const args =
    scanner === 'ffuf'
      ? ['-V']
      : scanner === 'gitleaks'
        ? ['version']
        : scanner === 'nmap' || scanner === 'semgrep' || scanner === 'osv'
          ? ['--version']
          : ['-version'];
  const result = await runScannerProcess({
    binaryPath,
    args,
    cwd: path.dirname(binaryPath),
    timeoutMs: 5_000,
    maxStdoutBytes: 8 * 1024,
    maxStderrBytes: 8 * 1024,
  });
  const text = `${result.stdout}\n${result.stderr}`.trim();
  if (!text) return 'unknown';
  const firstLine = redactSecrets(text.split(/\r?\n/)[0] ?? '').slice(0, 200);
  return firstLine || 'unknown';
}
