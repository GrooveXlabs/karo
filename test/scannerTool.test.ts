import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { ScannerMode, ScopeConfig } from '@shared/schemas';
import { AuditLedger } from '@core/audit/auditLedger';
import { WorktreeManager } from '@core/git/worktreeManager';
import { ApprovalGate } from '@core/policy/approvalGate';
import { ScopeEngine } from '@core/scope/scopeEngine';
import {
  executeScopedTool,
  getActiveKaroTools,
  type ScannerExec,
  type ToolExecutionContext,
} from '@core/agent/toolRegistry';

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeHarness(opts: {
  scannerMode?: ScannerMode;
  allowedTargets?: string[];
  dns?: Array<{ address: string }>;
  templatesDir?: string;
  stdout?: string;
  exitCode?: number;
  approve?: boolean;
} = {}) {
  const repoRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-scan-tool-'));
  dirs.push(repoRoot);

  const scope: ScopeConfig = {
    version: 1,
    engagementName: 'scan-tool-test',
    repoRoot,
    allowedTargets: opts.allowedTargets ?? ['staging.acme.com'],
    deniedTargets: [],
    allowPrivateNetwork: false,
    browserCapability: 'read-only',
    screenshotEgress: 'deny',
    scannerMode: opts.scannerMode ?? 'presets',
    scannerBinaries: { httpx: 'C:\\fake\\httpx.exe', nuclei: 'C:\\fake\\nuclei.exe' },
    nucleiTemplatesDir: opts.templatesDir,
    createdAt: new Date().toISOString(),
  };
  const engine = new ScopeEngine(scope);
  const ledger = new AuditLedger(path.join(repoRoot, '.karo', 'audit.jsonl'));
  const gate = new ApprovalGate(ledger, { timeoutMs: 2_000 });
  gate.setResponder(async (prompt) => ({ requestId: prompt.id, approved: opts.approve ?? true }));

  const runCalls: Array<{ args: string[]; binaryPath: string; timeoutMs: number }> = [];
  const targetFiles: string[] = [];
  const stdout =
    opts.stdout ??
    [
      JSON.stringify({ url: 'https://staging.acme.com/login', status_code: 200, title: 'Login' }),
      JSON.stringify({ url: 'https://evil.example/secret', status_code: 200 }),
    ].join('\n');

  const exec: ScannerExec = {
    resolveBinary: (_scanner, configuredPath) => ({
      ok: true,
      binary: {
        path: configuredPath ?? 'C:\\fake\\httpx.exe',
        sha256: 'a'.repeat(64),
        bytes: 128,
      },
    }),
    probeVersion: async () => 'fake-1.0',
    run: async (runOpts) => {
      runCalls.push({ args: [...runOpts.args], binaryPath: runOpts.binaryPath, timeoutMs: runOpts.timeoutMs });
      const listIndex = runOpts.args.indexOf('-l');
      if (listIndex >= 0) targetFiles.push(fs.readFileSync(runOpts.args[listIndex + 1]!, 'utf8'));
      return {
        exitCode: opts.exitCode ?? 0,
        timedOut: false,
        aborted: false,
        outputCapExceeded: false,
        stdout,
        stderr: '',
        durationMs: 5,
      };
    },
  };

  const ctx: ToolExecutionContext = {
    repoRoot,
    accessMode: 'read-only',
    engine,
    ledger,
    worktrees: new WorktreeManager(repoRoot),
    auditHeaders: async () => ({ url: '', checkedAt: new Date().toISOString(), score: 0, checks: [] }),
    addFinding: (finding) => finding,
    approvalGate: gate,
    scannerMode: opts.scannerMode ?? 'presets',
    scannerBinaries: { httpx: 'C:\\fake\\httpx.exe', nuclei: 'C:\\fake\\nuclei.exe' },
    nucleiTemplatesDir: opts.templatesDir,
    scannerExec: exec,
    dnsLookup: async () => opts.dns ?? [{ address: '93.184.216.34' }],
    toolVersion: '0.1.2',
  };

  return { ctx, repoRoot, ledger, gate, runCalls, targetFiles };
}

function scanArgs(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({ scanner: 'httpx', targets: ['staging.acme.com'], ...overrides });
}

describe('run_scoped_scanner tool', () => {
  it('is only exposed when scanner mode is presets', () => {
    const names = (mode: ScannerMode) =>
      getActiveKaroTools('read-only', { scannerMode: mode }).map((tool) => tool.function.name);
    expect(names('presets')).toContain('run_scoped_scanner');
    expect(names('off')).not.toContain('run_scoped_scanner');
  });

  it('fails closed when scanner mode is off', async () => {
    const harness = makeHarness({ scannerMode: 'off' });
    const outcome = await executeScopedTool(harness.ctx, 'run_scoped_scanner', scanArgs());
    expect(outcome.ok).toBe(false);
    expect(outcome.blocked).toBe(true);
    expect(harness.runCalls).toHaveLength(0);
  });

  it('blocks out-of-scope targets and embedded credentials before any process launch', async () => {
    const harness = makeHarness();
    const outOfScope = await executeScopedTool(
      harness.ctx,
      'run_scoped_scanner',
      scanArgs({ targets: ['https://evil.example/'] })
    );
    expect(outOfScope.blocked).toBe(true);

    const credentials = await executeScopedTool(
      harness.ctx,
      'run_scoped_scanner',
      scanArgs({ targets: ['https://user:supersecret@staging.acme.com/'] })
    );
    expect(credentials.blocked).toBe(true);
    expect(credentials.output).not.toContain('supersecret');
    expect(harness.runCalls).toHaveLength(0);
  });

  it('blocks DNS rebinding to a private address', async () => {
    const harness = makeHarness({ dns: [{ address: '127.0.0.1' }] });
    const outcome = await executeScopedTool(harness.ctx, 'run_scoped_scanner', scanArgs());
    expect(outcome.blocked).toBe(true);
    expect(outcome.summary).toMatch(/SSRF|private|loopback/i);
    expect(harness.runCalls).toHaveLength(0);
  });

  it('never launches when the operator denies approval', async () => {
    const harness = makeHarness({ approve: false });
    const outcome = await executeScopedTool(harness.ctx, 'run_scoped_scanner', scanArgs());
    expect(outcome.blocked).toBe(true);
    expect(harness.runCalls).toHaveLength(0);
  });

  it('runs an approved scan, withholds off-scope results, and writes redacted evidence', async () => {
    const harness = makeHarness();
    const outcome = await executeScopedTool(harness.ctx, 'run_scoped_scanner', scanArgs());
    expect(outcome.ok).toBe(true);

    const payload = JSON.parse(outcome.output) as {
      results: Array<{ url: string }>;
      outOfScopeCount: number;
      runId: string;
      evidence: string;
    };
    expect(payload.results).toHaveLength(1);
    expect(payload.results[0]?.url).toBe('https://staging.acme.com/login');
    expect(payload.outOfScopeCount).toBe(1);
    expect(payload.runId).toMatch(/^scan-/);

    expect(harness.targetFiles[0]).toBe('https://staging.acme.com/\n');
    const evidenceDir = path.join(harness.repoRoot, payload.evidence);
    for (const name of ['targets.txt', 'command.json', 'results.jsonl', 'results.json', 'stderr.log']) {
      expect(fs.existsSync(path.join(evidenceDir, name))).toBe(true);
    }
    const meta = JSON.parse(fs.readFileSync(path.join(evidenceDir, 'command.json'), 'utf8')) as {
      argv: string[];
      binarySha256: string;
      version: string;
    };
    expect(meta.binarySha256).toBe('a'.repeat(64));
    expect(meta.version).toBe('fake-1.0');
    expect(meta.argv).toContain('<targets-file>');
    expect(JSON.stringify(meta.argv)).not.toContain(harness.repoRoot);

    expect(harness.ledger.verify().valid).toBe(true);
    const actions = fs
      .readFileSync(harness.ledger.getPath(), 'utf8')
      .trim()
      .split(/\r?\n/)
      .map((line) => JSON.parse(line) as { action: string; decision: string });
    expect(actions.some((entry) => entry.action === 'scan.start' && entry.decision === 'allow')).toBe(true);
    expect(actions.some((entry) => entry.action === 'scan.run' && entry.decision === 'allow')).toBe(true);
  });

  it('requires a local templates directory for nuclei', async () => {
    const harness = makeHarness();
    const outcome = await executeScopedTool(
      harness.ctx,
      'run_scoped_scanner',
      JSON.stringify({ scanner: 'nuclei', targets: ['staging.acme.com'] })
    );
    expect(outcome.blocked).toBe(true);
    expect(outcome.summary).toMatch(/templates/i);
    expect(harness.runCalls).toHaveLength(0);
  });

  it('rejects severity filters on httpx and oversized target lists', async () => {
    const harness = makeHarness();
    const severities = await executeScopedTool(
      harness.ctx,
      'run_scoped_scanner',
      scanArgs({ severities: ['high'] })
    );
    expect(severities.blocked).toBe(true);

    const tooMany = await executeScopedTool(
      harness.ctx,
      'run_scoped_scanner',
      scanArgs({ targets: Array.from({ length: 21 }, (_, index) => `https://staging.acme.com/${index}`) })
    );
    expect(tooMany.blocked).toBe(true);
    expect(harness.runCalls).toHaveLength(0);
  });

  it('reports a failed scan without discarding its evidence', async () => {
    const harness = makeHarness({ exitCode: 1, stdout: '' });
    const outcome = await executeScopedTool(harness.ctx, 'run_scoped_scanner', scanArgs());
    expect(outcome.ok).toBe(false);
    expect(outcome.blocked).toBe(false);
    expect(outcome.summary).toMatch(/failed/i);

    const evidenceRoot = path.join(harness.repoRoot, '.karo', 'evidence', 'scans');
    const runs = fs.readdirSync(evidenceRoot);
    expect(runs).toHaveLength(1);
    expect(fs.existsSync(path.join(evidenceRoot, runs[0]!, 'command.json'))).toBe(true);
  });
});
