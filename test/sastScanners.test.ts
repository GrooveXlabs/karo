import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { executeScopedTool } from '@core/agent/toolRegistry';
import { KaroRuntime } from '@core/karoRuntime';
import {
  normalizeRepoScanTargets,
  parseGitleaksJson,
  parseOsvJson,
  parseSemgrepJson,
  summarizeRepoScanRecords,
} from '@core/scanners/scannerPresets';

const tempDirs: string[] = [];

function makeRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-sast-'));
  tempDirs.push(dir);
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'app.ts'), 'export const x = 1;\n', 'utf8');
  fs.writeFileSync(path.join(dir, 'package-lock.json'), '{"name":"demo","lockfileVersion":3}\n', 'utf8');
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('SAST, Secret & CVE presets + proxy integration', () => {
  it('enforces repo containment on targets and scrubs secrets in gitleaks output', () => {
    const repo = makeRepo();
    expect(normalizeRepoScanTargets(['../outside.txt'], repo).ok).toBe(false);
    expect(normalizeRepoScanTargets(['https://example.com'], repo).ok).toBe(false);
    expect(normalizeRepoScanTargets(['--help'], repo).ok).toBe(false);
    expect(normalizeRepoScanTargets(['src'], repo).ok).toBe(true);

    const rawSecret = 'super_secret_custom_value_99887766';
    const gl = parseGitleaksJson(
      JSON.stringify([
        {
          RuleID: 'generic-api-key',
          Description: `Hardcoded ${rawSecret} detected`,
          StartLine: 12,
          File: path.join(repo, 'src', 'app.ts'),
          Secret: rawSecret,
          Match: `token="${rawSecret}"`,
        },
      ]),
      repo
    );
    expect(gl.records).toHaveLength(1);
    expect(gl.records[0]?.title).not.toContain(rawSecret);
    expect(gl.records[0]?.raw).not.toContain(rawSecret);
    expect(gl.records[0]?.raw).toContain('[REDACTED_SECRET]');

    const sg = parseSemgrepJson(
      JSON.stringify({
        results: [
          {
            check_id: 'ts.sqli',
            path: path.join(repo, 'src', 'app.ts'),
            start: { line: 4 },
            extra: { severity: 'ERROR', message: 'SQL injection' },
          },
          {
            check_id: 'outside.finding',
            path: 'C:\\outside\\evil.ts',
            start: { line: 1 },
            extra: { severity: 'WARNING', message: 'Should be filtered' },
          },
        ],
      }),
      repo
    );
    const summarized = summarizeRepoScanRecords(sg.records, repo);
    expect(summarized.results).toHaveLength(1);
    expect(summarized.outOfScopeCount).toBe(1);

    const osv = parseOsvJson(
      JSON.stringify({
        results: [
          {
            source: { path: path.join(repo, 'package-lock.json') },
            packages: [{ package: { name: 'lodash', version: '4.17.15' }, vulnerabilities: [{ id: 'GHSA-1234', summary: 'Prototype pollution' }] }],
          },
        ],
      }),
      repo
    );
    expect(osv.records[0]?.templateId).toBe('GHSA-1234');
  });

  it('wires ValidatingEgressProxy into httpx and scrubs secrets across semgrep/gitleaks/osv tool execution', async () => {
    const repo = makeRepo();
    const rulesDir = path.join(repo, 'rules');
    fs.mkdirSync(rulesDir, { recursive: true });

    const rt = new KaroRuntime(repo);
    rt.updateScope({
      allowedTargets: ['staging.acme.test'],
      scannerMode: 'presets',
      semgrepRulesDir: rulesDir,
      scannerBinaries: {
        httpx: 'D:\\fake\\httpx.exe',
        semgrep: 'D:\\fake\\semgrep.exe',
        gitleaks: 'D:\\fake\\gitleaks.exe',
        osv: 'D:\\fake\\osv-scanner.exe',
      },
    });
    rt.getApprovalGate().setResponder(async () => ({ requestId: 's1', approved: true }));

    let seenExtraEnv: Record<string, string> | undefined;
    const rawSecret = 'topsecret_value_abc123_never_leak';
    const ctx = {
      repoRoot: repo,
      accessMode: 'read-only' as const,
      scannerMode: 'presets' as const,
      scannerBinaries: rt.getScope().scannerBinaries,
      semgrepRulesDir: rulesDir,
      engine: rt.getEngine(),
      ledger: rt.getLedger(),
      worktrees: rt.getWorktrees(),
      approvalGate: rt.getApprovalGate(),
      addFinding: (x: Parameters<typeof rt.addFinding>[0]) => rt.addFinding(x),
      auditHeaders: async () => ({ url: 'https://staging.acme.test', checkedAt: '', score: 100, checks: [] }),
      dnsLookup: async () => [{ address: '93.184.216.34' }],
      scannerExec: {
        resolveBinary: (_s: string, p?: string) => ({ ok: true as const, binary: { path: p ?? 'D:\\fake.exe', sha256: 'a'.repeat(64), bytes: 100 } }),
        probeVersion: async (_p: string, s?: string) => `${s ?? 'bin'}-v1`,
        run: async ({ binaryPath, extraEnv }: { binaryPath: string; args: string[]; extraEnv?: Record<string, string> }) => {
          if (binaryPath.includes('httpx')) {
            seenExtraEnv = extraEnv;
            return { stdout: JSON.stringify({ url: 'https://staging.acme.test', status_code: 200 }) + '\n', stderr: '', exitCode: 0, timedOut: false, aborted: false, outputCapExceeded: false, durationMs: 5 };
          }
          if (binaryPath.includes('gitleaks')) {
            return {
              stdout: JSON.stringify([{ RuleID: 'tok', File: path.join(repo, 'src', 'app.ts'), StartLine: 1, Secret: rawSecret, Match: rawSecret, Description: 'Leak' }]),
              stderr: '',
              exitCode: 0,
              timedOut: false,
              aborted: false,
              outputCapExceeded: false,
              durationMs: 5,
            };
          }
          return { stdout: '{}', stderr: '', exitCode: 0, timedOut: false, aborted: false, outputCapExceeded: false, durationMs: 5 };
        },
      },
    };

    const httpxOut = await executeScopedTool(ctx, 'run_scoped_scanner', JSON.stringify({ scanner: 'httpx', targets: ['https://staging.acme.test'] }));
    expect(httpxOut.ok).toBe(true);
    expect(seenExtraEnv?.HTTPS_PROXY).toMatch(/^http:\/\/karo:[a-f0-9]+@127\.0\.0\.1:\d+$/);
    const parsedHttpx = JSON.parse(httpxOut.output);
    expect(parsedHttpx.proxy.safeUrl).toContain('[REDACTED]');
    const rawProxyToken = new URL(seenExtraEnv!.HTTPS_PROXY!).password;
    expect(httpxOut.output).not.toContain(rawProxyToken);

    const glOut = await executeScopedTool(ctx, 'run_scoped_scanner', JSON.stringify({ scanner: 'gitleaks', targets: ['src'] }));
    expect(glOut.ok).toBe(true);
    expect(glOut.output).not.toContain(rawSecret);

    const osvOut = await executeScopedTool(ctx, 'run_scoped_scanner', JSON.stringify({ scanner: 'osv', targets: ['package-lock.json'] }));
    expect(osvOut.ok).toBe(true);
  });
});
