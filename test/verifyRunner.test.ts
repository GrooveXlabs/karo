import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { KaroRuntime } from '@core/karoRuntime';
import { executeScopedTool } from '@core/agent/toolRegistry';
import { expandBoundedPorts, normalizeFfufTarget, normalizeNmapTargets, parseNmapXml } from '@core/scanners/scannerPresets';

const tempDirs: string[] = [];

function makeGitRepo(allowPrivateNetwork = false): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-verify-'));
  tempDirs.push(dir);
  execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'ignore' });
  fs.writeFileSync(path.join(dir, 'app.txt'), 'vulnerable\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'ignore' });

  const rt = new KaroRuntime(dir);
  rt.updateScope({
    allowedTargets: ['127.0.0.1'],
    allowPrivateNetwork,
  });
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('0.1.3 verification + ffuf/nmap presets', () => {
  it('forbids LLM self-attestation in record_finding', async () => {
    const dir = makeGitRepo();
    const rt = new KaroRuntime(dir);
    const out = await executeScopedTool(
      {
        repoRoot: dir,
        accessMode: 'read-only',
        engine: rt.getEngine(),
        ledger: rt.getLedger(),
        worktrees: rt.getWorktrees(),
        addFinding: (f) => rt.addFinding(f),
        auditHeaders: async () => ({
          url: 'https://example.com',
          checkedAt: new Date().toISOString(),
          score: 100,
          checks: [],
        }),
      },
      'record_finding',
      JSON.stringify({
        severity: 'HIGH',
        title: 'Spoofed verified claim',
        target: 'https://example.com',
        pocCommand: 'curl https://example.com',
        pocVerified: true,
        testStatus: 'passed',
      })
    );
    expect(out.ok).toBe(true);
    const saved = rt.getFindings()[0];
    expect(saved?.pocVerified).toBe(false);
    expect(saved?.verificationStatus).toBe('open');
    expect(saved?.testStatus).toBe('pending');
  });

  it('verifies http_poc baseline fail -> replay pass against local server', async () => {
    let patched = false;
    const server = http.createServer((_req, res) => {
      res.writeHead(patched ? 403 : 200, { 'content-type': 'text/plain' });
      res.end(patched ? 'forbidden' : 'secret-leak');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      const url = `http://127.0.0.1:${port}/admin`;

      const dir = makeGitRepo(true);
      const rt = new KaroRuntime(dir);
      rt.getApprovalGate().setResponder(async () => ({ requestId: 'r1', approved: true }));
      const finding = rt.addFinding({
        id: 'f-http-1',
        severity: 'HIGH',
        title: 'Unauth admin',
        target: url,
        pocCommand: `curl ${url}`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'open',
        verificationHistory: [],
        pocSpec: {
          kind: 'http_poc',
          method: 'GET',
          url,
          expectVulnerable: { status: 200, bodyIncludes: 'secret-leak' },
          expectPatched: { status: 403, bodyExcludes: 'secret-leak' },
        },
      });

      const base = await rt.verifyFindingPatch({
        findingId: finding.id,
        mode: 'baseline',
        accessMode: 'read-only',
      });
      expect(base.ok).toBe(true);
      expect(base.finding.verificationStatus).toBe('open');

      patched = true;
      const replay = await rt.verifyFindingPatch({
        findingId: finding.id,
        mode: 'replay',
        accessMode: 'read-only',
      });
      expect(replay.ok).toBe(true);
      expect(replay.finding.verificationStatus).toBe('verified');
      expect(replay.finding.pocVerified).toBe(true);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('validates ffuf FUZZ placement, nmap CIDR/port caps, and XXE-safe XML', () => {
    expect(normalizeFfufTarget('https://FUZZ.example.com/api').ok).toBe(false);
    expect(normalizeFfufTarget('https://example.com/api').ok).toBe(true);

    expect(expandBoundedPorts('1-65535').ok).toBe(false);
    expect(expandBoundedPorts('80,443,8000-8010').ok).toBe(true);

    const cidr = normalizeNmapTargets(['192.0.2.0/28']);
    expect(cidr.ok).toBe(true);
    if (cidr.ok) expect(cidr.targets).toHaveLength(16);
    expect(normalizeNmapTargets(['192.0.2.0/27']).ok).toBe(false);

    expect(() => parseNmapXml('<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun/>')).toThrow(
      /DOCTYPE|ENTITY/i
    );
    const parsed = parseNmapXml(
      '<nmaprun><host><address addr="93.184.216.34"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>',
      new Map([['93.184.216.34', 'example.com']])
    );
    expect(parsed[0]?.host).toBe('example.com');
  });

  it('transitions open -> patched -> verified & regression on worktree_command and blocks read-only', async () => {
    const dir = makeGitRepo();
    const rt = new KaroRuntime(dir);
    rt.getApprovalGate().setResponder(async () => ({ requestId: 'wt-1', approved: true }));
    const f = rt.addFinding({
      id: 'f-wt-1',
      severity: 'HIGH',
      title: 'Fixable command check',
      target: 'repo/app.txt',
      pocCommand: 'node -e check',
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
      worktreeSlug: 'fix-wt-1',
      worktreeBranch: 'karo/fix-fix-wt-1',
      pocSpec: {
        kind: 'worktree_command',
        command: 'node -e "process.exit(require(\'fs\').readFileSync(\'app.txt\',\'utf8\').includes(\'patched\')?0:1)"',
        expectVulnerableExit: 1,
        expectPatchedExit: 0,
      },
    });

    rt.getWorktrees().createFixWorktree('fix-wt-1');
    const cleanReplay = await rt.verifyFindingPatch({
      findingId: f.id,
      mode: 'replay',
      accessMode: 'workspace',
    });
    expect(cleanReplay.blocked).toBe(true);
    expect(cleanReplay.error).toMatch(/no diff changes/i);

    await executeScopedTool(
      {
        repoRoot: dir,
        accessMode: 'workspace',
        engine: rt.getEngine(),
        ledger: rt.getLedger(),
        worktrees: rt.getWorktrees(),
        addFinding: (x) => rt.addFinding(x),
        markFindingsPatchedForWorktree: (slug) => rt.markFindingsPatchedForWorktree(slug),
        auditHeaders: async () => ({ url: 'https://example.com', checkedAt: '', score: 100, checks: [] }),
      },
      'write_worktree_file',
      JSON.stringify({ slug: 'fix-wt-1', path: 'app.txt', content: 'patched\n' })
    );
    expect(rt.getFindings().find((x) => x.id === f.id)?.verificationStatus).toBe('patched');

    const roBlocked = await rt.verifyFindingPatch({
      findingId: f.id,
      mode: 'replay',
      accessMode: 'read-only',
    });
    expect(roBlocked.blocked).toBe(true);

    rt.getApprovalGate().setResponder(async () => ({ requestId: 'wt-deny', approved: false }));
    const denied = await rt.verifyFindingPatch({
      findingId: f.id,
      mode: 'replay',
      accessMode: 'workspace',
    });
    expect(denied.blocked).toBe(true);
    rt.getApprovalGate().setResponder(async () => ({ requestId: 'wt-1', approved: true }));

    const passed = await rt.verifyFindingPatch({
      findingId: f.id,
      mode: 'replay',
      accessMode: 'workspace',
    });
    expect(passed.ok).toBe(true);
    expect(passed.finding.verificationStatus).toBe('verified');

    await executeScopedTool(
      {
        repoRoot: dir,
        accessMode: 'workspace',
        engine: rt.getEngine(),
        ledger: rt.getLedger(),
        worktrees: rt.getWorktrees(),
        addFinding: (x) => rt.addFinding(x),
        auditHeaders: async () => ({ url: 'https://example.com', checkedAt: '', score: 100, checks: [] }),
      },
      'write_worktree_file',
      JSON.stringify({ slug: 'fix-wt-1', path: 'app.txt', content: 'broken\n' })
    );
    const regression = await rt.verifyFindingPatch({
      findingId: f.id,
      mode: 'replay',
      accessMode: 'workspace',
    });
    expect(regression.ok).toBe(false);
    expect(regression.finding.verificationStatus).toBe('regression');
  });

  it('runs ffuf (omitting -r) and nmap (-6 split + ipToHostMap attribution) safely via scannerExec', async () => {
    const dir = makeGitRepo(true);
    const wlDir = path.join(dir, 'wordlists');
    fs.mkdirSync(wlDir, { recursive: true });
    fs.writeFileSync(path.join(wlDir, 'common.txt'), 'admin\nlogin\n', 'utf8');

    const rt = new KaroRuntime(dir);
    rt.updateScope({
      allowedTargets: ['staging.acme.test', '127.0.0.1'],
      scannerMode: 'presets',
      ffufWordlistsDir: wlDir,
      scannerBinaries: {
        ffuf: 'D:\\fake\\ffuf.exe',
        nmap: 'D:\\fake\\nmap.exe',
      },
    });
    rt.getApprovalGate().setResponder(async () => ({ requestId: 'scan-1', approved: true }));

    const calls: Array<{ args: string[]; scanner: string }> = [];
    const baseCtx = {
      repoRoot: dir,
      accessMode: 'read-only' as const,
      scannerMode: 'presets' as const,
      scannerBinaries: rt.getScope().scannerBinaries,
      ffufWordlistsDir: wlDir,
      engine: rt.getEngine(),
      ledger: rt.getLedger(),
      worktrees: rt.getWorktrees(),
      approvalGate: rt.getApprovalGate(),
      addFinding: (x: Parameters<typeof rt.addFinding>[0]) => rt.addFinding(x),
      auditHeaders: async () => ({ url: 'https://staging.acme.test', checkedAt: '', score: 100, checks: [] }),
      dnsLookup: async (h: string) => (h === 'staging.acme.test' ? [{ address: '127.0.0.1' }, { address: '::1' }] : [{ address: '127.0.0.1' }]),
      scannerExec: {
        resolveBinary: (_s: string, p?: string) => ({ ok: true as const, binary: { path: p ?? 'D:\\fake.exe', sha256: 'a'.repeat(64), bytes: 100 } }),
        probeVersion: async (_p: string, s?: string) => `${s ?? 'bin'}-v1`,
        run: async ({ binaryPath, args }: { binaryPath: string; args: string[] }) => {
          const isNmap = binaryPath.includes('nmap');
          calls.push({ scanner: isNmap ? 'nmap' : 'ffuf', args });
          if (isNmap) {
            const addr = args.includes('-6') ? '::1' : '127.0.0.1';
            const port = args.includes('-6') ? '8443' : '443';
            return {
              stdout: `<nmaprun><host><address addr="${addr}"/><ports><port protocol="tcp" portid="${port}"><state state="open"/><service name="https"/></port></ports></host></nmaprun>`,
              stderr: '',
              exitCode: 0,
              timedOut: false,
              aborted: false,
              outputCapExceeded: false,
              durationMs: 10,
            };
          }
          return {
            stdout: JSON.stringify({ url: 'http://staging.acme.test/admin', status: 200 }) + '\n',
            stderr: '',
            exitCode: 0,
            timedOut: false,
            aborted: false,
            outputCapExceeded: false,
            durationMs: 10,
          };
        },
      },
    };

    const traversal = await executeScopedTool(
      baseCtx,
      'run_scoped_scanner',
      JSON.stringify({ scanner: 'ffuf', targets: ['http://staging.acme.test/FUZZ'], wordlist: '../secret.txt' })
    );
    expect(traversal.blocked).toBe(true);

    const ffufRes = await executeScopedTool(
      baseCtx,
      'run_scoped_scanner',
      JSON.stringify({ scanner: 'ffuf', targets: ['http://staging.acme.test'], wordlist: 'common.txt', rateLimit: 30 })
    );
    expect(ffufRes.ok).toBe(true);
    expect(calls[0]?.args).not.toContain('-r');
    expect(calls[0]?.args).toContain('-json');
    expect(calls[0]?.args[calls[0].args.indexOf('-rate') + 1]).toBe('20');

    const nmapRes = await executeScopedTool(
      baseCtx,
      'run_scoped_scanner',
      JSON.stringify({ scanner: 'nmap', targets: ['staging.acme.test'], ports: '443,8443' })
    );
    expect(nmapRes.ok).toBe(true);
    const nmapParsed = JSON.parse(nmapRes.output);
    expect(nmapParsed.outOfScopeCount).toBe(0);
    expect(nmapParsed.results).toHaveLength(2);
    expect(calls.filter((c) => c.scanner === 'nmap').some((c) => c.args.includes('-6'))).toBe(true);
  });
});
