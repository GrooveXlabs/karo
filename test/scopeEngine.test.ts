import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type { ScopeConfig } from '@shared/schemas';
import { ScopeEngine, tokenizeCommand } from '@core/scope/scopeEngine';

function makeScope(repoRoot: string, patch?: Partial<ScopeConfig>): ScopeConfig {
  return {
    version: 1,
    engagementName: 'test-eng',
    repoRoot,
    allowedTargets: ['*.staging.acme.com', '10.10.0.0/24'],
    deniedTargets: ['db.staging.acme.com', '10.10.0.99'],
    allowPrivateNetwork: false,
    browserCapability: 'read-only',
    screenshotEgress: 'deny',
    scannerMode: 'off',
    scannerBinaries: {},
    createdAt: new Date().toISOString(),
    ...patch,
  };
}

describe('ScopeEngine', () => {
  it('enforces deny rules over allow rules and blocks SSRF loopback/metadata IPs', () => {
    const engine = new ScopeEngine(makeScope(process.cwd()));
    expect(engine.isTargetAllowed('https://api.staging.acme.com/v1').allowed).toBe(true);
    expect(engine.isTargetAllowed('https://db.staging.acme.com').allowed).toBe(false);
    expect(engine.isTargetAllowed('10.10.0.15').allowed).toBe(true);
    expect(engine.isTargetAllowed('10.10.0.99').allowed).toBe(false);
    expect(engine.isTargetAllowed('http://169.254.169.254/latest/meta-data').allowed).toBe(false);
    expect(engine.isTargetAllowed('http://127.0.0.1:8080').allowed).toBe(false);
    expect(engine.isTargetAllowed('file:///etc/passwd').allowed).toBe(false);
  });

  it('matches full URLs with schemes and trailing paths in allowedTargets cleanly', () => {
    const engine = new ScopeEngine(
      makeScope(process.cwd(), {
        allowedTargets: ['https://www.bhaaratxa.com'],
        deniedTargets: ['https://db.bhaaratxa.com'],
      })
    );
    expect(engine.isTargetAllowed('https://www.bhaaratxa.com/tools').allowed).toBe(true);
    expect(engine.isTargetAllowed('https://db.bhaaratxa.com').allowed).toBe(false);
    expect(engine.isTargetAllowed('https://evil.example.com').allowed).toBe(false);
  });

  it('rejects unbalanced quotes and shell metacharacters fail-closed', () => {
    expect(tokenizeCommand('curl "https://api.staging.acme.com').ok).toBe(false);
    expect(tokenizeCommand('ls && rm -rf /').ok).toBe(false);
    expect(tokenizeCommand('cat foo | grep bar').ok).toBe(false);
    expect(tokenizeCommand('git status --short').ok).toBe(true);
  });

  it('blocks read-only network scanners and out-of-scope URLs in commands', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-scope-'));
    try {
      const engine = new ScopeEngine(makeScope(tmp));
      expect(engine.evaluateCommand('curl https://api.staging.acme.com', 'read-only').allowed).toBe(false);
      expect(engine.evaluateCommand('curl https://api.staging.acme.com', 'workspace').allowed).toBe(true);
      expect(engine.evaluateCommand('curl https://evil.example.com', 'workspace').allowed).toBe(false);
      expect(engine.evaluateCommand('git status', 'read-only').allowed).toBe(true);
      expect(engine.evaluateCommand('cat ../secret.txt', 'workspace').allowed).toBe(false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
