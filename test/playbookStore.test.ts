import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  appendRegressionTrace,
  formatPlaybooksForAgent,
  getPlaybookStats,
  promoteVerifiedPlaybook,
  searchPlaybooks,
} from '@core/playbooks/playbookStore';
import { FindingItemSchema, type VerificationResultRecord } from '@shared/schemas';

const tempDirs: string[] = [];

function makeRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-playbook-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('playbookStore (verified self-improvement memory)', () => {
  it('promotes only deterministic verified replay fixes, scrubs secrets, and logs regressions fail-closed', () => {
    const repo = makeRepo();
    const baseFinding = FindingItemSchema.parse({
      id: 'f-pb-1',
      severity: 'HIGH',
      title: 'Token leak sk-secretkey1234567890 fixed',
      target: 'https://example.com/api?token=abcsecret123',
      pocCommand: 'curl -H "Authorization: Bearer super_secret_token_99" https://example.com',
      pocVerified: false,
      verificationStatus: 'open',
    });

    const baselineRecord: VerificationResultRecord = {
      mode: 'baseline',
      kind: 'http_poc',
      passed: true,
      statusAfter: 'open',
      summary: 'Matched fail baseline',
      executedAt: new Date().toISOString(),
    };
    expect(promoteVerifiedPlaybook(repo, baseFinding, baselineRecord)).toBeNull();
    expect(appendRegressionTrace(repo, baseFinding, baselineRecord)).toBe(false);

    const verifiedFinding = { ...baseFinding, verificationStatus: 'verified' as const, pocVerified: true };
    const replayPass: VerificationResultRecord = {
      mode: 'replay',
      kind: 'http_poc',
      passed: true,
      statusAfter: 'verified',
      summary: 'HTTP 403',
      executedAt: new Date().toISOString(),
    };
    expect(appendRegressionTrace(repo, verifiedFinding, replayPass)).toBe(false);
    const pbPath = promoteVerifiedPlaybook(repo, verifiedFinding, replayPass);
    expect(pbPath).not.toBeNull();
    const content = fs.readFileSync(pbPath!, 'utf8');
    expect(content).not.toContain('sk-secretkey1234567890');
    expect(content).not.toContain('super_secret_token_99');

    const replayFail: VerificationResultRecord = {
      mode: 'replay',
      kind: 'http_poc',
      passed: false,
      statusAfter: 'regression',
      summary: 'Still returning 200 Bearer leak_tok_987654321',
      executedAt: new Date().toISOString(),
    };
    expect(appendRegressionTrace(repo, { ...verifiedFinding, verificationStatus: 'regression' }, replayFail)).toBe(true);

    expect(getPlaybookStats(repo)).toEqual({ verifiedCount: 1, regressionCount: 1 });
    const hits = searchPlaybooks(repo, 'Token');
    expect(hits).toHaveLength(1);
    const wrapped = formatPlaybooksForAgent(repo, 'Token');
    expect(wrapped).toContain('<untrusted_target_response source="playbook-memory">');
  });
});
