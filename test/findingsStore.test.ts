import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  getFindingsPath,
  loadFindings,
  saveFindingsAtomic,
  withFindingVerifyLock,
} from '@core/agent/findingsStore';
import { FindingItemSchema } from '@shared/schemas';

const tempDirs: string[] = [];

function makeTempRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-fstore-'));
  tempDirs.push(dir);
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

describe('findingsStore', () => {
  it('loads legacy 0.1.2 findings without verificationStatus/verificationHistory', () => {
    const repo = makeTempRepo();
    fs.mkdirSync(path.join(repo, '.karo'), { recursive: true });
    fs.writeFileSync(
      getFindingsPath(repo),
      JSON.stringify([
        {
          id: 'legacy-1',
          severity: 'HIGH',
          title: 'Legacy IDOR',
          target: 'https://example.com/api/1',
          pocCommand: 'curl https://example.com/api/1',
          pocVerified: false,
        },
      ]),
      'utf8'
    );

    const loaded = loadFindings(repo);
    expect(loaded).toHaveLength(1);
    expect(loaded[0]?.verificationStatus).toBe('open');
    expect(loaded[0]?.verificationHistory).toEqual([]);
  });

  it('backs up corrupt findings.json instead of silently losing it', () => {
    const repo = makeTempRepo();
    fs.mkdirSync(path.join(repo, '.karo'), { recursive: true });
    fs.writeFileSync(getFindingsPath(repo), '{bad-json', 'utf8');

    const loaded = loadFindings(repo);
    expect(loaded).toEqual([]);
    const files = fs.readdirSync(path.join(repo, '.karo'));
    expect(files.some((f) => f.startsWith('findings.json.corrupt-'))).toBe(true);
  });

  it('writes atomically and cleans up temp files', () => {
    const repo = makeTempRepo();
    const item = FindingItemSchema.parse({
      id: 'f-1',
      severity: 'MED',
      title: 'Test',
      target: 'https://example.com',
      pocCommand: 'curl https://example.com',
      pocVerified: false,
    });
    saveFindingsAtomic(repo, [item]);
    const files = fs.readdirSync(path.join(repo, '.karo'));
    expect(files).toEqual(['findings.json']);
    expect(loadFindings(repo)).toHaveLength(1);
  });

  it('deduplicates concurrent verify calls for the same findingId and releases lock', async () => {
    let calls = 0;
    const run = () =>
      withFindingVerifyLock('f-lock', async () => {
        calls += 1;
        await new Promise((r) => setTimeout(r, 30));
        return calls;
      });
    const [a, b] = await Promise.all([run(), run()]);
    expect(a).toBe(1);
    expect(b).toBe(1);
    const c = await run();
    expect(c).toBe(2);
  });
});
