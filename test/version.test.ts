import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { KARO_VERSION } from '@shared/version';

describe('version', () => {
  it('keeps the reported version in sync with package.json', () => {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8')) as {
      version: string;
    };
    expect(KARO_VERSION).toBe(pkg.version);
    expect(KARO_VERSION).toMatch(/^\d+\.\d+\.\d+$/);
  });
});
