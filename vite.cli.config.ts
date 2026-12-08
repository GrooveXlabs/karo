import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

function resolveBuildHash(): string {
  try {
    const gitHash = execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], {
      cwd: rootDir,
      stdio: ['ignore', 'pipe', 'ignore'],
      encoding: 'utf8',
    }).trim();
    if (/^[0-9a-f]{7,40}$/i.test(gitHash)) {
      return gitHash;
    }
  } catch {
    // Fallback to deterministic manifest hash when .git metadata is unavailable.
  }
  const pkgRaw = fs.readFileSync(path.resolve(rootDir, 'package.json'), 'utf8');
  const sourceDate = process.env.SOURCE_DATE_EPOCH ?? '';
  return crypto.createHash('sha256').update(`${pkgRaw}\n${sourceDate}`).digest('hex').slice(0, 12);
}

const buildHash = resolveBuildHash();

export default defineConfig({
  define: {
    __KARO_BUILD_HASH__: JSON.stringify(buildHash),
  },
  resolve: {
    alias: {
      '@shared': path.resolve(rootDir, 'src/shared'),
      '@core': path.resolve(rootDir, 'src/core'),
      '@errors': path.resolve(rootDir, 'src/errors'),
    },
  },
  build: {
    outDir: 'out/cli',
    emptyOutDir: true,
    target: 'node24',
    minify: false,
    lib: {
      entry: path.resolve(rootDir, 'src/cli/index.ts'),
      formats: ['es'],
      fileName: () => 'index.js',
    },
    rollupOptions: {
      external: [/^node:/, 'electron'],
      output: {
        banner: '#!/usr/bin/env node',
      },
    },
  },
});
