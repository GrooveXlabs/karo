import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'electron-vite';

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const sharedAlias = path.resolve(rootDir, 'src/shared');
const coreAlias = path.resolve(rootDir, 'src/core');
const errorsAlias = path.resolve(rootDir, 'src/errors');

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
  main: {
    define: {
      __KARO_BUILD_HASH__: JSON.stringify(buildHash),
    },
    resolve: {
      alias: {
        '@shared': sharedAlias,
        '@core': coreAlias,
        '@errors': errorsAlias,
      },
    },
    build: {
      externalizeDeps: {
        exclude: [],
      },
    },
  },
  preload: {
    resolve: {
      alias: {
        '@shared': sharedAlias,
      },
    },
    build: {
      externalizeDeps: false,
      isolatedEntries: true,
      rollupOptions: {
        output: {
          format: 'cjs',
          entryFileNames: '[name].js',
        },
      },
    },
  },
  renderer: {
    define: {
      __KARO_BUILD_HASH__: JSON.stringify(buildHash),
    },
    resolve: {
      alias: {
        '@shared': sharedAlias,
        '@errors': errorsAlias,
      },
    },
    plugins: [react()],
  },
});
