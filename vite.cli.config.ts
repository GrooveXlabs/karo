import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@shared': path.resolve(rootDir, 'src/shared'),
      '@core': path.resolve(rootDir, 'src/core'),
    },
  },
  build: {
    outDir: 'out/cli',
    emptyOutDir: true,
    target: 'node22',
    minify: false,
    lib: {
      entry: path.resolve(rootDir, 'src/cli/index.ts'),
      formats: ['es'],
      fileName: () => 'index.js',
    },
    rollupOptions: {
      external: [/^node:/, 'electron', '@noble/ed25519', 'zod'],
      output: {
        banner: '#!/usr/bin/env node',
      },
    },
  },
});
