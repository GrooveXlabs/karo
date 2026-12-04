import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'electron-vite';

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const sharedAlias = path.resolve(rootDir, 'src/shared');
const coreAlias = path.resolve(rootDir, 'src/core');

export default defineConfig({
  main: {
    resolve: {
      alias: {
        '@shared': sharedAlias,
        '@core': coreAlias,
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
    resolve: {
      alias: {
        '@shared': sharedAlias,
      },
    },
    plugins: [react()],
  },
});
