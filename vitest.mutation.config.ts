import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@shared': path.resolve(rootDir, 'src/shared'),
      '@core': path.resolve(rootDir, 'src/core'),
      '@errors': path.resolve(rootDir, 'src/errors'),
    },
  },
  test: {
    environment: 'node',
    include: [
      'test/errors.test.ts',
      'test/budgetsAndResume.test.ts',
      'test/configMigration.test.ts',
      'test/pluginConformance.test.ts',
      'test/assertionEngine.test.ts',
      'test/bypassTransforms.test.ts',
      'test/fixBypass.test.ts',
      'test/cacheProbe.test.ts',
      'test/secretValidator.test.ts',
      'test/changedScanner.test.ts',
      'test/regressionGenerator.test.ts',
      'test/sarifAndGate.test.ts',
      'test/globalInvariants.test.ts',
    ],
    testTimeout: 30_000,
    clearMocks: true,
    restoreMocks: true,
  },
});
