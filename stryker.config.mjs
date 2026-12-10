import fs from 'node:fs';
import path from 'node:path';

const CANDIDATE_DECISION_MODULES = [
  'src/errors/codes.ts',
  'src/core/execution/budgets.ts',
  'src/core/execution/runCheckpoint.ts',
  'src/core/config/configMigration.ts',
  'src/core/plugins/pluginContract.ts',
  'src/core/verify/assertionEngine.ts',
  'src/core/impact/changedScanner.ts',
  'src/core/bypass/transforms.ts',
  'src/core/bypass/fixBypassEngine.ts',
  'src/core/cache/cacheProbe.ts',
  'src/core/secrets/providers.ts',
  'src/core/secrets/secretValidator.ts',
  'src/core/regression/regressionGenerator.ts',
  'src/core/interop/sarifInterop.ts',
  'src/core/interop/gateEvaluator.ts',
];

const mutateFiles = CANDIDATE_DECISION_MODULES.filter((relPath) =>
  fs.existsSync(path.resolve(process.cwd(), relPath))
);

/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
  packageManager: 'npm',
  testRunner: 'vitest',
  plugins: ['@stryker-mutator/vitest-runner'],
  vitest: {
    configFile: 'vitest.mutation.config.ts',
  },
  coverageAnalysis: 'perTest',
  ignoreStatic: true,
  tsconfigFile: '.stryker-skip-tsconfig.json',
  mutate: mutateFiles,
  reporters: ['clear-text', 'progress'],
  thresholds: {
    high: 85,
    low: 80,
    break: 80,
  },
  concurrency: 6,
  timeoutMS: 30000,
};
