/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: 'errors-and-shared-isolated',
      severity: 'error',
      comment: 'src/errors and src/shared must not depend on core, cli, main, preload, renderer, or electron.',
      from: {
        path: '^src/(errors|shared)/',
      },
      to: {
        path: '^(src/(core|cli|main|preload|renderer)/|electron$)',
      },
    },
    {
      name: 'core-no-ui-or-cli',
      severity: 'error',
      comment: 'src/core must not depend on electron, main, preload, renderer, or cli.',
      from: {
        path: '^src/core/',
      },
      to: {
        path: '^(src/(main|preload|renderer|cli)/|electron$)',
      },
    },
    {
      name: 'cli-no-electron',
      severity: 'error',
      comment: 'src/cli must stay free of Electron, main, preload, and renderer dependencies.',
      from: {
        path: '^src/cli/',
      },
      to: {
        path: '^(src/(main|preload|renderer)/|electron$)',
      },
    },
    {
      name: 'renderer-shared-only',
      severity: 'error',
      comment: 'src/renderer may import src/shared only, never core, main, preload, cli, electron, or node built-ins.',
      from: {
        path: '^src/renderer/',
      },
      to: {
        path: '^(src/(core|main|preload|cli|errors)/|node:|electron$)',
      },
    },
    {
      name: 'no-circular',
      severity: 'error',
      comment: 'Acyclic dependency graph required across src/.',
      from: {},
      to: {
        circular: true,
      },
    },
  ],
  options: {
    parser: 'swc',
    doNotFollow: {
      path: 'node_modules',
    },
    tsConfig: {
      fileName: 'tsconfig.node.json',
    },
    tsPreCompilationDeps: false,
    enhancedResolveOptions: {
      exportsFields: ['exports'],
      conditionNames: ['import', 'require', 'node', 'default'],
      extensions: ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'],
    },
  },
};
