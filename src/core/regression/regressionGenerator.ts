import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { AuditLedger } from '@core/audit/auditLedger';
import { KARO_BUDGETS } from '@core/execution/budgets';
import { KaroError } from '@errors/codes';
import type { FindingItem, RegressionGenerationRecord } from '@shared/schemas';

const FINGERPRINT_SHORT_LEN = 8;
const MARKER_FINGERPRINT_GROUP = 2;
const MARKER_SHA256_GROUP = 3;
const SAFE_SLUG_RE = /[^a-zA-Z0-9_-]+/g;
const MARKER_RE = /^\/\/\s*karo:generated\s+v1\s+finding=([^\s]+)\s+fingerprint=([^\s]+)\s+sha256=([0-9a-f]{64})\s+ledger=([0-9a-f]{64})/;

export type DetectedTestStack = 'vitest' | 'node-test' | 'jest';

export interface GenerateRegressionInput {
  repoRoot: string;
  finding: FindingItem;
  ledger: AuditLedger;
  secretRefEnvVar?: string;
  baseUrlEnvVar?: string;
  defaultBaseUrl?: string;
  force?: boolean;
  repeatCount?: number;
}

function sha256(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

function slugifyFinding(finding: FindingItem): string {
  const raw = `${finding.id}-${finding.title.toLowerCase()}`
    .replace(SAFE_SLUG_RE, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, KARO_BUDGETS.IMPACT_MAX_IMPORTERS);
  return raw || 'finding';
}

export function detectRepositoryTestStack(repoRoot: string): { stack: DetectedTestStack; ext: 'ts' | 'mjs' } {
  const pkgPath = path.join(repoRoot, 'package.json');
  if (!fs.existsSync(pkgPath)) {
    return { stack: 'node-test', ext: 'mjs' };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      devDependencies?: Record<string, string>;
      dependencies?: Record<string, string>;
    };
    const deps = { ...(raw.dependencies ?? {}), ...(raw.devDependencies ?? {}) };
    if (deps['vitest']) {
      return { stack: 'vitest', ext: 'ts' };
    }
    if (deps['jest']) {
      return { stack: 'jest', ext: 'ts' };
    }
  } catch {
    // Fallback to node built-in runner
  }
  return { stack: 'node-test', ext: 'mjs' };
}

function computeFindingFingerprint(finding: FindingItem): string {
  const canonical = JSON.stringify({
    id: finding.id,
    target: finding.target,
    pocSpec: finding.pocSpec ?? null,
    pocCommand: finding.pocCommand,
  });
  return sha256(canonical);
}

function getLatestLedgerHash(ledger: AuditLedger): string {
  const verification = ledger.verify();
  if (!verification.valid) {
    throw new KaroError({
      code: 'KARO_INTERNAL_LEDGER_INVALID',
      errorClass: 'internal',
      what: 'Audit ledger failed integrity verification before regression generation.',
      why: verification.error ?? 'Hash chain verification failed.',
      fix: 'Inspect the audit ledger for tampering before regenerating regression tests.',
    });
  }
  return ledger.getLastHash();
}

function resolveExpectedStatuses(spec: Extract<NonNullable<FindingItem['pocSpec']>, { kind: 'http_poc' }>): number[] {
  if (spec.expectPatched.status === undefined) {
    return [];
  }
  return Array.isArray(spec.expectPatched.status) ? spec.expectPatched.status : [spec.expectPatched.status];
}

function formatStatusAssertion(stack: DetectedTestStack, statuses: number[]): string {
  if (statuses.length === 0) {
    return 'void res.status;';
  }
  if (stack === 'vitest') {
    return `expect(${JSON.stringify(statuses)}).toContain(res.status);`;
  }
  return `assert.ok(${JSON.stringify(statuses)}.includes(res.status));`;
}

function formatBodyCheck(stack: DetectedTestStack, text: string | undefined, shouldContain: boolean): string {
  if (!text) {
    return '';
  }
  if (stack === 'vitest') {
    return shouldContain
      ? `expect(bodyText).toContain(${JSON.stringify(text)});`
      : `expect(bodyText).not.toContain(${JSON.stringify(text)});`;
  }
  return shouldContain
    ? `assert.ok(bodyText.includes(${JSON.stringify(text)}));`
    : `assert.ok(!bodyText.includes(${JSON.stringify(text)}));`;
}

function buildHttpTestBody(
  finding: FindingItem,
  spec: Extract<NonNullable<FindingItem['pocSpec']>, { kind: 'http_poc' }>,
  opts: {
    stack: DetectedTestStack;
    baseUrlEnvVar: string;
    defaultBaseUrl: string;
    secretRefEnvVar?: string;
    repeatCount: number;
  }
): string {
  const parsedUrl = new URL(spec.url);
  const pathPart = `${parsedUrl.pathname}${parsedUrl.search}`;
  const expectedStatuses = resolveExpectedStatuses(spec);

  const importBlock = opts.stack === 'vitest'
    ? "import { describe, expect, it } from 'vitest';"
    : "import assert from 'node:assert/strict';\nimport { describe, it } from 'node:test';";

  const authHeaderLine = opts.secretRefEnvVar
    ? `const secretToken = process.env['${opts.secretRefEnvVar}'];`
    : 'const secretToken = undefined;';

  const expectStatusLine = formatStatusAssertion(opts.stack, expectedStatuses);
  const bodyIncludesLine = formatBodyCheck(opts.stack, spec.expectPatched.bodyIncludes, true);
  const bodyExcludesLine = formatBodyCheck(opts.stack, spec.expectPatched.bodyExcludes, false);
  const itOpen = opts.stack === 'node-test'
    ? `  it(${JSON.stringify(`keeps ${finding.id} remediated (${pathPart})`)}, { timeout: TIMEOUT_MS }, async (ctx) => {`
    : `  it(${JSON.stringify(`keeps ${finding.id} remediated (${pathPart})`)}, async (ctx) => {`;
  const itClose = opts.stack === 'node-test' ? '  });' : '  }, TIMEOUT_MS);';
  return [
    importBlock,
    '',
    `const TIMEOUT_MS = ${KARO_BUDGETS.REGRESSION_TEST_TIMEOUT_MS};`,
    `const REPEATS = ${opts.repeatCount};`,
    '',
    `describe(${JSON.stringify(`karo regression: ${finding.id} ${finding.title}`)}, () => {`,
    itOpen,
    `    const baseUrl = process.env['${opts.baseUrlEnvVar}'] ?? ${JSON.stringify(opts.defaultBaseUrl)};`,
    `    const strictMode = process.env['KARO_REGRESSION_STRICT'] === '1';`,
    `    ${authHeaderLine}`,
    `    if (!baseUrl) {`,
    `      if (strictMode) throw new Error('KARO_TARGET_URL is required in strict mode');`,
    `      ctx?.skip?.();`,
    `      return;`,
    `    }`,
    `    const targetUrl = new URL(${JSON.stringify(pathPart)}, baseUrl).toString();`,
    `    const headers = new Headers(${JSON.stringify(spec.headers ?? {})});`,
    `    if (secretToken) {`,
    `      headers.set('authorization', \`Bearer \${secretToken}\`);`,
    `    }`,
    `    for (let runIdx = 0; runIdx < REPEATS; runIdx += 1) {`,
    `      const res = await fetch(targetUrl, {`,
    `        method: ${JSON.stringify(spec.method)},`,
    `        headers,`,
    `        body: ${spec.method !== 'GET' && spec.method !== 'HEAD' && spec.body ? JSON.stringify(spec.body) : 'undefined'},`,
    `        redirect: 'error',`,
    `      });`,
    `      const bodyText = await res.text();`,
    `      ${expectStatusLine}`,
    `      ${bodyIncludesLine}`,
    `      ${bodyExcludesLine}`,
    `    }`,
    itClose,
    '});',
    '',
  ]
    .filter((line) => line !== undefined)
    .join('\n');
}

function buildWorktreeCommandTestBody(
  finding: FindingItem,
  spec: Extract<NonNullable<FindingItem['pocSpec']>, { kind: 'worktree_command' }>,
  stack: DetectedTestStack
): string {
  const importBlock = stack === 'vitest'
    ? "import { execFileSync } from 'node:child_process';\nimport { describe, expect, it } from 'vitest';"
    : "import assert from 'node:assert/strict';\nimport { execFileSync } from 'node:child_process';\nimport { describe, it } from 'node:test';";

  const assertBlock = stack === 'vitest'
    ? `expect(exitCode).toBe(${spec.expectPatchedExit});`
    : `assert.equal(exitCode, ${spec.expectPatchedExit});`;

  const itOpen = stack === 'node-test'
    ? `  it(${JSON.stringify(`passes verified command check for ${finding.id}`)}, { timeout: TIMEOUT_MS }, () => {`
    : `  it(${JSON.stringify(`passes verified command check for ${finding.id}`)}, () => {`;
  const itClose = stack === 'node-test' ? '  });' : '  }, TIMEOUT_MS);';

  return [
    importBlock,
    '',
    `const TIMEOUT_MS = ${KARO_BUDGETS.REGRESSION_TEST_TIMEOUT_MS};`,
    '',
    `describe(${JSON.stringify(`karo regression: ${finding.id} ${finding.title}`)}, () => {`,
    itOpen,
    `    let exitCode = 0;`,
    `    try {`,
    `      const [cmd, ...args] = ${JSON.stringify(spec.command.trim().split(/\s+/))};`,
    `      if (!cmd) throw new Error('Empty command');`,
    `      execFileSync(cmd, args, { shell: false, stdio: 'pipe', timeout: TIMEOUT_MS });`,
    `    } catch (err) {`,
    `      exitCode = typeof err === 'object' && err !== null && 'status' in err && typeof err.status === 'number' ? err.status : 1;`,
    `    }`,
    `    ${assertBlock}`,
    itClose,
    '});',
    '',
  ].join('\n');
}

function renderRegressionFileContent(
  finding: FindingItem,
  bodyContent: string,
  fingerprint: string,
  ledgerHash: string
): string {
  const bodySha = sha256(bodyContent);
  const header = `// karo:generated v1 finding=${finding.id} fingerprint=${fingerprint} sha256=${bodySha} ledger=${ledgerHash}`;
  return `${header}\n${bodyContent}`;
}

function splitHeaderAndBody(raw: string): { headerLine: string; bodyContent: string } {
  const firstNewline = raw.indexOf('\n');
  if (firstNewline < 0) {
    return { headerLine: raw, bodyContent: '' };
  }
  return {
    headerLine: raw.slice(0, firstNewline).trim(),
    bodyContent: raw.slice(firstNewline + 1),
  };
}

function markFileSuperseded(filePath: string): void {
  const existing = fs.readFileSync(filePath, 'utf8');
  if (existing.includes('// karo:superseded')) {
    return;
  }
  fs.writeFileSync(filePath, `// karo:superseded\n${existing}`, 'utf8');
}

export function generateRegressionTest(input: GenerateRegressionInput): RegressionGenerationRecord {
  const { finding, repoRoot, ledger, force } = input;
  if (finding.verificationStatus !== 'verified') {
    throw new KaroError({
      code: 'KARO_CONFIG_REGRESSION_UNVERIFIED',
      errorClass: 'config',
      what: `Cannot generate permanent regression test for unverified finding '${finding.id}'.`,
      why: `Finding status is '${finding.verificationStatus ?? 'open'}', expected 'verified'.`,
      fix: `Verify the fix first via "karo verify ${finding.id} --confirm" before generating a regression test.`,
    });
  }
  if (!finding.pocSpec) {
    throw new KaroError({
      code: 'KARO_CONFIG_MISSING_POC_SPEC',
      errorClass: 'config',
      what: `Finding '${finding.id}' has no structured pocSpec for regression generation.`,
      why: 'Only findings with deterministic http_poc or worktree_command specs can be emitted safely.',
      fix: 'Attach a deterministic pocSpec to the finding and re-verify.',
    });
  }

  const detected = detectRepositoryTestStack(repoRoot);
  const slug = slugifyFinding(finding);
  const regressionDir = path.join(repoRoot, 'karo', 'regression');
  const primaryPath = path.join(regressionDir, `${slug}.test.${detected.ext}`);

  const fingerprint = computeFindingFingerprint(finding);
  const ledgerHash = getLatestLedgerHash(ledger);
  const bodyContent = finding.pocSpec.kind === 'http_poc'
    ? buildHttpTestBody(finding, finding.pocSpec, {
        stack: detected.stack,
        baseUrlEnvVar: input.baseUrlEnvVar ?? 'KARO_TARGET_URL',
        defaultBaseUrl: input.defaultBaseUrl ?? `${new URL(finding.pocSpec.url).origin}`,
        secretRefEnvVar: input.secretRefEnvVar,
        repeatCount: Math.max(1, input.repeatCount ?? 1),
      })
    : buildWorktreeCommandTestBody(finding, finding.pocSpec, detected.stack);

  const rendered = renderRegressionFileContent(finding, bodyContent, fingerprint, ledgerHash);

  if (!fs.existsSync(primaryPath)) {
    fs.mkdirSync(regressionDir, { recursive: true });
    fs.writeFileSync(primaryPath, rendered, 'utf8');
    ledger.append({
      actor: 'regression-generator',
      action: 'regression.generate',
      target: path.relative(repoRoot, primaryPath).replace(/\\/g, '/'),
      decision: 'allow',
      reason: `Created permanent regression test for verified finding ${finding.id}.`,
    });
    return {
      schemaVersion: 2,
      findingId: finding.id,
      filePath: primaryPath,
      fingerprint,
      ledgerHash,
      action: 'created',
      reason: 'Generated new hermetic regression test file.',
    };
  }

  const existingRaw = fs.readFileSync(primaryPath, 'utf8');
  const { headerLine, bodyContent: existingBody } = splitHeaderAndBody(existingRaw);
  const markerMatch = headerLine.match(MARKER_RE);
  if (!markerMatch) {
    return {
      schemaVersion: 2,
      findingId: finding.id,
      filePath: primaryPath,
      fingerprint,
      ledgerHash,
      action: 'blocked_human_edit',
      reason: 'Existing test file has no karo:generated ownership marker; refusing overwrite.',
    };
  }

  const recordedFp = markerMatch[MARKER_FINGERPRINT_GROUP]!;
  const recordedBodySha = markerMatch[MARKER_SHA256_GROUP]!;
  const actualBodySha = sha256(existingBody);

  if (actualBodySha !== recordedBodySha && !force) {
    return {
      schemaVersion: 2,
      findingId: finding.id,
      filePath: primaryPath,
      fingerprint,
      ledgerHash,
      action: 'blocked_human_edit',
      reason: 'Generated regression test body was modified by a human; pass --force to overwrite.',
    };
  }

  if (recordedFp !== fingerprint) {
    markFileSuperseded(primaryPath);
    const versionedPath = path.join(regressionDir, `${slug}-${fingerprint.slice(0, FINGERPRINT_SHORT_LEN)}.test.${detected.ext}`);
    fs.writeFileSync(versionedPath, rendered, 'utf8');
    ledger.append({
      actor: 'regression-generator',
      action: 'regression.superseded',
      target: path.relative(repoRoot, versionedPath).replace(/\\/g, '/'),
      decision: 'allow',
      reason: `Fingerprint changed; marked previous test superseded and emitted ${path.basename(versionedPath)}.`,
    });
    return {
      schemaVersion: 2,
      findingId: finding.id,
      filePath: versionedPath,
      fingerprint,
      ledgerHash,
      action: 'superseded',
      supersededPath: primaryPath,
      reason: 'Finding fingerprint changed; preserved prior file with karo:superseded marker.',
    };
  }

  const newBodySha = sha256(bodyContent);
  if (existingRaw === rendered || (recordedFp === fingerprint && actualBodySha === newBodySha)) {
    return {
      schemaVersion: 2,
      findingId: finding.id,
      filePath: primaryPath,
      fingerprint,
      ledgerHash,
      action: 'unchanged',
      reason: 'Generated regression test is already up to date.',
    };
  }

  fs.writeFileSync(primaryPath, rendered, 'utf8');
  return {
    schemaVersion: 2,
    findingId: finding.id,
    filePath: primaryPath,
    fingerprint,
    ledgerHash,
    action: 'updated',
    reason: 'Updated generated regression test cleanly.',
  };
}
