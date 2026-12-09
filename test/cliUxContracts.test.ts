import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import { EXIT_CODES, KaroError } from '@errors/codes';
import { MESSAGE_CATALOG, formatMessage, formatPlural } from '@core/i18n/catalog';
import { SarifLogSchema } from '@core/config/schemaContracts';
import { KaroRuntime } from '@core/karoRuntime';
import {
  buildExplainReport,
  buildWizardPlan,
  formatHelpOutput,
  formatPreEgressBanner,
  generateCompletions,
  renderErrorOutput,
  resolveDisplayOptions,
} from '../src/cli/ux';

const execFileAsync = promisify(execFile);
const tempDirs: string[] = [];

function makeEmptyWorkspace(withSyntheticSecret = false): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-ux-'));
  tempDirs.push(dir);
  if (withSyntheticSecret) {
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'src', 'config.ts'),
      ("export const key = 'sk_" + "test_karoFixture00000000000001';\n"),
      'utf8'
    );
  }
  return dir;
}

async function runCliArgs(args: string[], cwd: string, envExtra: Record<string, string> = {}): Promise<{
  exitCode: number;
  stdout: string;
  stderr: string;
}> {
  const tsxBin = path.resolve(process.cwd(), 'node_modules', 'tsx', 'dist', 'cli.mjs');
  const cliEntry = path.resolve(process.cwd(), 'src', 'cli', 'index.ts');
  try {
    const res = await execFileAsync(process.execPath, [tsxBin, '--tsconfig', path.resolve(process.cwd(), 'tsconfig.node.json'), cliEntry, ...args], {
      cwd,
      env: { ...process.env, ...envExtra },
      timeout: 20_000,
    });
    return { exitCode: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      exitCode: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? '',
    };
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('§5 Usability Doctrine & §6 Longevity CLI/UX contracts', () => {
  it('supports zero-config karo scan . with trust banner, secret detection, SARIF/porcelain output, and NO_COLOR', async () => {
    const dir = makeEmptyWorkspace(true);

    // Zero config initially present
    expect(fs.existsSync(path.join(dir, '.karo', 'karo.scope.json'))).toBe(false);

    const res = await runCliArgs(['scan', '.', '--repo', dir], dir, { NO_COLOR: '1' });
    expect(res.exitCode).toBe(0);
    expect(res.stderr).toContain('Pre-Egress Authorization & Safety Boundaries');
    expect(res.stderr).toContain('Kill switch:');
    expect(res.stdout).toContain('Scanned');
    expect(res.stdout).toContain('Next: karo explain');
    expect(res.stdout).not.toContain(('sk_' + 'test_karoFixture00000000000001'));

    // --sarif output parses validly against SARIF 2.1.0 contract schema
    const sarifRes = await runCliArgs(['scan', '.', '--repo', dir, '--sarif'], dir);
    expect(sarifRes.exitCode).toBe(0);
    const parsedSarif = SarifLogSchema.parse(JSON.parse(sarifRes.stdout));
    expect(parsedSarif.runs[0]!.results.length).toBeGreaterThanOrEqual(1);

    // --porcelain emits stable tab-delimited rows
    const porcRes = await runCliArgs(['findings', '--repo', dir, '--porcelain'], dir);
    expect(porcRes.exitCode).toBe(0);
    expect(porcRes.stdout.split('\t').length).toBeGreaterThanOrEqual(5);
  });

  it('implements progressive --help, --version build hash, 4 shell completions, and localized plurals', async () => {
    const basicHelp = formatHelpOutput({ advanced: false });
    const advHelp = formatHelpOutput({ advanced: true });
    expect(basicHelp).toContain('karo scan .');
    expect(basicHelp).toContain('Quick Examples (copy-pasteable):');
    expect(basicHelp).not.toContain('karo cache-probe');
    expect(advHelp).toContain('karo cache-probe');
    expect(advHelp).toContain('karo completions');

    for (const sh of ['bash', 'zsh', 'fish', 'pwsh'] as const) {
      const comp = generateCompletions(sh);
      expect(comp).toContain('karo');
      expect(comp).toContain('fix-bypass');
    }

    const verRes = await runCliArgs(['--version'], process.cwd());
    expect(verRes.exitCode).toBe(0);
    expect(verRes.stdout.trim()).toMatch(/^karo 0\.2\.0 \(build .+\)$/);

    expect(formatPlural(MESSAGE_CATALOG.plurals.findingsCount, 1)).toBe('1 finding');
    expect(formatPlural(MESSAGE_CATALOG.plurals.findingsCount, 3)).toBe('3 findings');
    expect(formatMessage(MESSAGE_CATALOG.cli.trustBannerScope, { targets: 'a.test' })).toBe('Resolved scope: a.test');
    expect(resolveDisplayOptions(['--no-color', '--sarif']).mode).toBe('sarif');
    expect(resolveDisplayOptions([], { NO_COLOR: '1' }).noColor).toBe(true);
  });

  it('enforces 3-part error message contract (What/Why/Fix) and centralized exit codes 0-5', () => {
    const scopeOut = renderErrorOutput(
      new KaroError({
        code: 'KARO_SCOPE_DENIED',
        errorClass: 'scope',
        what: 'Blocked https://evil.test.',
        why: 'Outside allowedTargets.',
        fix: 'Run "karo scope show".',
      }),
      { mode: 'human', quiet: false, noColor: true, advanced: false, isTty: false }
    );
    expect(scopeOut.exitCode).toBe(EXIT_CODES.SCOPE_VIOLATION);
    expect(scopeOut.text).toMatch(/^What: .+\nWhy: .+\nFix: .+$/);

    const cancelOut = renderErrorOutput(new Error('Aborted by operator kill switch'), {
      mode: 'human',
      quiet: false,
      noColor: true,
      advanced: false,
      isTty: false,
    });
    expect(cancelOut.exitCode).toBe(EXIT_CODES.CANCELLED);
    expect(cancelOut.text).toContain('What:');
    expect(cancelOut.text).toContain('Why:');
    expect(cancelOut.text).toContain('Fix:');
  });

  it('delivers karo explain, karo wizard, karo init --yes, and actionable fixes in karo doctor', async () => {
    const dir = makeEmptyWorkspace(false);
    const rt = new KaroRuntime(dir);
    rt.updateScope({ allowedTargets: ['127.0.0.1'], allowPrivateNetwork: true });
    rt.addFinding({
      id: 'f-explain-1',
      severity: 'HIGH',
      title: 'Exposed API key leak',
      target: ('https://127.0.0.1/api?token=sk_' + 'test_karoFixtureSecret999999'),
      description: 'Endpoint echoed credential token.',
      pocCommand: 'curl -H "Authorization: Bearer supersecrettok1234" https://127.0.0.1/api',
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
    });

    const explain = buildExplainReport(rt, 'f-explain-1');
    expect(explain.target).not.toContain(('sk_' + 'test_karoFixtureSecret999999'));
    expect(explain.redactedTranscript).not.toContain('supersecrettok1234');
    expect(explain.remediationSummary).toContain('karo verify f-explain-1');

    const missingExplain = await runCliArgs(['explain', 'does-not-exist', '--repo', dir], dir);
    expect(missingExplain.exitCode).toBe(EXIT_CODES.OPERATIONAL_ERROR);
    expect(missingExplain.stderr).toContain('What:');
    expect(missingExplain.stderr).toContain('Why:');
    expect(missingExplain.stderr).toContain('Fix:');

    const doctorFailFixture = await runCliArgs(
      ['doctor', '--repo', dir, '--fixture-url', 'http://127.0.0.1:9/health'],
      dir
    );
    expect(doctorFailFixture.stdout).toContain('[FAIL] fixture-target');
    expect(doctorFailFixture.stdout).toContain('Fix:');

    const wizard = buildWizardPlan('gate');
    expect(wizard.steps).toHaveLength(3);
    expect(wizard.steps.every((s) => s.why.length > 0 && s.command.length > 0)).toBe(true);

    const trust = formatPreEgressBanner(rt.getScope());
    expect(trust).toContain('127.0.0.1');
    expect(trust).toContain('Kill switch:');
  });
});
