import fs from 'node:fs';
import path from 'node:path';
import {
  buildExplainReport,
  buildStatusSnapshot,
  buildWizardPlan,
  collectRepoSourcesForSecretScan,
  formatExplainHuman,
  formatHelpOutput,
  formatPorcelainFindings,
  formatPreEgressBanner,
  generateCompletions,
  promptInitOptionsInteractive,
  renderErrorOutput,
  resolveDisplayOptions,
  SUPPORTED_SHELLS,
  type SupportedShell,
} from './ux';
import { KARO_MODELS } from '@shared/ipc';
import type { AccessMode, EffortLevel, FindingItem } from '@shared/schemas';
import { migrateWorkspaceConfig } from '@core/config/configMigration';
import { loadRunCheckpoint } from '@core/execution/runCheckpoint';
import { MESSAGE_CATALOG, formatMessage } from '@core/i18n/catalog';
import { KaroRuntime, loadOrCreateScope } from '@core/karoRuntime';
import { createEvidenceBundle, verifyEvidenceBundle } from '@core/evidence/evidenceBundle';
import type { OcrProviderMode } from '@core/ocr/documentOcr';
import { runDoctorCheck, scaffoldShowcaseWorkspace } from '@core/demo/showcaseDemo';
import { NUCLEI_SEVERITIES, isScannerId, type NucleiSeverity } from '@core/scanners/scannerPresets';
import { probeScannerVersion, resolveScannerBinary } from '@core/scanners/scannerRunner';
import { EXIT_CODES, KaroError } from '@errors/codes';
import { KARO_VERSION, formatVersionString, getVersionInfo } from '@shared/version';

function getFlagValues(args: string[], flag: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === flag && args[i + 1]) {
      out.push(args[i + 1]!);
      i++;
    }
  }
  return out;
}

function getFlag(args: string[], flag: string): string | undefined {
  return getFlagValues(args, flag)[0];
}

function getIntFlag(args: string[], flag: string): number | undefined {
  const raw = getFlag(args, flag);
  if (raw === undefined || !/^-?\d+$/.test(raw)) return undefined;
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) ? parsed : undefined;
}

function printTrustBannerIfHuman(rt: KaroRuntime, display: ReturnType<typeof resolveDisplayOptions>): void {
  if (display.mode === 'human' && !display.quiet) {
    console.error(formatPreEgressBanner(rt.getScope()));
  }
}

function makeConfirmRequiredError(command: string, retryCommand: string): KaroError {
  const tpl = MESSAGE_CATALOG.errors.missingConfirm;
  return new KaroError({
    code: 'KARO_CONFIG_CONFIRM_REQUIRED',
    errorClass: 'config',
    what: formatMessage(tpl.what, { command }),
    why: formatMessage(tpl.why, { command }),
    fix: formatMessage(tpl.fix, { retryCommand }),
  });
}

function makeMissingArgError(command: string): KaroError {
  const tpl = MESSAGE_CATALOG.errors.missingCommandArg;
  return new KaroError({
    code: 'KARO_CONFIG_MISSING_ARG',
    errorClass: 'config',
    what: formatMessage(tpl.what, { command }),
    why: formatMessage(tpl.why, { command }),
    fix: formatMessage(tpl.fix, { command }),
  });
}

async function runZeroConfigWorkspaceScan(
  rt: KaroRuntime,
  argv: string[],
  display: ReturnType<typeof resolveDisplayOptions>
): Promise<void> {
  const hadConfig = fs.existsSync(path.join(rt.getRepoRoot(), '.karo', 'karo.scope.json'));
  if (!hadConfig && display.mode === 'human' && !display.quiet) {
    console.error(MESSAGE_CATALOG.cli.zeroConfigNotice);
  }
  printTrustBannerIfHuman(rt, display);

  const pqc = await rt.runPqcAudit();
  const sources = collectRepoSourcesForSecretScan(rt.getRepoRoot());
  const secretReport = await rt.validateWorkspaceSecrets({
    runId: `scan-secrets-${Date.now()}`,
    additionalSources: sources,
    onlineValidate: false,
  });

  for (const item of secretReport.items) {
    rt.addFinding({
      id: item.findingId,
      severity: item.provider === 'postgres_uri' || item.provider === 'stripe_key' ? 'HIGH' : 'MED',
      title: `Exposed ${item.provider} credential (${item.last4})`,
      target: item.locations[0] ?? rt.getRepoRoot(),
      description: `${item.blastRadius} Status=${item.status} (hash=${item.valueHash.slice(0, 12)})`,
      pocCommand: `karo explain ${item.findingId}`,
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
    });
  }

  const changedRef = getFlag(argv, '--changed');
  const strict = argv.includes('--strict');
  const impact = changedRef
    ? rt.runChangedImpactScan({ baseRef: changedRef, strict })
    : undefined;

  const allFindings = rt.getFindings();
  if (display.mode === 'sarif') {
    console.log(JSON.stringify(rt.exportSarif(), null, 2));
  } else if (display.mode === 'json') {
    console.log(
      JSON.stringify(
        {
          schemaVersion: 2,
          karoVersion: KARO_VERSION,
          repoRoot: rt.getRepoRoot(),
          pqcFilesScanned: pqc.repoFilesScanned,
          pqcFindingsCount: pqc.findings.length,
          secretsDetected: secretReport.dedupedCount,
          findingsTotal: allFindings.length,
          findings: allFindings,
          impact: impact ?? null,
        },
        null,
        2
      )
    );
  } else if (display.mode === 'porcelain') {
    console.log(formatPorcelainFindings(allFindings));
  } else if (!display.quiet) {
    const firstId = allFindings[0]?.id ?? '<finding-id>';
    console.log(`Scanned ${pqc.repoFilesScanned} file(s), detected ${secretReport.dedupedCount} secret candidate(s), total findings=${allFindings.length}.`);
    if (impact) {
      console.log(`Changed impact (${impact.baseRef}): status=${impact.status}, importers=${impact.importers.length}, targetedTests=${impact.targetedTests.length}.`);
    }
    console.log(`Next: ${allFindings.length > 0 ? `karo explain ${firstId}` : 'karo doctor'}`);
  }

  if (impact && impact.coverageGap) {
    process.exitCode = EXIT_CODES.OVER_THRESHOLD;
  }
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const display = resolveDisplayOptions(argv);
  const cmd = argv[0];

  if (cmd === '--version' || cmd === '-V') {
    if (display.mode === 'json') {
      console.log(JSON.stringify(getVersionInfo(), null, 2));
    } else {
      console.log(formatVersionString());
    }
    return;
  }

  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    console.log(formatHelpOutput({ advanced: display.advanced }));
    return;
  }

  const repoRoot = path.resolve(getFlag(argv, '--repo') ?? process.cwd());

  if (cmd === 'completions') {
    const shellRaw = argv[1] as SupportedShell | undefined;
    if (!shellRaw || !SUPPORTED_SHELLS.includes(shellRaw)) {
      throw new KaroError({
        code: 'KARO_CONFIG_INVALID_SHELL',
        errorClass: 'config',
        what: `Unsupported or missing shell name '${shellRaw ?? ''}'.`,
        why: `Supported completion targets are: ${SUPPORTED_SHELLS.join(', ')}.`,
        fix: 'Run "karo completions pwsh" or "karo completions bash".',
      });
    }
    console.log(generateCompletions(shellRaw));
    return;
  }

  if (cmd === 'init') {
    let engagementName = getFlag(argv, '--name') ?? path.basename(repoRoot);
    let allowedTargets = getFlagValues(argv, '--target');
    let deniedTargets = getFlagValues(argv, '--deny');
    let allowPrivateNetwork = argv.includes('--allow-private');
    let scannerMode: 'off' | 'presets' = 'off';

    const skipInteractive =
      argv.includes('--yes') ||
      argv.includes('-y') ||
      argv.includes('--non-interactive') ||
      allowedTargets.length > 0 ||
      !display.isTty ||
      display.mode !== 'human';

    if (!skipInteractive) {
      const answered = await promptInitOptionsInteractive({
        engagementName,
        allowedTargets,
        deniedTargets,
        allowPrivateNetwork,
        scannerMode,
      });
      engagementName = answered.engagementName;
      allowedTargets = answered.allowedTargets;
      deniedTargets = answered.deniedTargets;
      allowPrivateNetwork = answered.allowPrivateNetwork;
      scannerMode = answered.scannerMode;
    }

    const scope = loadOrCreateScope(repoRoot, {
      engagementName,
      allowedTargets,
      deniedTargets,
      allowPrivateNetwork,
    });
    const rt = new KaroRuntime(repoRoot);
    if (scannerMode !== scope.scannerMode) {
      rt.updateScope({ scannerMode });
    }
    rt.getLedger().append({
      actor: 'cli',
      action: 'engagement.init',
      target: scope.allowedTargets.join(', ') || '(repo-only)',
      decision: 'info',
      reason: `Initialized engagement '${scope.engagementName}'.`,
    });
    if (display.mode === 'json') {
      console.log(JSON.stringify(scope, null, 2));
    } else if (!display.quiet) {
      console.log(`Initialized Karo v${KARO_VERSION} scope at ${path.join(repoRoot, '.karo', 'karo.scope.json')}`);
      console.log(`Next: karo scan . --repo ${repoRoot}`);
    }
    return;
  }

  const rt = new KaroRuntime(repoRoot);

  if (cmd === 'status') {
    const snap = buildStatusSnapshot(rt);
    console.log(JSON.stringify(snap, null, 2));
    return;
  }

  if (cmd === 'migrate') {
    const migrated = migrateWorkspaceConfig(repoRoot);
    console.log(JSON.stringify(migrated, null, 2));
    return;
  }

  if (cmd === 'resume') {
    const runId = argv[1];
    if (!runId || runId.startsWith('--')) {
      throw makeMissingArgError('resume');
    }
    const checkpoint = loadRunCheckpoint(repoRoot, runId);
    console.log(JSON.stringify(checkpoint, null, 2));
    return;
  }

  if (cmd === 'wizard') {
    const rawJourney = getFlag(argv, '--journey') ?? 'scan';
    const journey =
      rawJourney === 'verify' || rawJourney === 'gate' ? rawJourney : 'scan';
    const plan = buildWizardPlan(journey);
    if (display.mode === 'json') {
      console.log(JSON.stringify(plan, null, 2));
      return;
    }
    console.log(MESSAGE_CATALOG.cli.wizardIntro);
    console.log(`Journey: ${plan.journey}`);
    for (let i = 0; i < plan.steps.length; i++) {
      const s = plan.steps[i]!;
      console.log(`\nStep ${i + 1}: ${s.step}`);
      console.log(`  Why: ${s.why}`);
      console.log(`  Run: ${s.command}`);
    }
    if (argv.includes('--yes') && journey === 'scan') {
      console.log('');
      await runZeroConfigWorkspaceScan(rt, argv, display);
    } else {
      console.log(`\nNext: ${plan.nextCommand}`);
    }
    return;
  }

  if (cmd === 'explain') {
    const findingId = argv[1];
    if (!findingId || findingId.startsWith('--')) {
      throw makeMissingArgError('explain');
    }
    const report = buildExplainReport(rt, findingId);
    if (display.mode === 'json') {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatExplainHuman(report));
    }
    return;
  }

  if (cmd === 'doctor') {
    const fixtureUrl = getFlag(argv, '--fixture-url');
    const diag = await runDoctorCheck(rt.getScope(), { fixtureUrl });
    if (display.mode === 'json') {
      console.log(JSON.stringify(diag, null, 2));
    } else {
      const hasFail = diag.capabilities.diagnostics.some((d) => d.status === 'fail');
      console.log(hasFail ? MESSAGE_CATALOG.cli.doctorHasIssues : MESSAGE_CATALOG.cli.doctorOk);
      for (const item of diag.capabilities.diagnostics) {
        console.log(`[${item.status.toUpperCase()}] ${item.id}: ${item.summary}`);
        if (item.fix) console.log(`  Fix: ${item.fix}`);
      }
      if (!fixtureUrl) {
        console.log('Next: karo scan .');
      }
    }
    return;
  }

  if (cmd === 'scope') {
    const sub = argv[1];
    if (sub === 'show') {
      console.log(JSON.stringify(rt.getScope(), null, 2));
      return;
    }
    if (sub === 'check' && argv[2]) {
      const target = argv[2];
      const decision = rt.getEngine().isTargetAllowed(target);
      rt.getLedger().append({
        actor: 'cli',
        action: 'scope.check',
        target,
        decision: decision.allowed ? 'allow' : 'block',
        reason: decision.reason,
      });
      console.log(JSON.stringify(decision, null, 2));
      if (!decision.allowed) process.exitCode = EXIT_CODES.SCOPE_VIOLATION;
      return;
    }
    if (sub === 'scanners') {
      const mode = getFlag(argv, '--mode');
      if (mode !== undefined && mode !== 'off' && mode !== 'presets') {
        throw new KaroError({
          code: 'KARO_CONFIG_INVALID_SCANNER_MODE',
          errorClass: 'config',
          what: `Invalid scanner mode '${mode}'.`,
          why: 'Allowed scanner modes are "off" and "presets".',
          fix: 'Re-run with "--mode off" or "--mode presets".',
        });
      }
      const current = rt.getScope();
      const binaries = { ...current.scannerBinaries };
      let changed = false;
      for (const [flag, key] of [
        ['--httpx', 'httpx'],
        ['--nuclei', 'nuclei'],
        ['--ffuf', 'ffuf'],
        ['--nmap', 'nmap'],
        ['--semgrep', 'semgrep'],
        ['--gitleaks', 'gitleaks'],
        ['--osv', 'osv'],
      ] as const) {
        const value = getFlag(argv, flag);
        if (value === undefined) continue;
        if (!path.isAbsolute(value)) {
          throw new KaroError({
            code: 'KARO_CONFIG_RELATIVE_BINARY',
            errorClass: 'config',
            what: `Scanner flag ${flag} rejected relative path '${value}'.`,
            why: 'PATH lookups are prohibited to prevent binary hijacking.',
            fix: `Specify an absolute executable path cleanly: karo scope scanners ${flag} <absPath>`,
          });
        }
        const probed = resolveScannerBinary(key, value);
        if (!probed.ok) {
          throw new KaroError({
            code: 'KARO_TOOL_SCANNER_INVALID',
            errorClass: 'tool',
            what: `Scanner flag ${flag} failed binary validation.`,
            why: probed.reason,
            fix: 'Check file existence and permissions, then retry.',
          });
        }
        binaries[key] = probed.binary.path;
        changed = true;
      }
      const templates = getFlag(argv, '--templates');
      const wordlists = getFlag(argv, '--wordlists');
      const semgrepRules = getFlag(argv, '--semgrep-rules');
      for (const [label, dirVal] of [
        ['--templates', templates],
        ['--wordlists', wordlists],
        ['--semgrep-rules', semgrepRules],
      ] as const) {
        if (dirVal !== undefined && !path.isAbsolute(dirVal)) {
          throw new KaroError({
            code: 'KARO_CONFIG_RELATIVE_DIR',
            errorClass: 'config',
            what: `${label} requires an absolute directory path.`,
            why: `Received relative path '${dirVal}'.`,
            fix: `Pass an absolute local directory path to ${label}.`,
          });
        }
      }
      rt.updateScope({
        ...(mode !== undefined ? { scannerMode: mode } : {}),
        ...(changed ? { scannerBinaries: binaries } : {}),
        ...(templates !== undefined ? { nucleiTemplatesDir: templates } : {}),
        ...(wordlists !== undefined ? { ffufWordlistsDir: wordlists } : {}),
        ...(semgrepRules !== undefined ? { semgrepRulesDir: semgrepRules } : {}),
      });
      const updated = rt.getScope();
      const probedVersions: Record<string, string> = {};
      for (const s of ['httpx', 'nuclei', 'ffuf', 'nmap', 'semgrep', 'gitleaks', 'osv'] as const) {
        const binPath = updated.scannerBinaries[s];
        if (binPath) probedVersions[s] = await probeScannerVersion(binPath, s);
      }
      console.log(
        JSON.stringify(
          {
            scannerMode: updated.scannerMode,
            scannerBinaries: updated.scannerBinaries,
            scannerVersions: probedVersions,
            nucleiTemplatesDir: updated.nucleiTemplatesDir,
            ffufWordlistsDir: updated.ffufWordlistsDir,
            semgrepRulesDir: updated.semgrepRulesDir,
          },
          null,
          2
        )
      );
      return;
    }
    throw makeMissingArgError('scope');
  }

  if (cmd === 'scan') {
    const second = argv[1];
    const changedRef = getFlag(argv, '--changed');
    if (second === '.' || (!second && changedRef) || (second?.startsWith('--') && changedRef)) {
      await runZeroConfigWorkspaceScan(rt, argv, display);
      return;
    }

    const scanner = second;
    if (!isScannerId(scanner)) {
      if (second === undefined) {
        await runZeroConfigWorkspaceScan(rt, argv, display);
        return;
      }
      throw new KaroError({
        code: 'KARO_CONFIG_UNKNOWN_SCANNER',
        errorClass: 'config',
        what: `Unknown scanner preset or target '${scanner}'.`,
        why: 'Supported presets are httpx, nuclei, ffuf, nmap, semgrep, gitleaks, osv (or "karo scan .").',
        fix: 'Run "karo scan ." for zero-config workspace audit, or "karo scan --help" for scanner presets.',
      });
    }
    const positional = argv[2] && !argv[2].startsWith('--') ? [argv[2]] : [];
    const targets = [...positional, ...getFlagValues(argv, '--target')];
    if (targets.length === 0 || targets.length > 20) {
      throw makeMissingArgError('scan');
    }
    const rateRaw = getFlag(argv, '--rate');
    const rateLimit = getIntFlag(argv, '--rate');
    if (rateRaw !== undefined && rateLimit === undefined) {
      throw makeMissingArgError('scan --rate');
    }
    const timeoutRaw = getFlag(argv, '--timeout');
    const timeoutSec = getIntFlag(argv, '--timeout');
    if (timeoutRaw !== undefined && timeoutSec === undefined) {
      throw makeMissingArgError('scan --timeout');
    }

    let severities: NucleiSeverity[] | undefined;
    const severityRaw = getFlag(argv, '--severity');
    if (severityRaw !== undefined) {
      const parts = severityRaw.split(',').map((part) => part.trim().toLowerCase()).filter(Boolean);
      const invalid = parts.filter((part) => !(NUCLEI_SEVERITIES as readonly string[]).includes(part));
      if (invalid.length > 0 || parts.length === 0) {
        throw new KaroError({
          code: 'KARO_CONFIG_INVALID_SEVERITY',
          errorClass: 'config',
          what: `Invalid severity value(s): ${invalid.join(', ') || '(empty)'}.`,
          why: `Allowed values are: ${NUCLEI_SEVERITIES.join(', ')}.`,
          fix: 'Specify comma-separated valid severities such as "--severity high,critical".',
        });
      }
      severities = [...new Set(parts)] as NucleiSeverity[];
    }

    if (!argv.includes('--confirm')) {
      throw makeConfirmRequiredError(`scan ${scanner}`, `karo scan ${scanner} ${targets[0]} --confirm`);
    }

    printTrustBannerIfHuman(rt, display);
    const gate = rt.getApprovalGate();
    gate.setResponder(async (prompt) => {
      if (prompt.actionClass !== 'scan' || prompt.riskClass !== 'scan') {
        return { requestId: prompt.id, approved: false };
      }
      return { requestId: prompt.id, approved: true };
    });
    const wordlist = getFlag(argv, '--wordlist');
    const ports = getFlag(argv, '--ports');
    try {
      const outcome = await rt.runScopedScanner({ scanner, targets, rateLimit, timeoutSec, severities, wordlist, ports });
      console.log(outcome.output);
      if (!outcome.ok) process.exitCode = outcome.blocked ? EXIT_CODES.SCOPE_VIOLATION : EXIT_CODES.OPERATIONAL_ERROR;
    } finally {
      gate.setResponder(undefined);
    }
    return;
  }

  if (cmd === 'fix-bypass') {
    const findingId = argv[1];
    if (!findingId || findingId.startsWith('--')) {
      throw makeMissingArgError('fix-bypass');
    }
    const dryRun = argv.includes('--dry-run');
    if (!dryRun && !argv.includes('--confirm')) {
      throw makeConfirmRequiredError('fix-bypass', `karo fix-bypass ${findingId} --confirm`);
    }
    if (!dryRun) printTrustBannerIfHuman(rt, display);
    const maxVariants = getIntFlag(argv, '--max-variants');
    const expectedStatus = getIntFlag(argv, '--expect-vulnerable-status') ?? 200;
    const bodyIncludes = getFlag(argv, '--expect-vulnerable-body');
    const coveredStatus = getIntFlag(argv, '--expect-covered-status') ?? 403;
    const report = await rt.runFixBypass({
      runId: `bypass-${Date.now()}`,
      findingId,
      dryRun,
      maxVariants,
      vulnerableMatcher: { status: expectedStatus, ...(bodyIncludes ? { bodyIncludes } : {}) },
      coveredMatcher: { status: coveredStatus },
      actor: 'cli',
    });
    console.log(JSON.stringify(report, null, 2));
    if (report.survivesCount > 0) {
      process.exitCode = EXIT_CODES.VERIFICATION_REGRESSION;
    }
    return;
  }

  if (cmd === 'cache-probe') {
    const url = getFlag(argv, '--url') ?? (argv[1] && !argv[1].startsWith('--') ? argv[1] : undefined);
    if (!url) {
      throw makeMissingArgError('cache-probe');
    }
    if (!argv.includes('--confirm')) {
      throw makeConfirmRequiredError('cache-probe', `karo cache-probe --url ${url} --confirm`);
    }
    printTrustBannerIfHuman(rt, display);
    const authEnv = getFlag(argv, '--auth-header-env');
    const authHeader = authEnv ? process.env[authEnv] : undefined;
    const rep = await rt.runCacheProbeUrl({
      runId: `cache-${Date.now()}`,
      url,
      canary: getFlag(argv, '--canary'),
      authHeader,
      actor: 'cli',
    });
    console.log(JSON.stringify(rep, null, 2));
    if (rep.deceptionConfirmed || rep.poisonConfirmed) {
      process.exitCode = EXIT_CODES.OVER_THRESHOLD;
    }
    return;
  }

  if (cmd === 'secrets' && argv[1] === 'validate') {
    const online = argv.includes('--online');
    if (online && !argv.includes('--confirm')) {
      throw makeConfirmRequiredError('secrets validate --online', 'karo secrets validate --online --confirm');
    }
    if (online) printTrustBannerIfHuman(rt, display);
    const sources = collectRepoSourcesForSecretScan(repoRoot);
    const report = await rt.validateWorkspaceSecrets({
      runId: `secrets-${Date.now()}`,
      additionalSources: sources,
      onlineValidate: online,
      actor: 'cli',
    });
    console.log(JSON.stringify(report, null, 2));
    if (report.liveCount > 0) {
      process.exitCode = EXIT_CODES.OVER_THRESHOLD;
    }
    return;
  }

  if (cmd === 'sarif') {
    const sub = argv[1];
    if (sub === 'export') {
      const log = rt.exportSarif();
      const outFile = getFlag(argv, '--out');
      if (outFile) {
        fs.writeFileSync(path.resolve(outFile), JSON.stringify(log, null, 2), 'utf8');
      } else {
        console.log(JSON.stringify(log, null, 2));
      }
      return;
    }
    if (sub === 'import' && argv[2]) {
      const raw = JSON.parse(fs.readFileSync(path.resolve(argv[2]), 'utf8')) as unknown;
      const imported = rt.importSarif(raw);
      console.log(JSON.stringify({ importedCount: imported.length, findings: imported }, null, 2));
      return;
    }
    throw makeMissingArgError('sarif');
  }

  if (cmd === 'regression' && argv[1] === 'generate') {
    const findingId = argv[2];
    if (!findingId || findingId.startsWith('--')) {
      throw makeMissingArgError('regression generate');
    }
    const rec = rt.generateRegressionForFinding({
      findingId,
      secretRefEnvVar: getFlag(argv, '--secret-ref-env'),
      force: argv.includes('--force'),
    });
    console.log(JSON.stringify(rec, null, 2));
    return;
  }

  if (cmd === 'gate') {
    const failOnRaw = getFlag(argv, '--fail-on');
    const allowedSevs = new Set<FindingItem['severity']>(['CRIT', 'HIGH', 'MED', 'LOW', 'INFO']);
    let failOn: FindingItem['severity'][] | undefined;
    if (failOnRaw) {
      failOn = failOnRaw
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter((s): s is FindingItem['severity'] => allowedSevs.has(s as FindingItem['severity']));
    }
    const changedRef = getFlag(argv, '--changed');
    const strictCoverageGap = argv.includes('--strict-coverage');
    const changedScan = changedRef
      ? rt.runChangedImpactScan({ baseRef: changedRef, strict: strictCoverageGap })
      : undefined;

    const gateRes = rt.evaluateGate({
      failOn,
      requireVerified: argv.includes('--require-verified'),
      strictCoverageGap,
      changedScan,
    });
    if (display.mode === 'json') {
      console.log(JSON.stringify(gateRes, null, 2));
    } else if (display.mode === 'porcelain') {
      console.log(`gate\t${gateRes.statusLabel}\t${gateRes.exitCode}\t${gateRes.reason}`);
    } else {
      console.log(`[gate] status=${gateRes.statusLabel} exitCode=${gateRes.exitCode}: ${gateRes.reason}`);
    }
    process.exitCode = gateRes.exitCode;
    return;
  }

  if (cmd === 'headers' && argv[1]) {
    const report = await rt.fetchAndAuditHeaders(argv[1]);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (cmd === 'ledger' && argv[1] === 'verify') {
    const verification = rt.getLedger().verify();
    console.log(JSON.stringify(verification, null, 2));
    if (!verification.valid) process.exitCode = EXIT_CODES.OPERATIONAL_ERROR;
    return;
  }

  if (cmd === 'findings') {
    const findings = rt.getFindings();
    if (display.mode === 'sarif') {
      console.log(JSON.stringify(rt.exportSarif(), null, 2));
    } else if (display.mode === 'porcelain') {
      console.log(formatPorcelainFindings(findings));
    } else {
      console.log(JSON.stringify(findings, null, 2));
    }
    return;
  }

  if (cmd === 'evidence') {
    const sub = argv[1];
    if (sub === 'export') {
      rt.getLedger().append({
        actor: 'cli',
        action: 'evidence.export',
        target: rt.getScope().engagementName,
        decision: 'info',
        reason: 'Operator exported a signed evidence bundle.',
      });
      const outFlag = getFlag(argv, '--out');
      const created = await createEvidenceBundle(repoRoot, {
        findings: rt.getFindings(),
        scope: rt.getScope(),
        worktrees: rt.getWorktrees(),
        ledgerPath: rt.getLedger().getPath(),
        toolVersion: KARO_VERSION,
        outDir: outFlag ? path.resolve(outFlag) : undefined,
      });
      console.log(JSON.stringify(created, null, 2));
      if (!created.auditValid) {
        process.exitCode = EXIT_CODES.OPERATIONAL_ERROR;
      }
      return;
    }
    if (sub === 'verify' && argv[2]) {
      const result = await verifyEvidenceBundle(path.resolve(argv[2]), {
        expectedPublicKeyHex: getFlag(argv, '--expect-key'),
        expectedPqcKeyHex: getFlag(argv, '--expect-pqc-key'),
        requirePqc: argv.includes('--require-pqc'),
      });
      console.log(JSON.stringify(result, null, 2));
      if (!result.valid) process.exitCode = EXIT_CODES.OPERATIONAL_ERROR;
      return;
    }
    throw makeMissingArgError('evidence');
  }

  if (cmd === 'demo') {
    const outDir = getFlag(argv, '--out') ?? path.join(repoRoot, 'karo-showcase-demo');
    const demo = scaffoldShowcaseWorkspace(outDir);
    loadOrCreateScope(demo.demoDir, {
      engagementName: 'karo-demo',
      allowedTargets: ['127.0.0.1'],
      allowPrivateNetwork: true,
    });
    console.log(JSON.stringify(demo, null, 2));
    return;
  }

  if (cmd === 'audit' && argv[1] === 'pqc') {
    const targetUrl = argv[2] && !argv[2].startsWith('--') ? argv[2] : undefined;
    const summary = await rt.runPqcAudit(targetUrl);
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  if (cmd === 'ocr' && argv[1] === 'ingest' && argv[2]) {
    const rawProvider = getFlag(argv, '--provider') ?? 'local-text';
    const allowedProviders: OcrProviderMode[] = ['local-text', 'unlimited-ocr', 'ollama-glm-ocr', 'cloud-vlm'];
    if (!allowedProviders.includes(rawProvider as OcrProviderMode)) {
      throw new KaroError({
        code: 'KARO_CONFIG_INVALID_OCR_PROVIDER',
        errorClass: 'config',
        what: `Invalid OCR provider '${rawProvider}'.`,
        why: `Allowed providers are: ${allowedProviders.join(', ')}.`,
        fix: 'Re-run with "--provider local-text" or a documented OCR provider.',
      });
    }
    const result = await rt.ingestOcrDocument({
      filePath: argv[2],
      provider: rawProvider as OcrProviderMode,
      localEndpointUrl: getFlag(argv, '--endpoint'),
      modelSlug: getFlag(argv, '--model'),
      cloudOptIn: argv.includes('--cloud-opt-in'),
    });
    console.log(JSON.stringify(result, null, 2));
    if (!result.ok) {
      process.exitCode = result.error?.includes('blocked fail-closed')
        ? EXIT_CODES.SCOPE_VIOLATION
        : EXIT_CODES.OPERATIONAL_ERROR;
    }
    return;
  }

  if (cmd === 'worktree') {
    const sub = argv[1];
    const slug = argv[2];
    if (!slug) {
      throw makeMissingArgError('worktree');
    }
    if (sub === 'create') {
      const info = rt.getWorktrees().createFixWorktree(slug);
      rt.getLedger().append({
        actor: 'cli',
        action: 'worktree.create',
        target: info.branch,
        decision: 'allow',
        reason: `Created isolated worktree at ${info.worktreePath}`,
      });
      console.log(JSON.stringify(info, null, 2));
      return;
    }
    if (sub === 'diff') {
      console.log(rt.getWorktrees().getDiff(slug));
      return;
    }
    if (sub === 'discard') {
      rt.getWorktrees().discardFixWorktree(slug);
      rt.getLedger().append({
        actor: 'cli',
        action: 'worktree.discard',
        target: slug,
        decision: 'info',
        reason: 'Removed isolated fix worktree.',
      });
      console.log(`Discarded worktree '${slug}'.`);
      return;
    }
  }

  if (cmd === 'run' && argv[1]) {
    const prompt = argv[1];
    const accessMode = (getFlag(argv, '--mode') ?? 'workspace') as AccessMode;
    const model = getFlag(argv, '--model') ?? KARO_MODELS[0].id;
    const effort = (getFlag(argv, '--effort') ?? 'medium') as EffortLevel;
    printTrustBannerIfHuman(rt, display);
    const result = await rt.runSecurityPrompt({
      prompt,
      model,
      effort,
      accessMode,
      onStep: (s) => {
        if (s.status !== 'running') {
          console.error(`[step ${s.step}] ${s.tool} (${s.status}) -> ${s.target}: ${s.summary}`);
        }
      },
    });
    console.log(result.reply);
    const costLabel = typeof result.costUsd === 'number' ? ` cost=$${result.costUsd.toFixed(6)}` : '';
    console.error(`\n[karo] model=${result.model} steps=${result.steps.length} findings=${result.findingsAdded.length}${costLabel}`);
    return;
  }

  if (cmd === 'verify') {
    const findingId = argv[1];
    if (!findingId || findingId.startsWith('--')) {
      throw makeMissingArgError('verify');
    }
    const mode = (getFlag(argv, '--mode') === 'baseline' ? 'baseline' : 'replay') as 'baseline' | 'replay';
    const worktreeSlug = getFlag(argv, '--worktree');
    const confirm = argv.includes('--confirm');
    const rawAccess = getFlag(argv, '--access-mode');
    const accessMode = (
      rawAccess === 'read-only' || rawAccess === 'workspace' || rawAccess === 'full'
        ? rawAccess
        : confirm
          ? 'workspace'
          : 'read-only'
    ) as 'read-only' | 'workspace' | 'full';

    if (!confirm) {
      throw makeConfirmRequiredError('verify', `karo verify ${findingId} --mode ${mode} --confirm`);
    }

    printTrustBannerIfHuman(rt, display);
    const gate = rt.getApprovalGate();
    gate.setResponder(async (prompt) => {
      if (prompt.actionClass !== 'verify') {
        return { requestId: prompt.id, approved: false };
      }
      return { requestId: prompt.id, approved: true };
    });
    try {
      const outcome = await rt.verifyFindingPatch({
        findingId,
        mode,
        worktreeSlug,
        accessMode,
        actor: 'cli',
      });
      if (display.mode === 'json') {
        console.log(JSON.stringify(outcome, null, 2));
      } else if (outcome.ok) {
        console.log(`[verified] ${outcome.finding.id} status=${outcome.finding.verificationStatus} (${outcome.record?.summary ?? ''})`);
      } else {
        console.error(`[${outcome.blocked ? 'blocked' : 'failed'}] ${outcome.error ?? outcome.record?.summary ?? 'Verification failed'}`);
        if (outcome.nextCommand) console.error(`Next: ${outcome.nextCommand}`);
      }
      if (outcome.ok) {
        process.exitCode = EXIT_CODES.CLEAN;
      } else if (outcome.blocked) {
        process.exitCode = EXIT_CODES.SCOPE_VIOLATION;
      } else if (outcome.finding.verificationStatus === 'regression') {
        process.exitCode = EXIT_CODES.VERIFICATION_REGRESSION;
      } else {
        process.exitCode = EXIT_CODES.OVER_THRESHOLD;
      }
    } finally {
      gate.setResponder(undefined);
    }
    return;
  }

  throw new KaroError({
    code: 'KARO_CONFIG_UNKNOWN_COMMAND',
    errorClass: 'config',
    what: `Unknown Karo command '${cmd}'.`,
    why: 'No subcommand matches the first positional CLI argument.',
    fix: 'Run "karo --help" to view available commands or "karo wizard" for a guided walkthrough.',
  });
}

main().catch((err) => {
  const display = resolveDisplayOptions(process.argv.slice(2));
  const rendered = renderErrorOutput(err, display);
  console.error(rendered.text);
  process.exitCode = rendered.exitCode;
});
