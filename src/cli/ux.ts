import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { MESSAGE_CATALOG, formatMessage, formatPlural } from '@core/i18n/catalog';
import { KARO_BUDGETS } from '@core/execution/budgets';
import { listRunCheckpoints } from '@core/execution/runCheckpoint';
import type { KaroRuntime } from '@core/karoRuntime';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
import { KaroError, formatKaroError, toKaroError } from '@errors/codes';
import type { FindingItem, ScopeConfig } from '@shared/schemas';
import { KARO_VERSION, formatVersionString } from '@shared/version';

export type CliOutputMode = 'human' | 'json' | 'sarif' | 'porcelain';

export interface CliDisplayOptions {
  mode: CliOutputMode;
  quiet: boolean;
  noColor: boolean;
  advanced: boolean;
  isTty: boolean;
}

export interface ExplainFindingReport {
  schemaVersion: 2;
  findingId: string;
  title: string;
  severity: FindingItem['severity'];
  verificationStatus: NonNullable<FindingItem['verificationStatus']>;
  target: string;
  whyItFired: string;
  matcherEvidence: string[];
  redactedTranscript: string;
  reproduceCommand: string;
  remediationSummary: string;
}

export interface InitPlanOptions {
  engagementName: string;
  allowedTargets: string[];
  deniedTargets: string[];
  allowPrivateNetwork: boolean;
  scannerMode: 'off' | 'presets';
}

export interface WizardResult {
  journey: 'scan' | 'verify' | 'gate';
  steps: Array<{ step: string; why: string; command: string; executed: boolean }>;
  nextCommand: string;
}

export const SUPPORTED_SHELLS = ['bash', 'zsh', 'fish', 'pwsh'] as const;
export type SupportedShell = (typeof SUPPORTED_SHELLS)[number];

export function resolveDisplayOptions(argv: string[], env: NodeJS.ProcessEnv = process.env): CliDisplayOptions {
  let mode: CliOutputMode = 'human';
  if (argv.includes('--sarif')) {
    mode = 'sarif';
  } else if (argv.includes('--json')) {
    mode = 'json';
  } else if (argv.includes('--porcelain')) {
    mode = 'porcelain';
  }
  const hasNoColorEnv = typeof env.NO_COLOR === 'string' && env.NO_COLOR.length > 0;
  const isTty = Boolean(process.stdout?.isTTY);
  const noColor = argv.includes('--no-color') || hasNoColorEnv || !isTty;
  return {
    mode,
    quiet: argv.includes('--quiet') || argv.includes('-q'),
    noColor,
    advanced: argv.includes('--advanced'),
    isTty,
  };
}

export function formatHelpOutput(opts: { advanced?: boolean } = {}): string {
  const coreLines = [
    `${MESSAGE_CATALOG.cli.tagline} (${formatVersionString()})`,
    '',
    'Core Commands (5-minute workflow):',
    '  karo scan . [--changed <ref>] [--strict] [--json|--sarif]   Zero-config repo safety & secret scan',
    '  karo init [--target <host>] [--allow-private] [--yes]       Configure authorized scope (<=6 prompts)',
    '  karo doctor [--fixture-url <httpUrl>] [--json]              Diagnose runtime, keys & proxy capabilities',
    '  karo verify <finding-id> --confirm [--mode replay|baseline] Verify fix deterministically in worktree',
    '  karo fix-bypass <finding-id> [--dry-run] [--confirm]        Sweep 10 HTTP/header bypass classes',
    '  karo explain <finding-id> [--json]                          Show matcher proof, redacted HTTP & manual repro',
    '  karo gate [--fail-on CRIT,HIGH] [--require-verified]        Enforce CI gate policy (exit codes 0-5)',
    '  karo wizard [--journey scan|verify|gate] [--yes]            Guided step-by-step interactive walkthrough',
    '  karo status [--json]                                        Show workspace health, findings & checkpoints',
  ];

  const advancedLines = [
    '',
    'Advanced Commands (--advanced):',
    '  karo cache-probe --url <url> [--canary <val>] [--confirm]   Test web cache deception & unkeyed poisoning',
    '  karo secrets validate [--online --confirm] [--json]         Deduplicate & verify exposed secret status',
    '  karo sarif export|import <file> [--repo <dir>]              Two-way SARIF 2.1.0 interoperability',
    '  karo regression generate <finding-id> [--force]             Emit permanent hermetic regression tests',
    '  karo scan <httpx|nuclei|ffuf|nmap|semgrep|gitleaks|osv> ... Execute pinned external scanner preset',
    '  karo audit pqc [httpsUrl]                                   Inspect PQ TLS, certificates, JWT & hashes',
    '  karo ocr ingest <file> [--provider local-text|...]          Ingest PDF/PNG reports safely',
    '  karo evidence export|verify <dir> [--require-pqc]           Export & verify Ed25519 + ML-DSA-65 bundles',
    '  karo migrate [--repo <dir>]                                 Upgrade workspace config with atomic backup',
    '  karo resume <runId>                                         Inspect or resume interrupted batch run',
    '  karo completions <bash|zsh|fish|pwsh>                       Generate shell tab completions',
  ];

  const examples = [
    '',
    'Global Output Flags:',
    '  --json | --sarif | --porcelain | --quiet | --no-color | --advanced | --version',
    '',
    MESSAGE_CATALOG.cli.examplesHeader,
    '  karo scan .',
    '  karo init --target https://127.0.0.1 --allow-private --yes',
    '  karo explain <finding-id>',
    '  karo gate --fail-on CRIT,HIGH --require-verified',
  ];

  const blocks = opts.advanced ? [...coreLines, ...advancedLines, ...examples] : [...coreLines, ...examples];
  return `${blocks.join('\n')}\n`;
}

export function formatPreEgressBanner(scope: ScopeConfig): string {
  const targets = scope.allowedTargets.length > 0 ? scope.allowedTargets.join(', ') : '(repo-only / no network targets)';
  const denied = scope.deniedTargets.length > 0 ? scope.deniedTargets.join(', ') : '(none)';
  return [
    `=== ${MESSAGE_CATALOG.cli.trustBannerHeader} ===`,
    formatMessage(MESSAGE_CATALOG.cli.trustBannerScope, { targets }),
    formatMessage(MESSAGE_CATALOG.cli.trustBannerDeny, { denied }),
    formatMessage(MESSAGE_CATALOG.cli.trustBannerBudget, {
      assertionMs: KARO_BUDGETS.ASSERTION_TIMEOUT_MS,
      bypassMax: KARO_BUDGETS.BYPASS_MAX_VARIANTS,
      secretConc: KARO_BUDGETS.SECRET_PROBE_CONCURRENCY,
    }),
    MESSAGE_CATALOG.cli.trustBannerKillSwitch,
  ].join('\n');
}

export function renderErrorOutput(err: unknown, opts: CliDisplayOptions): { text: string; exitCode: number } {
  const kErr = toKaroError(err);
  if (opts.mode === 'json') {
    return { text: JSON.stringify({ ok: false, error: kErr.toJSON() }, null, 2), exitCode: kErr.exitCode };
  }
  if (opts.mode === 'porcelain') {
    return { text: `error\t${kErr.code}\t${kErr.exitCode}\t${kErr.what}`, exitCode: kErr.exitCode };
  }
  return { text: formatKaroError(kErr, { noColor: opts.noColor }), exitCode: kErr.exitCode };
}

function collectMatcherEvidence(finding: FindingItem): string[] {
  const evidence: string[] = [];
  if (finding.lastAssertionSuite) {
    for (const rec of finding.lastAssertionSuite.records) {
      evidence.push(`[${rec.kind}] passed=${rec.passed} (${rec.repeatsPassed}/${rec.repeatsPlanned}): ${redactSecrets(rec.summary)}`);
    }
  }
  if (finding.baselineResult) {
    evidence.push(`[baseline] ${redactSecrets(finding.baselineResult.summary)}`);
  }
  if (finding.replayResult) {
    evidence.push(`[replay] ${redactSecrets(finding.replayResult.summary)}`);
  }
  if (evidence.length === 0) {
    evidence.push('No verification assertion suite executed yet; status derived from discovery record.');
  }
  return evidence;
}

export function buildExplainReport(rt: KaroRuntime, findingId: string): ExplainFindingReport {
  const finding = rt.getFindings().find((f) => f.id === findingId);
  if (!finding) {
    const tpl = MESSAGE_CATALOG.errors.missingFindingId;
    throw new KaroError({
      code: 'KARO_CONFIG_FINDING_NOT_FOUND',
      errorClass: 'config',
      what: formatMessage(tpl.what, { id: findingId }),
      why: formatMessage(tpl.why, { id: findingId }),
      fix: formatMessage(tpl.fix, { id: findingId }),
    });
  }

  const safeTarget = redactUrl(finding.target);
  const safeCommand = redactSecrets(redactUrl(finding.pocCommand));
  const diffPreview = finding.worktreeSlug ? rt.getWorktrees().getDiff(finding.worktreeSlug) : '';
  const redactedTranscript = diffPreview
    ? `${safeCommand}\n\nWorktree diff (${finding.worktreeSlug}):\n${redactSecrets(diffPreview)}`
    : `${safeCommand}\nTarget: ${safeTarget}\nSeverity: ${finding.severity}`;

  const remediationSummary = finding.worktreeBranch
    ? `Isolated fix staged on ${finding.worktreeBranch}. Verify with: karo verify ${finding.id} --mode replay --worktree ${finding.worktreeSlug ?? 'fix'} --confirm`
    : `Patch target root cause on ${safeTarget}, verify deterministically via "karo verify ${finding.id} --confirm", then emit permanent test via "karo regression generate ${finding.id}".`;

  return {
    schemaVersion: 2,
    findingId: finding.id,
    title: redactSecrets(finding.title),
    severity: finding.severity,
    verificationStatus: finding.verificationStatus ?? 'open',
    target: safeTarget,
    whyItFired: redactSecrets(finding.description ?? finding.title),
    matcherEvidence: collectMatcherEvidence(finding),
    redactedTranscript,
    reproduceCommand: safeCommand,
    remediationSummary,
  };
}

export function formatExplainHuman(report: ExplainFindingReport): string {
  return [
    formatMessage(MESSAGE_CATALOG.cli.explainTitle, { id: `${report.findingId} — ${report.title}` }),
    `Severity: ${report.severity} | Status: ${report.verificationStatus} | Target: ${report.target}`,
    '',
    `1. ${MESSAGE_CATALOG.cli.explainFiredWhy}:`,
    `   ${report.whyItFired}`,
    '',
    `2. ${MESSAGE_CATALOG.cli.explainMatcherEvidence}:`,
    ...report.matcherEvidence.map((line) => `   - ${line}`),
    '',
    `3. ${MESSAGE_CATALOG.cli.explainRedactedTranscript}:`,
    ...report.redactedTranscript.split('\n').map((line) => `   ${line}`),
    '',
    `4. ${MESSAGE_CATALOG.cli.explainReproduce}:`,
    `   ${report.reproduceCommand}`,
    '',
    `5. ${MESSAGE_CATALOG.cli.explainFixGuidance}:`,
    `   ${report.remediationSummary}`,
  ].join('\n');
}

export async function promptInitOptionsInteractive(defaults: InitPlanOptions): Promise<InitPlanOptions> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const q1 = await rl.question(`1/5 Engagement name [${defaults.engagementName}]: `);
    const q2 = await rl.question(`2/5 Authorized target host/CIDR (comma-separated) [${defaults.allowedTargets.join(',') || 'repo-only'}]: `);
    const q3 = await rl.question(`3/5 Deny target patterns [${defaults.deniedTargets.join(',') || 'none'}]: `);
    const q4 = await rl.question(`4/5 Allow private/loopback network? (y/N) [${defaults.allowPrivateNetwork ? 'y' : 'n'}]: `);
    const q5 = await rl.question(`5/5 Scanner preset mode (off/presets) [${defaults.scannerMode}]: `);

    const parseCsv = (raw: string, fallback: string[]): string[] => {
      const cleaned = raw.trim();
      if (!cleaned || cleaned === 'repo-only' || cleaned === 'none') return fallback;
      return cleaned.split(',').map((item) => item.trim()).filter(Boolean);
    };

    const privRaw = q4.trim().toLowerCase();
    const allowPrivate = privRaw ? privRaw === 'y' || privRaw === 'yes' : defaults.allowPrivateNetwork;
    const modeRaw = q5.trim().toLowerCase();
    let scannerMode: 'off' | 'presets' = defaults.scannerMode;
    if (modeRaw === 'presets') scannerMode = 'presets';
    else if (modeRaw === 'off') scannerMode = 'off';

    return {
      engagementName: q1.trim() || defaults.engagementName,
      allowedTargets: parseCsv(q2, defaults.allowedTargets),
      deniedTargets: parseCsv(q3, defaults.deniedTargets),
      allowPrivateNetwork: allowPrivate,
      scannerMode,
    };
  } finally {
    rl.close();
  }
}

export function buildWizardPlan(journey: 'scan' | 'verify' | 'gate'): WizardResult {
  if (journey === 'verify') {
    return {
      journey,
      steps: [
        { step: 'Inspect open findings', why: 'Confirm which finding ID and PoC target need remediation verification.', command: 'karo findings --json', executed: false },
        { step: 'Explain root cause & evidence', why: 'Review why Karo flagged the issue and exact redacted repro before patching.', command: 'karo explain <finding-id>', executed: false },
        { step: 'Replay fix + bypass sweep', why: 'Verify fix holds across 5 deterministic repeats and 10 bypass transforms.', command: 'karo verify <finding-id> --mode replay --confirm && karo fix-bypass <finding-id> --confirm', executed: false },
      ],
      nextCommand: 'karo findings',
    };
  }
  if (journey === 'gate') {
    return {
      journey,
      steps: [
        { step: 'Run changed-file impact analysis', why: 'Scope PR verification cleanly to modified modules and their importers.', command: 'karo scan . --changed origin/main', executed: false },
        { step: 'Enforce policy gate', why: 'Fail cleanly with stable exit codes 0-5 on threshold violations or regressions.', command: 'karo gate --fail-on CRIT,HIGH --require-verified', executed: false },
        { step: 'Export hybrid PQC bundle', why: 'Seal findings, ledger, repro scripts & SARIF under Ed25519 + ML-DSA-65.', command: 'karo evidence export', executed: false },
      ],
      nextCommand: 'karo gate --fail-on CRIT,HIGH',
    };
  }
  return {
    journey: 'scan',
    steps: [
      { step: 'Zero-config workspace safety scan', why: 'Audit source, exposed secrets & weak crypto offline with zero network calls.', command: 'karo scan .', executed: false },
      { step: 'Check environment capabilities', why: 'Verify PQC cryptography, SQLite WAL, and loopback proxy bind work locally.', command: 'karo doctor', executed: false },
      { step: 'Initialize target scope when testing live apps', why: 'Allowlist exact authorized origins before browser/proxy/scanner egress.', command: 'karo init --target https://127.0.0.1 --allow-private --yes', executed: false },
    ],
    nextCommand: 'karo scan .',
  };
}

export function buildStatusSnapshot(rt: KaroRuntime): Record<string, unknown> {
  const findings = rt.getFindings();
  const ledgerStatus = rt.getLedger().verify();
  const checkpoints = listRunCheckpoints(rt.getRepoRoot());
  return {
    schemaVersion: 2,
    karoVersion: KARO_VERSION,
    repoRoot: rt.getRepoRoot(),
    engagementName: rt.getScope().engagementName,
    configSchemaVersion: rt.getScope().schemaVersion,
    findingsTotal: findings.length,
    findingsSummaryLabel: formatPlural(MESSAGE_CATALOG.plurals.findingsCount, findings.length),
    findingsByStatus: {
      open: findings.filter((f) => f.verificationStatus === 'open').length,
      patched: findings.filter((f) => f.verificationStatus === 'patched').length,
      verified: findings.filter((f) => f.verificationStatus === 'verified').length,
      partial: findings.filter((f) => f.verificationStatus === 'partial').length,
      regression: findings.filter((f) => f.verificationStatus === 'regression').length,
      inconclusive: findings.filter((f) => f.verificationStatus === 'inconclusive').length,
    },
    ledger: ledgerStatus,
    checkpoints,
    proxyStats: rt.getLastProxyStats() ?? null,
    migrationsPending: rt.getMigrationWarnings().length,
  };
}

const ZERO_CONFIG_SKIP_DIRS = new Set(['node_modules', '.git', '.karo', 'dist', 'out', 'release']);
const ZERO_CONFIG_TEXT_EXT = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.json', '.env', '.yml', '.yaml', '.py', '.pem', '.md']);
const MAX_ZERO_CONFIG_BYTES = 256 * 1024;
const MAX_ZERO_CONFIG_FILES = 500;

function tryReadTextSource(repoRoot: string, rel: string, entryName: string): { location: string; content: string } | null {
  const ext = path.posix.extname(entryName).toLowerCase();
  if (!ZERO_CONFIG_TEXT_EXT.has(ext) && !entryName.startsWith('.env')) {
    return null;
  }
  try {
    const abs = path.join(repoRoot, rel);
    if (fs.statSync(abs).size <= MAX_ZERO_CONFIG_BYTES) {
      return { location: rel.replace(/\\/g, '/'), content: fs.readFileSync(abs, 'utf8') };
    }
  } catch {
    return null;
  }
  return null;
}

function collectEntrySource(
  repoRoot: string,
  relDir: string,
  entry: fs.Dirent,
  stack: string[],
  sources: Array<{ location: string; content: string }>
): void {
  if (entry.isSymbolicLink() || sources.length >= MAX_ZERO_CONFIG_FILES) {
    return;
  }
  const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
  if (entry.isDirectory()) {
    if (!ZERO_CONFIG_SKIP_DIRS.has(entry.name)) {
      stack.push(rel);
    }
    return;
  }
  if (!entry.isFile()) {
    return;
  }
  const read = tryReadTextSource(repoRoot, rel, entry.name);
  if (read) {
    sources.push(read);
  }
}

export function collectRepoSourcesForSecretScan(repoRoot: string): Array<{ location: string; content: string }> {
  const sources: Array<{ location: string; content: string }> = [];
  const stack: string[] = [''];
  while (stack.length > 0 && sources.length < MAX_ZERO_CONFIG_FILES) {
    const relDir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(path.join(repoRoot, relDir), { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      collectEntrySource(repoRoot, relDir, entry, stack, sources);
    }
  }
  return sources.sort((a, b) => a.location.localeCompare(b.location));
}

export function generateCompletions(shell: SupportedShell): string {
  const commands = [
    'init', 'scan', 'scope', 'verify', 'fix-bypass', 'cache-probe', 'secrets',
    'sarif', 'gate', 'explain', 'wizard', 'doctor', 'demo', 'migrate', 'resume',
    'status', 'regression', 'audit', 'ocr', 'headers', 'ledger', 'findings',
    'worktree', 'evidence', 'completions',
  ];
  const cmdStr = commands.join(' ');
  if (shell === 'bash') {
    return `_karo_completions() {\n  local cur="\${COMP_WORDS[COMP_CWORD]}"\n  if [ "\${COMP_CWORD}" -eq 1 ]; then\n    COMPREPLY=( $(compgen -W "${cmdStr}" -- "$cur") )\n    return 0\n  fi\n  COMPREPLY=( $(compgen -W "--repo --json --sarif --porcelain --quiet --no-color --advanced --confirm --help --version" -- "$cur") )\n}\ncomplete -F _karo_completions karo\n`;
  }
  if (shell === 'zsh') {
    return `#compdef karo\nlocal -a cmds\ncmds=(${commands.map((c) => `'${c}'`).join(' ')})\nif (( CURRENT == 2 )); then\n  _describe 'command' cmds\nelse\n  _arguments '*:flag:(--repo --json --sarif --porcelain --quiet --no-color --advanced --confirm --help --version)'\nfi\n`;
  }
  if (shell === 'fish') {
    return commands.map((c) => `complete -c karo -n '__fish_use_subcommand' -a '${c}'`).join('\n') + '\n';
  }
  return `Register-ArgumentCompleter -Native -CommandName karo -ScriptBlock {\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $cmds = @(${commands.map((c) => `'${c}'`).join(', ')})\n  $cmds | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n}\n`;
}

export function formatPorcelainFindings(findings: FindingItem[]): string {
  return findings
    .map((f) => [f.id, f.severity, f.verificationStatus ?? 'open', redactUrl(f.target), redactSecrets(f.title)].join('\t'))
    .join('\n');
}
