import path from 'node:path';
import { KARO_MODELS } from '@shared/ipc';
import type { AccessMode, EffortLevel } from '@shared/schemas';
import { KaroRuntime, loadOrCreateScope } from '@core/karoRuntime';
import { createEvidenceBundle, verifyEvidenceBundle } from '@core/evidence/evidenceBundle';
import type { OcrProviderMode } from '@core/ocr/documentOcr';
import { runDoctorCheck, scaffoldShowcaseWorkspace } from '@core/demo/showcaseDemo';
import { NUCLEI_SEVERITIES, isScannerId, type NucleiSeverity } from '@core/scanners/scannerPresets';
import { probeScannerVersion, resolveScannerBinary } from '@core/scanners/scannerRunner';
import { KARO_VERSION } from '@shared/version';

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

function printUsage(): void {
  console.log(`karo — Autonomous AppSec & Patch Verification CLI (v${KARO_VERSION})

Usage:
  karo init [--repo <dir>] [--target <hostOrCidr>]... [--deny <hostOrCidr>]... [--allow-private]
  karo scope show [--repo <dir>]
  karo scope check <urlOrTarget> [--repo <dir>]
  karo scope scanners [--mode off|presets] [--httpx <abs.exe>] [--nuclei <abs.exe>] [--ffuf <abs.exe>] [--nmap <abs.exe>]
                      [--semgrep <abs.exe>] [--gitleaks <abs.exe>] [--osv <abs.exe>]
                      [--templates <absDir>] [--wordlists <absDir>] [--semgrep-rules <absDir>] [--repo <dir>]
  karo scan <httpx|nuclei|ffuf|nmap|semgrep|gitleaks|osv> <targetOrPath> [--target <target>]... [--rate <1-30>]
             [--timeout <5-60>] [--severity info,low,medium,high,critical] [--wordlist <name>] [--ports <ports>] --confirm [--repo <dir>]
  karo verify <finding-id> [--mode baseline|replay] [--worktree <slug>] [--access-mode read-only|workspace|full]
              [--confirm] [--json] [--repo <dir>]  (exits: 0=verified, 1=error/failed check, 2=blocked/regression)
  karo audit pqc [httpsUrl] [--repo <dir>]
  karo ocr ingest <file> [--provider local-text|unlimited-ocr|ollama-glm-ocr|cloud-vlm] [--endpoint <httpUrl>]
                  [--model <slug>] [--cloud-opt-in] [--repo <dir>]
  karo doctor [--repo <dir>]
  karo demo [--out <dir>]
  karo headers <url> [--repo <dir>]
  karo ledger verify [--repo <dir>]
  karo findings [--repo <dir>]
  karo worktree create <slug> [--repo <dir>]
  karo worktree diff <slug> [--repo <dir>]
  karo worktree discard <slug> [--repo <dir>]
  karo evidence export [--out <dir>] [--repo <dir>]
  karo evidence verify <bundleDir> [--expect-key <hexPubKey>] [--expect-pqc-key <hexSha256>] [--require-pqc]
  karo run "<prompt>" [--mode read-only|workspace|full] [--model <slug>] [--effort low|medium|high] [--repo <dir>]
`);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h') {
    printUsage();
    return;
  }

  const repoRoot = path.resolve(getFlag(argv, '--repo') ?? process.cwd());

  if (cmd === 'init') {
    const allowedTargets = getFlagValues(argv, '--target');
    const deniedTargets = getFlagValues(argv, '--deny');
    const allowPrivateNetwork = argv.includes('--allow-private');
    const scope = loadOrCreateScope(repoRoot, {
      allowedTargets,
      deniedTargets,
      allowPrivateNetwork,
    });
    const rt = new KaroRuntime(repoRoot);
    rt.getLedger().append({
      actor: 'cli',
      action: 'engagement.init',
      target: scope.allowedTargets.join(', ') || '(repo-only)',
      decision: 'info',
      reason: `Initialized engagement '${scope.engagementName}'.`,
    });
    console.log(JSON.stringify(scope, null, 2));
    return;
  }

  const rt = new KaroRuntime(repoRoot);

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
      if (!decision.allowed) process.exitCode = 2;
      return;
    }
    if (sub === 'scanners') {
      const mode = getFlag(argv, '--mode');
      if (mode !== undefined && mode !== 'off' && mode !== 'presets') {
        console.error("[karo] --mode must be 'off' or 'presets'.");
        process.exitCode = 1;
        return;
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
          console.error(`[karo] ${flag} must be an absolute path (PATH lookup is rejected to avoid binary collisions).`);
          process.exitCode = 1;
          return;
        }
        const probed = resolveScannerBinary(key, value);
        if (!probed.ok) {
          console.error(`[karo] ${flag} rejected: ${probed.reason}`);
          process.exitCode = 1;
          return;
        }
        binaries[key] = probed.binary.path;
        changed = true;
      }
      const templates = getFlag(argv, '--templates');
      if (templates !== undefined && !path.isAbsolute(templates)) {
        console.error('[karo] --templates must be an absolute path to a local nuclei templates directory.');
        process.exitCode = 1;
        return;
      }
      const wordlists = getFlag(argv, '--wordlists');
      if (wordlists !== undefined && !path.isAbsolute(wordlists)) {
        console.error('[karo] --wordlists must be an absolute path to a local ffuf wordlists directory.');
        process.exitCode = 1;
        return;
      }
      const semgrepRules = getFlag(argv, '--semgrep-rules');
      if (semgrepRules !== undefined && !path.isAbsolute(semgrepRules)) {
        console.error('[karo] --semgrep-rules must be an absolute path to a local Semgrep rules directory.');
        process.exitCode = 1;
        return;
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
    printUsage();
    process.exitCode = 1;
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
    if (!verification.valid) process.exitCode = 1;
    return;
  }

  if (cmd === 'findings') {
    console.log(JSON.stringify(rt.getFindings(), null, 2));
    return;
  }

  if (cmd === 'scan') {
    const scanner = argv[1];
    if (!isScannerId(scanner)) {
      printUsage();
      process.exitCode = 1;
      return;
    }
    const positional = argv[2] && !argv[2].startsWith('--') ? [argv[2]] : [];
    const targets = [...positional, ...getFlagValues(argv, '--target')];
    if (targets.length === 0) {
      console.error('[karo] At least one target is required.');
      process.exitCode = 1;
      return;
    }
    if (targets.length > 20) {
      console.error('[karo] A single scan run accepts at most 20 targets.');
      process.exitCode = 1;
      return;
    }

    const rateRaw = getFlag(argv, '--rate');
    const rateLimit = getIntFlag(argv, '--rate');
    if (rateRaw !== undefined && rateLimit === undefined) {
      console.error('[karo] --rate must be an integer.');
      process.exitCode = 1;
      return;
    }
    const timeoutRaw = getFlag(argv, '--timeout');
    const timeoutSec = getIntFlag(argv, '--timeout');
    if (timeoutRaw !== undefined && timeoutSec === undefined) {
      console.error('[karo] --timeout must be an integer.');
      process.exitCode = 1;
      return;
    }

    let severities: NucleiSeverity[] | undefined;
    const severityRaw = getFlag(argv, '--severity');
    if (severityRaw !== undefined) {
      const parts = severityRaw.split(',').map((part) => part.trim().toLowerCase()).filter(Boolean);
      const invalid = parts.filter((part) => !(NUCLEI_SEVERITIES as readonly string[]).includes(part));
      if (invalid.length > 0 || parts.length === 0) {
        console.error(`[karo] Invalid severity value(s): ${invalid.join(', ') || '(empty)'}. Allowed: ${NUCLEI_SEVERITIES.join(', ')}.`);
        process.exitCode = 1;
        return;
      }
      severities = [...new Set(parts)] as NucleiSeverity[];
    }

    if (!argv.includes('--confirm')) {
      console.error('[karo] Active scanning requires explicit confirmation.');
      console.error(`  Scanner: ${scanner}`);
      console.error(`  Targets: ${targets.join(', ')}`);
      console.error('  Re-run with --confirm to approve this exact run.');
      process.exitCode = 2;
      return;
    }

    const gate = rt.getApprovalGate();
    gate.setResponder(async (prompt) => {
      // --confirm covers this scan run only; never auto-approve any other action class.
      if (prompt.actionClass !== 'scan' || prompt.riskClass !== 'scan') {
        console.error(`[approval] Denied non-scan action ${prompt.riskClass}/${prompt.actionClass}; --confirm only authorizes scans.`);
        return { requestId: prompt.id, approved: false };
      }
      console.error(`[approval] ${prompt.riskClass}/${prompt.actionClass} on ${prompt.origin}`);
      console.error(`  ${prompt.summary}`);
      return { requestId: prompt.id, approved: true };
    });
    const wordlist = getFlag(argv, '--wordlist');
    const ports = getFlag(argv, '--ports');
    try {
      const outcome = await rt.runScopedScanner({ scanner, targets, rateLimit, timeoutSec, severities, wordlist, ports });
      console.log(outcome.output);
      if (!outcome.ok) process.exitCode = outcome.blocked ? 2 : 1;
    } finally {
      gate.setResponder(undefined);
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
        console.error('[karo] WARNING: bundled audit chain did not verify; do not distribute this bundle.');
        process.exitCode = 1;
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
      if (!result.valid) process.exitCode = 1;
      return;
    }
    printUsage();
    process.exitCode = 1;
    return;
  }

  if (cmd === 'doctor') {
    const diag = await runDoctorCheck(rt.getScope());
    console.log(JSON.stringify(diag, null, 2));
    return;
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
      console.error(`[karo] Invalid OCR provider '${rawProvider}'. Allowed: ${allowedProviders.join(', ')}`);
      process.exitCode = 1;
      return;
    }
    const result = await rt.ingestOcrDocument({
      filePath: argv[2],
      provider: rawProvider as OcrProviderMode,
      localEndpointUrl: getFlag(argv, '--endpoint'),
      modelSlug: getFlag(argv, '--model'),
      cloudOptIn: argv.includes('--cloud-opt-in'),
    });
    console.log(JSON.stringify(result, null, 2));
    if (!result.ok) process.exitCode = result.error?.includes('blocked fail-closed') ? 2 : 1;
    return;
  }

  if (cmd === 'worktree') {
    const sub = argv[1];
    const slug = argv[2];
    if (!slug) {
      printUsage();
      process.exitCode = 1;
      return;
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
      console.error('Usage: karo verify <finding-id> [--mode baseline|replay] [--worktree <slug>] [--access-mode read-only|workspace|full] [--confirm] [--json] [--repo <dir>]');
      process.exitCode = 1;
      return;
    }
    const mode = (getFlag(argv, '--mode') === 'baseline' ? 'baseline' : 'replay') as 'baseline' | 'replay';
    const worktreeSlug = getFlag(argv, '--worktree');
    const confirm = argv.includes('--confirm');
    const jsonOut = argv.includes('--json');
    const rawAccess = getFlag(argv, '--access-mode');
    const accessMode = (
      rawAccess === 'read-only' || rawAccess === 'workspace' || rawAccess === 'full'
        ? rawAccess
        : confirm
          ? 'workspace'
          : 'read-only'
    ) as 'read-only' | 'workspace' | 'full';

    if (!confirm) {
      const msg = `Refusing non-interactive verification without --confirm. Re-run: karo verify ${findingId} --mode ${mode} --confirm`;
      if (jsonOut) console.log(JSON.stringify({ ok: false, blocked: true, error: msg }));
      else console.error(msg);
      process.exitCode = 2;
      return;
    }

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
      if (jsonOut) {
        console.log(JSON.stringify(outcome, null, 2));
      } else if (outcome.ok) {
        console.log(`[verified] ${outcome.finding.id} status=${outcome.finding.verificationStatus} (${outcome.record?.summary ?? ''})`);
      } else {
        console.error(`[${outcome.blocked ? 'blocked' : 'failed'}] ${outcome.error ?? outcome.record?.summary ?? 'Verification failed'}`);
        if (outcome.nextCommand) console.error(`Next: ${outcome.nextCommand}`);
      }
      process.exitCode = outcome.ok ? 0 : outcome.blocked || outcome.finding.verificationStatus === 'regression' ? 2 : 1;
    } finally {
      gate.setResponder(undefined);
    }
    return;
  }

  printUsage();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error('[karo] error:', err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
