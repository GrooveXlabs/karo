import path from 'node:path';
import { KARO_MODELS } from '@shared/ipc';
import type { AccessMode, EffortLevel } from '@shared/schemas';
import { KaroRuntime, loadOrCreateScope } from '@core/karoRuntime';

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

function printUsage(): void {
  console.log(`karo — Autonomous AppSec & Patch Verification CLI (v0.1.0)

Usage:
  karo init [--repo <dir>] [--target <hostOrCidr>]... [--deny <hostOrCidr>]... [--allow-private]
  karo scope show [--repo <dir>]
  karo scope check <urlOrTarget> [--repo <dir>]
  karo headers <url> [--repo <dir>]
  karo ledger verify [--repo <dir>]
  karo findings [--repo <dir>]
  karo worktree create <slug> [--repo <dir>]
  karo worktree diff <slug> [--repo <dir>]
  karo worktree discard <slug> [--repo <dir>]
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

  printUsage();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error('[karo] error:', err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
