import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { AuditLedger } from '@core/audit/auditLedger';
import { validateNavigationHop } from '@core/browser/navigationGuard';
import type { WorktreeManager } from '@core/git/worktreeManager';
import type { ApprovalGate } from '@core/policy/approvalGate';
import type { ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets } from '@core/security/sanitizer';
import type {
  AccessMode,
  FindingItem,
  PocSpec,
  VerificationResultRecord,
  VerificationStatus,
} from '@shared/schemas';

export interface VerifyFindingInput {
  finding: FindingItem;
  mode: 'baseline' | 'replay';
  accessMode: AccessMode;
  worktreeSlug?: string;
  actor: string;
  signal?: AbortSignal;
}

export interface VerifyFindingOutcome {
  ok: boolean;
  blocked: boolean;
  finding: FindingItem;
  record?: VerificationResultRecord;
  error?: string;
  nextCommand?: string;
}

export interface VerifyRunnerDeps {
  engine: ScopeEngine;
  ledger: AuditLedger;
  worktrees: WorktreeManager;
  approvalGate: ApprovalGate;
}

const HTTP_TIMEOUT_MS = 15_000;
const CMD_TIMEOUT_MS = 30_000;
const MAX_CAPTURE_BYTES = 256 * 1024;

function matchesHttpExpectation(
  res: { status: number; headers: Record<string, string | string[] | undefined>; body: string },
  expect: Extract<PocSpec, { kind: 'http_poc' }>['expectPatched']
): { matched: boolean; detail: string } {
  if (expect.status !== undefined) {
    const allowed = Array.isArray(expect.status) ? expect.status : [expect.status];
    if (!allowed.includes(res.status)) {
      return { matched: false, detail: `Expected status ${allowed.join('|')}, got ${res.status}` };
    }
  }
  if (expect.bodyIncludes && !res.body.includes(expect.bodyIncludes)) {
    return { matched: false, detail: `Response body missing '${expect.bodyIncludes}'` };
  }
  if (expect.bodyExcludes && res.body.includes(expect.bodyExcludes)) {
    return { matched: false, detail: `Response body still contains '${expect.bodyExcludes}'` };
  }
  if (expect.headerName) {
    const val = res.headers[expect.headerName.toLowerCase()];
    const joined = Array.isArray(val) ? val.join(', ') : (val ?? '');
    if (!joined) {
      return { matched: false, detail: `Missing header '${expect.headerName}'` };
    }
    if (expect.headerValueIncludes && !joined.includes(expect.headerValueIncludes)) {
      return { matched: false, detail: `Header '${expect.headerName}' missing '${expect.headerValueIncludes}'` };
    }
  }
  return { matched: true, detail: `HTTP ${res.status} matched expectation` };
}

function performPinnedHttpRequest(
  spec: Extract<PocSpec, { kind: 'http_poc' }>,
  pinnedIp: string,
  signal?: AbortSignal
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(spec.url);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;
    const family = net.isIPv6(pinnedIp) ? 6 : 4;

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: spec.method,
        headers: spec.headers,
        timeout: HTTP_TIMEOUT_MS,
        signal,
        lookup: (_hostname, _opts, cb) => {
          cb(null, pinnedIp, family);
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          if (total < MAX_CAPTURE_BYTES) {
            const slice = chunk.subarray(0, MAX_CAPTURE_BYTES - total);
            chunks.push(slice);
            total += slice.length;
          }
        });
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );

    req.on('timeout', () => req.destroy(new Error(`HTTP PoC timed out after ${HTTP_TIMEOUT_MS}ms`)));
    req.on('error', reject);
    if (spec.body && spec.method === 'POST') {
      req.write(spec.body);
    }
    req.end();
  });
}

function runWorktreeCommand(
  executable: string,
  args: string[],
  cwd: string,
  signal?: AbortSignal
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    if (!executable) {
      reject(new Error('Empty worktree command'));
      return;
    }
    execFile(
      executable,
      args,
      { cwd, shell: false, timeout: CMD_TIMEOUT_MS, maxBuffer: MAX_CAPTURE_BYTES, signal },
      (err, stdout, stderr) => {
        if (!err) {
          resolve({ exitCode: 0, stdout: String(stdout), stderr: String(stderr) });
          return;
        }
        const code = typeof (err as NodeJS.ErrnoException & { code?: number | string }).code === 'number'
          ? (err as unknown as { code: number }).code
          : 1;
        resolve({ exitCode: code, stdout: String(stdout ?? ''), stderr: String(stderr ?? err.message) });
      }
    );
  });
}

function computeNextStatus(
  current: VerificationStatus,
  mode: 'baseline' | 'replay',
  passed: boolean
): VerificationStatus {
  if (mode === 'baseline') {
    return current === 'verified' ? 'verified' : current;
  }
  return passed ? 'verified' : 'regression';
}

function applyVerificationRecord(
  finding: FindingItem,
  record: VerificationResultRecord
): FindingItem {
  const updated: FindingItem = {
    ...finding,
    verificationStatus: record.statusAfter,
    pocVerified: record.mode === 'replay' ? record.passed : finding.pocVerified,
    testStatus: record.mode === 'replay' ? (record.passed ? 'passed' : 'failed') : finding.testStatus,
    worktreeSlug: record.worktreeSlug ?? finding.worktreeSlug,
    worktreeBranch: record.worktreeSlug ? `karo/fix-${record.worktreeSlug}` : finding.worktreeBranch,
    verificationHistory: [...(finding.verificationHistory ?? []), record],
  };
  if (record.mode === 'baseline') {
    updated.baselineResult = record;
  } else {
    updated.replayResult = record;
  }
  return updated;
}

export async function executeFindingVerification(
  deps: VerifyRunnerDeps,
  input: VerifyFindingInput
): Promise<VerifyFindingOutcome> {
  const { finding, mode, accessMode, actor, signal } = input;
  const spec = finding.pocSpec;
  if (!spec) {
    return {
      ok: false,
      blocked: true,
      finding,
      error: `Finding '${finding.id}' has no structured pocSpec. Attach an http_poc or worktree_command spec before verifying.`,
      nextCommand: `karo verify ${finding.id} --confirm`,
    };
  }

  if (spec.kind === 'http_poc') {
    const hop = await validateNavigationHop(spec.url, deps.engine);
    if (!hop.allowed || !hop.resolvedIps?.length || !hop.origin) {
      deps.ledger.append({
        actor,
        action: `verify.${mode}`,
        target: spec.url,
        decision: 'block',
        reason: hop.reason,
      });
      return { ok: false, blocked: true, finding, error: hop.reason };
    }

    const approval = await deps.approvalGate.requestApproval({
      origin: hop.origin,
      actionClass: 'verify',
      riskClass: 'read',
      summary: `Run ${mode} HTTP PoC verification against ${spec.url}`,
    });
    if (!approval.approved) {
      return { ok: false, blocked: true, finding, error: approval.reason };
    }

    const resolvedIp = hop.resolvedIps[0]!;
    const res = await performPinnedHttpRequest(spec, resolvedIp, signal);
    const expectation = mode === 'baseline' ? spec.expectVulnerable : spec.expectPatched;
    const check = matchesHttpExpectation(res, expectation);
    const statusAfter = computeNextStatus(finding.verificationStatus ?? 'open', mode, check.matched);
    const record: VerificationResultRecord = {
      mode,
      kind: 'http_poc',
      passed: check.matched,
      statusAfter,
      summary: redactSecrets(check.detail),
      executedAt: new Date().toISOString(),
    };
    deps.ledger.append({
      actor,
      action: `verify.${mode}`,
      target: spec.url,
      decision: check.matched ? 'allow' : 'info',
      reason: record.summary,
    });
    return { ok: check.matched, blocked: false, finding: applyVerificationRecord(finding, record), record };
  }

  // worktree_command path
  const slug = input.worktreeSlug ?? finding.worktreeSlug ?? finding.worktreeBranch?.replace(/^karo\/fix-/, '');
  if (!slug) {
    return {
      ok: false,
      blocked: true,
      finding,
      error: `No worktree slug attached to finding '${finding.id}'.`,
      nextCommand: `karo worktree create fix-${finding.id}`,
    };
  }
  const hasDiff = deps.worktrees.hasDiffChanges(slug);
  if (mode === 'replay' && !hasDiff) {
    return {
      ok: false,
      blocked: true,
      finding,
      error: `Worktree 'karo/fix-${slug}' has no diff changes yet. Apply a patch before replay verification.`,
      nextCommand: `karo worktree diff ${slug}`,
    };
  }

  if (accessMode === 'read-only') {
    const reason = "Access mode 'read-only' blocks worktree command verification.";
    deps.ledger.append({
      actor,
      action: `verify.${mode}`,
      target: spec.command,
      decision: 'block',
      reason,
    });
    return {
      ok: false,
      blocked: true,
      finding,
      error: reason,
      nextCommand: 'Switch Access mode to workspace or pass --access-mode workspace',
    };
  }

  const cmdDecision = deps.engine.evaluateCommand(spec.command, accessMode);
  if (!cmdDecision.allowed || !cmdDecision.executable) {
    deps.ledger.append({
      actor,
      action: `verify.${mode}`,
      target: spec.command,
      decision: 'block',
      reason: cmdDecision.reason,
    });
    return {
      ok: false,
      blocked: true,
      finding,
      error: cmdDecision.reason,
    };
  }

  const approval = await deps.approvalGate.requestApproval({
    origin: `workspace://worktree/${slug}`,
    actionClass: 'verify',
    riskClass: 'submit',
    summary: `Run ${mode} worktree command '${spec.command}' in karo/fix-${slug}`,
  });
  if (!approval.approved) {
    return { ok: false, blocked: true, finding, error: approval.reason };
  }

  const worktreePath = deps.worktrees.createFixWorktree(slug).worktreePath;
  const result = await runWorktreeCommand(cmdDecision.executable, cmdDecision.args ?? [], worktreePath, signal);
  const expectedExit = mode === 'baseline' ? (spec.expectVulnerableExit ?? 1) : spec.expectPatchedExit;
  const exitOk = result.exitCode === expectedExit;
  const stdoutOk = mode === 'replay' && spec.stdoutIncludes ? result.stdout.includes(spec.stdoutIncludes) : true;
  const passed = exitOk && stdoutOk;
  const diffText = hasDiff ? deps.worktrees.getDiff(slug) : '';
  const diffSha256 = diffText ? crypto.createHash('sha256').update(diffText).digest('hex') : undefined;
  const baseStatus = hasDiff && (finding.verificationStatus ?? 'open') === 'open' ? 'patched' : (finding.verificationStatus ?? 'open');
  const statusAfter = computeNextStatus(baseStatus, mode, passed);
  const record: VerificationResultRecord = {
    mode,
    kind: 'worktree_command',
    passed,
    statusAfter,
    summary: redactSecrets(`exit=${result.exitCode} (expected ${expectedExit})`),
    worktreeSlug: slug,
    diffSha256,
    executedAt: new Date().toISOString(),
  };
  deps.ledger.append({
    actor,
    action: `verify.${mode}`,
    target: `karo/fix-${slug}`,
    decision: passed ? 'allow' : 'info',
    reason: record.summary,
  });
  return { ok: passed, blocked: false, finding: applyVerificationRecord(finding, record), record };
}
