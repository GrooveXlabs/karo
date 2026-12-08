import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { AuditLedger } from '@core/audit/auditLedger';
import { validateNavigationHop, type DnsLookupFn } from '@core/browser/navigationGuard';
import { KARO_BUDGETS, createBudgetController, throwIfAborted, withBoundedRetry } from '@core/execution/budgets';
import { KaroError } from '@errors/codes';
import type { WorktreeManager } from '@core/git/worktreeManager';
import type { ApprovalGate } from '@core/policy/approvalGate';
import type { ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets } from '@core/security/sanitizer';
import type {
  AccessMode,
  AssertionMatcher,
  AssertionRecord,
  AssertionSpec,
  AssertionSuiteResult,
  FindingItem,
  VerificationStatus,
} from '@shared/schemas';

const ASSERTION_ID_HEX_LEN = 16;
const DEFAULT_EXPLOIT_REPEATS = 5;
const SINGLE_RUN_REPEATS = 1;
const HTTP_TIMEOUT_MS = 15_000;
const CMD_TIMEOUT_MS = 30_000;
const MAX_CAPTURE_BYTES = 256 * 1024;
const IPV6_FAMILY = 6;
const IPV4_FAMILY = 4;
const HTTPS_DEFAULT_PORT = 443;
const HTTP_DEFAULT_PORT = 80;
const SERVER_ERROR_THRESHOLD = 500;
const NOT_FOUND_STATUS = 404;

export interface AssertionEngineDeps {
  engine: ScopeEngine;
  ledger: AuditLedger;
  worktrees: WorktreeManager;
  approvalGate: ApprovalGate;
}

export interface RunAssertionInput {
  finding: FindingItem;
  assertion: AssertionSpec;
  accessMode: AccessMode;
  actor: string;
  signal?: AbortSignal;
  dnsLookup?: DnsLookupFn;
}

export interface RunAssertionOutcome {
  record: AssertionRecord;
  passed: boolean;
  unproven?: boolean;
}

interface HttpProbeResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

function sha256(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function makeAssertionId(findingId: string, assertion: AssertionSpec): string {
  const base = `${findingId}|${assertion.kind}|${assertion.method ?? ''}|${assertion.url ?? ''}|${assertion.baselineUrl ?? ''}|${assertion.command ?? ''}`;
  return sha256(base).slice(0, ASSERTION_ID_HEX_LEN);
}

function buildFailedRecord(
  findingId: string,
  assertion: AssertionSpec,
  repeatsPlanned: number,
  summary: string,
  error: string,
  inconclusive = true
): RunAssertionOutcome {
  return {
    record: {
      assertionId: makeAssertionId(findingId, assertion),
      kind: assertion.kind,
      required: assertion.required,
      passed: false,
      inconclusive,
      skipped: false,
      repeatsPlanned,
      repeatsCompleted: 0,
      repeatsPassed: 0,
      deterministic: !inconclusive,
      durationMs: 0,
      summary: redactSecrets(summary),
      error: redactSecrets(error),
      executedAt: new Date().toISOString(),
    },
    passed: false,
    unproven: inconclusive,
  };
}

function isEmptyDeletedRouteResponse(
  res: HttpProbeResponse,
  matcher: AssertionMatcher,
  kind: AssertionSpec['kind']
): boolean {
  if (kind !== 'exploit_fails') {
    return false;
  }
  const hasContentConstraint = Boolean(matcher.bodyIncludes || matcher.headerName);
  return res.status === NOT_FOUND_STATUS && res.body.trim().length === 0 && !hasContentConstraint;
}

function isUnexpectedServerError(
  res: HttpProbeResponse,
  matcher: AssertionMatcher,
  kind: AssertionSpec['kind']
): boolean {
  if (kind !== 'exploit_fails' || res.status < SERVER_ERROR_THRESHOLD || matcher.status === undefined) {
    return kind === 'exploit_fails' && res.status >= SERVER_ERROR_THRESHOLD;
  }
  const allowedStatuses = Array.isArray(matcher.status) ? matcher.status : [matcher.status];
  return !allowedStatuses.includes(res.status);
}

export function matchesHttpExpectation(
  res: HttpProbeResponse,
  matcher: AssertionMatcher,
  kind: AssertionSpec['kind'] = 'targeted_suite'
): { matched: boolean; detail: string; unproven?: boolean } {
  if (isUnexpectedServerError(res, matcher, kind)) {
    return {
      matched: false,
      unproven: true,
      detail: `Unexpected HTTP ${res.status} server error; cannot prove fix without expected failure contract.`,
    };
  }
  if (isEmptyDeletedRouteResponse(res, matcher, kind)) {
    return {
      matched: false,
      unproven: true,
      detail: 'Empty HTTP 404 without body or header matcher looks like route deletion (unproven).',
    };
  }
  if (matcher.status !== undefined) {
    const allowed = Array.isArray(matcher.status) ? matcher.status : [matcher.status];
    if (!allowed.includes(res.status)) {
      return { matched: false, detail: `Expected status ${allowed.join('|')}, got ${res.status}` };
    }
  }
  if (matcher.bodyIncludes && !res.body.includes(matcher.bodyIncludes)) {
    return { matched: false, detail: `Response body missing '${matcher.bodyIncludes}'` };
  }
  if (matcher.bodyExcludes && res.body.includes(matcher.bodyExcludes)) {
    return { matched: false, detail: `Response body still contains '${matcher.bodyExcludes}'` };
  }
  if (matcher.headerName) {
    return checkExpectedHeader(res, matcher);
  }
  return { matched: true, detail: `HTTP ${res.status} matched assertion` };
}

function checkExpectedHeader(
  res: HttpProbeResponse,
  matcher: AssertionMatcher
): { matched: boolean; detail: string } {
  const headerKey = matcher.headerName ?? '';
  const raw = res.headers[headerKey.toLowerCase()];
  const joined = Array.isArray(raw) ? raw.join(', ') : (raw ?? '');
  if (!joined) {
    return { matched: false, detail: `Missing header '${headerKey}'` };
  }
  if (matcher.headerValueIncludes && !joined.includes(matcher.headerValueIncludes)) {
    return { matched: false, detail: `Header '${headerKey}' missing '${matcher.headerValueIncludes}'` };
  }
  return { matched: true, detail: `HTTP ${res.status} matched header '${headerKey}'` };
}

function matchesCommandExpectation(
  result: { exitCode: number; stdout: string; stderr: string },
  matcher: AssertionMatcher
): { matched: boolean; detail: string } {
  if (matcher.exitCode !== undefined && result.exitCode !== matcher.exitCode) {
    return { matched: false, detail: `Expected exit code ${matcher.exitCode}, got ${result.exitCode}` };
  }
  if (matcher.stdoutIncludes && !result.stdout.includes(matcher.stdoutIncludes)) {
    return { matched: false, detail: `stdout missing '${matcher.stdoutIncludes}'` };
  }
  if (matcher.stderrExcludes && result.stderr.includes(matcher.stderrExcludes)) {
    return { matched: false, detail: `stderr still contains '${matcher.stderrExcludes}'` };
  }
  return { matched: true, detail: `Command exit=${result.exitCode} matched assertion` };
}

function performPinnedHttpRequest(
  spec: { method: string; url: string; headers?: Record<string, string>; body?: string },
  pinnedIp: string,
  signal?: AbortSignal
): Promise<HttpProbeResponse> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(spec.url);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;
    const family = net.isIPv6(pinnedIp) ? IPV6_FAMILY : IPV4_FAMILY;

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? HTTPS_DEFAULT_PORT : HTTP_DEFAULT_PORT),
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

    req.on('timeout', () => req.destroy(new Error(`HTTP assertion timed out after ${HTTP_TIMEOUT_MS}ms`)));
    req.on('error', reject);
    if (spec.body && spec.method !== 'GET' && spec.method !== 'HEAD') {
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
        const rawCode = (err as NodeJS.ErrnoException & { code?: number | string }).code;
        const code = typeof rawCode === 'number' ? rawCode : 1;
        resolve({ exitCode: code, stdout: String(stdout ?? ''), stderr: String(stderr ?? err.message) });
      }
    );
  });
}

function resolveDefaultRepeats(assertion: AssertionSpec): number {
  if (assertion.repeats !== undefined) {
    return assertion.repeats;
  }
  return assertion.kind === 'exploit_fails' ? DEFAULT_EXPLOIT_REPEATS : SINGLE_RUN_REPEATS;
}

async function runHttpRepeats(
  deps: AssertionEngineDeps,
  opts: {
    finding: FindingItem;
    assertion: AssertionSpec;
    method: string;
    url: string;
    actor: string;
    repeats: number;
    timeoutMs: number;
    signal?: AbortSignal;
    budgetSignal: AbortSignal;
    dnsLookup?: DnsLookupFn;
  }
): Promise<RunAssertionOutcome> {
  const { finding, assertion, method, url, actor, repeats, timeoutMs, signal, budgetSignal, dnsLookup } = opts;
  const hop = await validateNavigationHop(url, deps.engine, dnsLookup);
  if (!hop.allowed || !hop.resolvedIps?.length || !hop.origin) {
    deps.ledger.append({
      actor,
      action: `assertion.${assertion.kind}`,
      target: url,
      decision: 'block',
      reason: hop.reason,
    });
    return buildFailedRecord(finding.id, assertion, repeats, hop.reason, hop.reason, true);
  }

  const approval = await deps.approvalGate.requestApproval({
    origin: hop.origin,
    actionClass: 'verify',
    riskClass: 'read',
    summary: `Run ${assertion.kind} HTTP assertion against ${url}`,
  });
  if (!approval.approved) {
    return buildFailedRecord(finding.id, assertion, repeats, approval.reason, approval.reason, true);
  }

  const resolvedIp = hop.resolvedIps[0]!;
  let repeatsCompleted = 0;
  let repeatsPassed = 0;
  let sawUnproven = false;
  let lastDetail = '';
  let lastError: string | undefined;
  const startTime = Date.now();

  for (let i = 0; i < repeats; i += 1) {
    throwIfAborted(signal, 'assertion');
    throwIfAborted(budgetSignal, 'assertion');
    const iterationBudget = createBudgetController({ timeoutMs, parentSignal: budgetSignal });
    try {
      const res = await withBoundedRetry(
        async () =>
          performPinnedHttpRequest(
            { method, url, headers: assertion.headers, body: assertion.body },
            resolvedIp,
            iterationBudget.signal
          ),
        { maxRetries: KARO_BUDGETS.DEFAULT_MAX_RETRIES, signal: iterationBudget.signal }
      );
      const check = matchesHttpExpectation(res, assertion.matcher, assertion.kind);
      lastDetail = check.detail;
      if (check.unproven) {
        sawUnproven = true;
      }
      if (check.matched) {
        repeatsPassed += 1;
      }
      repeatsCompleted += 1;
    } catch (err) {
      repeatsCompleted += 1;
      lastError = err instanceof Error ? err.message : String(err);
      sawUnproven = true;
    } finally {
      iterationBudget.dispose();
    }
  }

  const allMatched = repeatsPassed === repeats && repeatsCompleted === repeats;
  const deterministic = (allMatched || repeatsPassed === 0) && repeatsCompleted === repeats;
  const mixedFlaky = !allMatched && repeatsPassed > 0 && repeatsPassed < repeats;
  const inconclusive = !allMatched && (mixedFlaky || sawUnproven);

  return {
    record: {
      assertionId: makeAssertionId(finding.id, assertion),
      kind: assertion.kind,
      required: assertion.required,
      passed: allMatched,
      inconclusive,
      skipped: false,
      repeatsPlanned: repeats,
      repeatsCompleted,
      repeatsPassed,
      deterministic: !inconclusive && deterministic,
      durationMs: Date.now() - startTime,
      summary: redactSecrets(lastDetail || (lastError ?? 'No successful assertion runs')),
      error: allMatched ? undefined : redactSecrets(lastError ?? lastDetail),
      executedAt: new Date().toISOString(),
    },
    passed: allMatched,
    unproven: inconclusive,
  };
}

async function runCommandInDirectory(
  deps: AssertionEngineDeps,
  opts: {
    finding: FindingItem;
    assertion: AssertionSpec;
    command: string;
    cwd: string;
    accessMode: AccessMode;
    repeats: number;
    timeoutMs: number;
    signal?: AbortSignal;
    budgetSignal: AbortSignal;
  }
): Promise<RunAssertionOutcome> {
  const { finding, assertion, command, cwd, accessMode, repeats, timeoutMs, signal, budgetSignal } = opts;
  const cmdDecision = deps.engine.evaluateCommand(command, accessMode);
  if (!cmdDecision.allowed || !cmdDecision.executable) {
    return buildFailedRecord(finding.id, assertion, repeats, cmdDecision.reason, cmdDecision.reason, true);
  }

  const approval = await deps.approvalGate.requestApproval({
    origin: `workspace://assertion/${assertion.kind}`,
    actionClass: 'verify',
    riskClass: 'submit',
    summary: `Run ${assertion.kind} command assertion: ${command}`,
  });
  if (!approval.approved) {
    return buildFailedRecord(finding.id, assertion, repeats, approval.reason, approval.reason, true);
  }

  const executable = cmdDecision.executable;
  const cmdArgs = cmdDecision.args ?? [];
  let repeatsCompleted = 0;
  let repeatsPassed = 0;
  let lastDetail = '';
  let lastError: string | undefined;
  const startTime = Date.now();

  for (let i = 0; i < repeats; i += 1) {
    throwIfAborted(signal, 'assertion');
    throwIfAborted(budgetSignal, 'assertion');
    const iterationBudget = createBudgetController({ timeoutMs, parentSignal: budgetSignal });
    try {
      const result = await withBoundedRetry(
        async () => runWorktreeCommand(executable, cmdArgs, cwd, iterationBudget.signal),
        { maxRetries: KARO_BUDGETS.DEFAULT_MAX_RETRIES, signal: iterationBudget.signal }
      );
      const check = matchesCommandExpectation(result, assertion.matcher);
      lastDetail = check.detail;
      if (check.matched) {
        repeatsPassed += 1;
      }
      repeatsCompleted += 1;
    } catch (err) {
      repeatsCompleted += 1;
      lastError = err instanceof Error ? err.message : String(err);
    } finally {
      iterationBudget.dispose();
    }
  }

  const allMatched = repeatsPassed === repeats && repeatsCompleted === repeats;
  const mixedFlaky = !allMatched && repeatsPassed > 0 && repeatsPassed < repeats;
  const deterministic = (allMatched || repeatsPassed === 0) && repeatsCompleted === repeats;

  return {
    record: {
      assertionId: makeAssertionId(finding.id, assertion),
      kind: assertion.kind,
      required: assertion.required,
      passed: allMatched,
      inconclusive: mixedFlaky,
      skipped: false,
      repeatsPlanned: repeats,
      repeatsCompleted,
      repeatsPassed,
      deterministic: !mixedFlaky && deterministic,
      durationMs: Date.now() - startTime,
      summary: redactSecrets(lastDetail || (lastError ?? 'No successful command runs')),
      error: allMatched ? undefined : redactSecrets(lastError ?? lastDetail),
      executedAt: new Date().toISOString(),
    },
    passed: allMatched,
    unproven: mixedFlaky,
  };
}

function resolveWorktreeCwd(deps: AssertionEngineDeps, finding: FindingItem): string {
  const slug = finding.worktreeSlug ?? finding.worktreeBranch?.replace(/^karo\/fix-/, '');
  if (!slug) {
    return deps.worktrees.getRepoRoot();
  }
  return deps.worktrees.getWorktreePath(slug) ?? deps.worktrees.createFixWorktree(slug).worktreePath;
}

async function runHttpAssertion(
  deps: AssertionEngineDeps,
  input: RunAssertionInput,
  assertion: AssertionSpec,
  budgetSignal: AbortSignal
): Promise<RunAssertionOutcome> {
  const method = assertion.method;
  const url = assertion.url;
  const repeats = resolveDefaultRepeats(assertion);
  if (!method || !url) {
    return buildFailedRecord(input.finding.id, assertion, repeats, 'Missing method or URL for HTTP assertion', 'Missing method or URL', true);
  }
  return runHttpRepeats(deps, {
    finding: input.finding,
    assertion,
    method,
    url,
    actor: input.actor,
    repeats,
    timeoutMs: assertion.timeoutMs ?? KARO_BUDGETS.ASSERTION_TIMEOUT_MS,
    signal: input.signal,
    budgetSignal,
    dnsLookup: input.dnsLookup,
  });
}

async function runCommandAssertion(
  deps: AssertionEngineDeps,
  input: RunAssertionInput,
  assertion: AssertionSpec,
  budgetSignal: AbortSignal
): Promise<RunAssertionOutcome> {
  const command = assertion.command;
  const repeats = resolveDefaultRepeats(assertion);
  if (!command) {
    return buildFailedRecord(input.finding.id, assertion, repeats, 'Missing command for command assertion', 'Missing command', true);
  }
  if (input.accessMode === 'read-only') {
    return buildFailedRecord(
      input.finding.id,
      assertion,
      repeats,
      "Access mode 'read-only' blocks worktree command assertions.",
      'Blocked in read-only mode',
      true
    );
  }
  const cwd = resolveWorktreeCwd(deps, input.finding);
  return runCommandInDirectory(deps, {
    finding: input.finding,
    assertion,
    command,
    cwd,
    accessMode: input.accessMode,
    repeats,
    timeoutMs: assertion.timeoutMs ?? KARO_BUDGETS.ASSERTION_TIMEOUT_MS,
    signal: input.signal,
    budgetSignal,
  });
}

async function runNegativeControlAssertion(
  deps: AssertionEngineDeps,
  input: RunAssertionInput,
  assertion: AssertionSpec,
  budgetSignal: AbortSignal
): Promise<RunAssertionOutcome> {
  const targetUrl = assertion.url ?? assertion.baselineUrl;
  const method = assertion.method ?? 'GET';
  if (targetUrl) {
    return runHttpRepeats(deps, {
      finding: input.finding,
      assertion: { ...assertion, method, url: targetUrl },
      method,
      url: targetUrl,
      actor: input.actor,
      repeats: assertion.repeats ?? SINGLE_RUN_REPEATS,
      timeoutMs: assertion.timeoutMs ?? KARO_BUDGETS.ASSERTION_TIMEOUT_MS,
      signal: input.signal,
      budgetSignal,
      dnsLookup: input.dnsLookup,
    });
  }
  if (assertion.command) {
    return runCommandAssertion(deps, input, assertion, budgetSignal);
  }
  return buildFailedRecord(
    input.finding.id,
    assertion,
    SINGLE_RUN_REPEATS,
    'Negative control requires url, baselineUrl, or command to prove feature behavior remains intact.',
    'Missing negative_control target',
    true
  );
}

async function runRevertConfirmAssertion(
  deps: AssertionEngineDeps,
  input: RunAssertionInput,
  assertion: AssertionSpec,
  budgetSignal: AbortSignal
): Promise<RunAssertionOutcome> {
  const baselineUrl = assertion.baselineUrl ?? assertion.url;
  const method = assertion.method ?? 'GET';
  if (baselineUrl) {
    return runHttpRepeats(deps, {
      finding: input.finding,
      assertion: { ...assertion, method, url: baselineUrl },
      method,
      url: baselineUrl,
      actor: input.actor,
      repeats: assertion.repeats ?? SINGLE_RUN_REPEATS,
      timeoutMs: assertion.timeoutMs ?? KARO_BUDGETS.ASSERTION_TIMEOUT_MS,
      signal: input.signal,
      budgetSignal,
      dnsLookup: input.dnsLookup,
    });
  }
  const command = assertion.command;
  if (!command) {
    return buildFailedRecord(
      input.finding.id,
      assertion,
      SINGLE_RUN_REPEATS,
      'Revert confirmation requires baselineUrl (unpatched HTTP target) or command to verify unpatched failure.',
      'Missing revert_confirm target',
      true
    );
  }
  if (input.accessMode === 'read-only') {
    return buildFailedRecord(
      input.finding.id,
      assertion,
      SINGLE_RUN_REPEATS,
      "Access mode 'read-only' blocks revert_confirm detached worktree execution.",
      'Blocked in read-only mode',
      true
    );
  }
  return deps.worktrees.withDetachedHeadWorktree((baselineDir) =>
    runCommandInDirectory(deps, {
      finding: input.finding,
      assertion,
      command,
      cwd: baselineDir,
      accessMode: input.accessMode,
      repeats: assertion.repeats ?? SINGLE_RUN_REPEATS,
      timeoutMs: assertion.timeoutMs ?? KARO_BUDGETS.ASSERTION_TIMEOUT_MS,
      signal: input.signal,
      budgetSignal,
    })
  );
}

async function runCoverageDeltaAssertion(
  deps: AssertionEngineDeps,
  input: RunAssertionInput,
  assertion: AssertionSpec,
  budgetSignal: AbortSignal
): Promise<RunAssertionOutcome> {
  const basePct = assertion.baselineCoveragePct;
  const currPct = assertion.currentCoveragePct;
  if (basePct !== undefined && currPct !== undefined) {
    const delta = Number((currPct - basePct).toFixed(2));
    const minRequired = assertion.matcher.coverageDeltaMin ?? 0;
    const passed = delta >= minRequired;
    const detail = `Coverage delta ${delta}% (${basePct}% -> ${currPct}%, min required ${minRequired}%)`;
    return {
      record: {
        assertionId: makeAssertionId(input.finding.id, assertion),
        kind: assertion.kind,
        required: assertion.required,
        passed,
        inconclusive: false,
        skipped: false,
        repeatsPlanned: SINGLE_RUN_REPEATS,
        repeatsCompleted: SINGLE_RUN_REPEATS,
        repeatsPassed: passed ? SINGLE_RUN_REPEATS : 0,
        deterministic: true,
        durationMs: 0,
        summary: detail,
        error: passed ? undefined : detail,
        executedAt: new Date().toISOString(),
      },
      passed,
      unproven: false,
    };
  }
  return runCommandAssertion(deps, input, assertion, budgetSignal);
}

async function dispatchSingleAssertion(
  deps: AssertionEngineDeps,
  input: RunAssertionInput,
  assertion: AssertionSpec,
  budgetSignal: AbortSignal
): Promise<RunAssertionOutcome> {
  switch (assertion.kind) {
    case 'exploit_fails':
    case 'targeted_suite':
      if (assertion.method && assertion.url) {
        return runHttpAssertion(deps, input, assertion, budgetSignal);
      }
      if (assertion.command) {
        return runCommandAssertion(deps, input, assertion, budgetSignal);
      }
      return buildFailedRecord(input.finding.id, assertion, SINGLE_RUN_REPEATS, 'Missing HTTP or command spec', 'Missing assertion spec', true);

    case 'build':
    case 'typecheck':
      return runCommandAssertion(deps, input, assertion, budgetSignal);

    case 'coverage_delta':
      return runCoverageDeltaAssertion(deps, input, assertion, budgetSignal);

    case 'negative_control':
      return runNegativeControlAssertion(deps, input, assertion, budgetSignal);

    case 'revert_confirm':
      return runRevertConfirmAssertion(deps, input, assertion, budgetSignal);

    default:
      throw new KaroError({
        code: 'KARO_INTERNAL_ASSERTION_KIND',
        errorClass: 'internal',
        what: `Unsupported assertion kind '${String(assertion.kind)}'.`,
        why: 'Assertion kind is not registered in assertionEngine dispatch.',
        fix: 'Use a valid AssertionKind value from @shared/schemas.',
      });
  }
}

function determineSuiteVerdict(
  outcomes: Array<{ assertion: AssertionSpec; outcome: RunAssertionOutcome }>,
  bypassSurvives: boolean
): VerificationStatus {
  const required = outcomes.filter((item) => item.assertion.required);
  const regressionKinds = new Set<AssertionSpec['kind']>([
    'targeted_suite',
    'build',
    'typecheck',
    'coverage_delta',
    'negative_control',
    'revert_confirm',
  ]);

  const anyRegression = required.some(
    (item) => !item.outcome.passed && !item.outcome.unproven && regressionKinds.has(item.assertion.kind)
  );
  if (anyRegression) {
    return 'regression';
  }

  const anyExploitStillAlive = required.some(
    (item) => item.assertion.kind === 'exploit_fails' && !item.outcome.passed && !item.outcome.unproven
  );
  if (anyExploitStillAlive) {
    return 'regression';
  }

  const allRequiredPassed = required.length > 0 && required.every((item) => item.outcome.passed);
  if (!allRequiredPassed) {
    return 'inconclusive';
  }

  const hasDeterministic = outcomes.some((item) => item.outcome.record.deterministic);
  const negativeControlPassed = outcomes.some(
    (item) => item.assertion.kind === 'negative_control' && item.outcome.passed
  );
  if (!hasDeterministic || !negativeControlPassed) {
    return 'inconclusive';
  }

  return bypassSurvives ? 'partial' : 'verified';
}

export async function runAssertionSuite(
  deps: AssertionEngineDeps,
  input: {
    finding: FindingItem;
    assertions: AssertionSpec[];
    accessMode: AccessMode;
    actor: string;
    signal?: AbortSignal;
    dnsLookup?: DnsLookupFn;
    bypassSurvives?: boolean;
  }
): Promise<AssertionSuiteResult> {
  const { finding, assertions, accessMode, actor, signal, dnsLookup, bypassSurvives } = input;
  const budget = createBudgetController({
    timeoutMs: KARO_BUDGETS.VERIFY_ALL_TIMEOUT_MS,
    parentSignal: signal,
  });
  const startTime = Date.now();
  const records: AssertionRecord[] = [];
  const collected: Array<{ assertion: AssertionSpec; outcome: RunAssertionOutcome }> = [];

  try {
    for (const assertion of assertions) {
      throwIfAborted(signal, 'assertion suite');
      throwIfAborted(budget.signal, 'assertion suite');
      const outcome = await dispatchSingleAssertion(
        deps,
        { finding, assertion, accessMode, actor, signal, dnsLookup },
        assertion,
        budget.signal
      );
      records.push(outcome.record);
      collected.push({ assertion, outcome });
      deps.ledger.append({
        actor,
        action: `assertion.${assertion.kind}`,
        target: finding.id,
        decision: outcome.passed ? 'allow' : 'info',
        reason: outcome.record.summary,
      });
    }
  } finally {
    budget.dispose();
  }

  const statusAfter = determineSuiteVerdict(collected, Boolean(bypassSurvives));
  const statusBefore = finding.verificationStatus ?? 'open';
  const passed = statusAfter === 'verified';
  const requiredCount = records.filter((r) => r.required).length;
  const deterministicCount = records.filter((r) => r.deterministic).length;
  const failedCount = records.filter((r) => !r.passed).length;

  const summary = passed
    ? `All ${records.length} assertions passed (${requiredCount} required, ${deterministicCount} deterministic)`
    : `Verification ${statusAfter}: ${failedCount}/${records.length} assertions failed or remained inconclusive`;

  return {
    findingId: finding.id,
    statusBefore,
    statusAfter,
    passed,
    records,
    totalDurationMs: Date.now() - startTime,
    summary,
    executedAt: new Date().toISOString(),
  };
}
