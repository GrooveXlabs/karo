import { EXIT_CODES, type KaroExitCode } from '@errors/codes';
import type {
  BypassSweepReport,
  FindingItem,
  SecretValidationReport,
} from '@shared/schemas';
import type { ChangedScanResult } from '@core/impact/changedScanner';

export interface GatePolicyInput {
  findings: FindingItem[];
  failOn?: ReadonlyArray<FindingItem['severity']>;
  requireVerified?: boolean;
  maxBypassSurviving?: number;
  maxLiveSecrets?: number;
  bypassReports?: BypassSweepReport[];
  secretReports?: SecretValidationReport[];
  changedScan?: ChangedScanResult;
  strictCoverageGap?: boolean;
  scopeViolationsCount?: number;
  cancelled?: boolean;
}

export interface GateEvaluationResult {
  passed: boolean;
  exitCode: KaroExitCode;
  statusLabel: 'clean' | 'over_threshold' | 'regression' | 'scope_violation' | 'cancelled';
  reason: string;
  reasons: string[];
  counts: {
    totalFindings: number;
    openOrPartialMatching: number;
    regressionFindings: number;
    bypassSurviving: number;
    liveSecrets: number;
    scopeViolations: number;
  };
}

const DEFAULT_FAIL_ON: readonly FindingItem['severity'][] = ['CRIT', 'HIGH'];

export function evaluatePolicyGate(input: GatePolicyInput): GateEvaluationResult {
  const failOnSet = new Set(input.failOn ?? DEFAULT_FAIL_ON);
  const scopeViolations = input.scopeViolationsCount ?? 0;
  const maxBypassSurviving = input.maxBypassSurviving ?? 0;
  const maxLiveSecrets = input.maxLiveSecrets ?? 0;

  const regressionFindings = input.findings.filter((f) => f.verificationStatus === 'regression').length;
  const bypassSurviving = (input.bypassReports ?? []).reduce((acc, rep) => acc + rep.survivesCount, 0);
  const liveSecrets = (input.secretReports ?? []).reduce((acc, rep) => acc + rep.liveCount, 0);

  const openOrPartialMatching = input.findings.filter((f) => {
    const matchesSeverity = failOnSet.has(f.severity);
    const unresolved = f.verificationStatus !== 'verified';
    return matchesSeverity && unresolved;
  }).length;

  const counts = {
    totalFindings: input.findings.length,
    openOrPartialMatching,
    regressionFindings,
    bypassSurviving,
    liveSecrets,
    scopeViolations,
  };

  if (input.cancelled) {
    return {
      passed: false,
      exitCode: EXIT_CODES.CANCELLED,
      statusLabel: 'cancelled',
      reason: 'Run was cancelled by kill switch or AbortSignal.',
      reasons: ['Run aborted before completion (exit code 5).'],
      counts,
    };
  }

  if (scopeViolations > 0) {
    return {
      passed: false,
      exitCode: EXIT_CODES.SCOPE_VIOLATION,
      statusLabel: 'scope_violation',
      reason: `${scopeViolations} out-of-scope or SSRF target violation(s) recorded.`,
      reasons: [`Blocked ${scopeViolations} target(s) outside authorized scope (exit code 4).`],
      counts,
    };
  }

  if (regressionFindings > 0 || bypassSurviving > maxBypassSurviving) {
    const reasons: string[] = [];
    if (regressionFindings > 0) {
      reasons.push(`${regressionFindings} finding(s) entered 'regression' state.`);
    }
    if (bypassSurviving > maxBypassSurviving) {
      reasons.push(`${bypassSurviving} bypass variant(s) survived patch verification (max allowed ${maxBypassSurviving}).`);
    }
    return {
      passed: false,
      exitCode: EXIT_CODES.VERIFICATION_REGRESSION,
      statusLabel: 'regression',
      reason: reasons.join(' '),
      reasons,
      counts,
    };
  }

  const thresholdReasons: string[] = [];
  if (openOrPartialMatching > 0) {
    thresholdReasons.push(`${openOrPartialMatching} unresolved finding(s) match fail-on severities [${Array.from(failOnSet).join(', ')}].`);
  }
  if (input.requireVerified) {
    const unverifiedTotal = input.findings.filter((f) => f.verificationStatus !== 'verified').length;
    if (unverifiedTotal > 0) {
      thresholdReasons.push(`${unverifiedTotal} finding(s) lack verified status while requireVerified=true.`);
    }
  }
  if (liveSecrets > maxLiveSecrets) {
    thresholdReasons.push(`${liveSecrets} live validated secret(s) detected (max allowed ${maxLiveSecrets}).`);
  }
  if (input.strictCoverageGap && input.changedScan?.coverageGap) {
    thresholdReasons.push(
      `Changed-file strict coverage gap on ${input.changedScan.uncoveredSourceFiles.length} file(s).`
    );
  }

  if (thresholdReasons.length > 0) {
    return {
      passed: false,
      exitCode: EXIT_CODES.OVER_THRESHOLD,
      statusLabel: 'over_threshold',
      reason: thresholdReasons.join(' '),
      reasons: thresholdReasons,
      counts,
    };
  }

  return {
    passed: true,
    exitCode: EXIT_CODES.CLEAN,
    statusLabel: 'clean',
    reason: 'All security policy gate checks passed cleanly.',
    reasons: [],
    counts,
  };
}
