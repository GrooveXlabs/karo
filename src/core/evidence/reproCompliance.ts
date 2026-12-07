import type { FindingItem, ScopeConfig } from '@shared/schemas';
import { ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';

export interface ComplianceTag {
  framework: 'DPDP-2023' | 'CERT-In' | 'PCI-DSS-4.0' | 'SOC2' | 'CNSA-2.0';
  control: string;
  rationale: string;
}

export interface RootCauseCluster {
  rootCauseKey: string;
  title: string;
  severity: FindingItem['severity'];
  findingIds: string[];
  targets: string[];
  verifiedCount: number;
  openCount: number;
  compliance: ComplianceTag[];
}

export interface CoverageGapItem {
  area: string;
  reason: string;
  impact: 'HIGH' | 'MED' | 'LOW';
}

export interface CoverageGapReport {
  generatedAt: string;
  testedAreas: string[];
  gaps: CoverageGapItem[];
  rootCauses: RootCauseCluster[];
}

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function psSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

export function safeReproSlug(id: string): string {
  const cleaned = id.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 48);
  return cleaned || 'finding';
}

/** Generates standalone, secret-redacted replay scripts for auditors/clients without LLM dependencies. */
export function buildFindingReproScripts(
  finding: FindingItem,
  scope: ScopeConfig
): { shPath: string; shContent: string; ps1Path: string; ps1Content: string } {
  const slug = safeReproSlug(finding.id);
  const engine = new ScopeEngine(scope);
  const redactedTarget = redactUrl(finding.target);

  let shStep = `# Verify deterministically via Karo CLI:\nkaro verify ${shellSingleQuote(finding.id)} --mode replay --confirm --json`;
  let ps1Step = `# Verify deterministically via Karo CLI:\nkaro verify ${psSingleQuote(finding.id)} --mode replay --confirm --json`;

  if (finding.pocSpec?.kind === 'http_poc') {
    const decision = engine.isTargetAllowed(finding.pocSpec.url);
    const safePocUrl = redactUrl(finding.pocSpec.url);
    if (decision.allowed) {
      const method = finding.pocSpec.method;
      shStep = [
        `TARGET_URL=${shellSingleQuote(safePocUrl)}`,
        `curl -fsS -i -X ${method} "$TARGET_URL"`,
        `# Compare output with Karo baseline/replay criteria via:`,
        `karo verify ${shellSingleQuote(finding.id)} --mode replay --confirm --json`,
      ].join('\n');
      ps1Step = [
        `$targetUrl = ${psSingleQuote(safePocUrl)}`,
        `Invoke-WebRequest -UseBasicParsing -Method ${method} -Uri $targetUrl | Select-Object StatusCode, Headers`,
        `karo verify ${psSingleQuote(finding.id)} --mode replay --confirm --json`,
      ].join('\n');
    } else {
      shStep = `# REFUSED: PoC target blocked by ScopeEngine (${decision.reason})`;
      ps1Step = `# REFUSED: PoC target blocked by ScopeEngine (${decision.reason})`;
    }
  } else {
    shStep = [
      `# Target: ${redactSecrets(redactedTarget).replace(/[\r\n]+/g, ' ')}`,
      `# Verification status: ${finding.verificationStatus ?? 'open'}`,
      shStep,
    ].join('\n');
  }

  const headerLines = [
    `# Karo Finding Reproduction Script (${slug})`,
    `# Title: ${redactSecrets(finding.title).replace(/[\r\n]+/g, ' ')}`,
    `# Severity: ${finding.severity} | Status: ${finding.verificationStatus ?? 'open'}`,
  ];

  const shContent = ['#!/usr/bin/env bash', 'set -euo pipefail', ...headerLines, shStep, ''].join('\n');
  const ps1Content = ['$ErrorActionPreference = "Stop"', ...headerLines, ps1Step, ''].join('\n');

  return {
    shPath: `repro/${slug}.sh`,
    shContent,
    ps1Path: `repro/${slug}.ps1`,
    ps1Content,
  };
}

/** Deterministic regulatory mapping for Indian BFSI/enterprise & global compliance deliverables. */
export function mapFindingCompliance(finding: FindingItem): ComplianceTag[] {
  const hay = `${finding.title} ${finding.description ?? ''} ${finding.target}`.toLowerCase();
  const tags: ComplianceTag[] = [];

  if (/(secret|token|password|api[_ -]?key|credential|gitleaks|pii|jwt)/.test(hay)) {
    tags.push(
      { framework: 'DPDP-2023', control: 'Sec 8(5) Reasonable Security Safeguards', rationale: 'Protects exposed credentials/PII pathways from unauthorized data breach.' },
      { framework: 'PCI-DSS-4.0', control: 'Req 3.5 / 8.3 Secret & Auth Custody', rationale: 'Credentials/tokens must remain protected and rotated.' },
      { framework: 'CERT-In', control: '2022-04 Log/Credential Hygiene', rationale: 'Prevents unauthorized access driving reportable incidents.' }
    );
  }
  if (/(pqc|post-quantum|ml-dsa|ml-kem|rsa|ecdsa|tls|cipher|sha-?1|weak crypto|x509)/.test(hay)) {
    tags.push(
      { framework: 'CNSA-2.0', control: 'NIST FIPS 203/204 Crypto-Agility', rationale: 'Classical asymmetric cryptography requires hybrid PQC migration path.' },
      { framework: 'PCI-DSS-4.0', control: 'Req 4.2 Strong Cryptography', rationale: 'Weak/legacy protocols or short asymmetric keys violate transit/key standards.' },
      { framework: 'CERT-In', control: 'Cryptographic Hardening Advisory', rationale: 'Mitigates harvest-now-decrypt-later & downgrade threats.' }
    );
  }
  if (/(xss|sqli|injection|idor|bola|ssrf|auth|csrf|bypass|rce|command|traversal|csp|header)/.test(hay)) {
    tags.push(
      { framework: 'PCI-DSS-4.0', control: 'Req 6.2 Secure Engineering / OWASP', rationale: 'Application-layer vulnerability requires deterministic patch verification.' },
      { framework: 'SOC2', control: 'CC6.1 / CC7.1 Access & Vulnerability Control', rationale: 'Unauthorized access or missing edge controls must be remediated & re-tested.' }
    );
  }
  if (tags.length === 0) {
    tags.push({
      framework: 'SOC2',
      control: 'CC7.1 Threat & Vulnerability Tracking',
      rationale: 'Tracked in tamper-evident WAL store pending deterministic replay.',
    });
  }
  return tags;
}

const SEV_ORDER: Record<FindingItem['severity'], number> = { CRIT: 0, HIGH: 1, MED: 2, LOW: 3, INFO: 4 };

/** Groups noisy per-endpoint findings by root cause for clear executive reporting. */
export function dedupeFindingsByRootCause(findings: FindingItem[]): RootCauseCluster[] {
  const clusters = new Map<string, RootCauseCluster>();

  for (const f of findings) {
    const cleanTitle = redactSecrets(f.title).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 64);
    const key = `${f.severity}:${cleanTitle || 'finding'}`;
    const target = redactUrl(f.target);
    const existing = clusters.get(key);
    const isVerified = f.verificationStatus === 'verified';
    const isOpen = (f.verificationStatus ?? 'open') !== 'verified';

    if (!existing) {
      clusters.set(key, {
        rootCauseKey: key,
        title: redactSecrets(f.title).slice(0, 160),
        severity: f.severity,
        findingIds: [f.id],
        targets: [target],
        verifiedCount: isVerified ? 1 : 0,
        openCount: isOpen ? 1 : 0,
        compliance: mapFindingCompliance(f),
      });
    } else {
      existing.findingIds.push(f.id);
      if (!existing.targets.includes(target)) existing.targets.push(target);
      if (isVerified) existing.verifiedCount += 1;
      if (isOpen) existing.openCount += 1;
    }
  }

  return Array.from(clusters.values()).sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
}

/** Computes an honest Coverage Gap Map listing both tested surfaces and explicit blind spots. */
export function buildCoverageGapReport(input: {
  scope: ScopeConfig;
  findings: FindingItem[];
  scans: Array<{ runId: string; scanner?: string }>;
  now: Date;
}): CoverageGapReport {
  const testedAreas: string[] = [];
  const gaps: CoverageGapItem[] = [];
  const executedScanners = new Set(input.scans.map((s) => s.scanner).filter((v): v is string => Boolean(v)));

  if (input.scope.allowedTargets.length > 0) {
    testedAreas.push(`Scope policy enforcement (${input.scope.allowedTargets.length} allowed target pattern(s))`);
  } else {
    gaps.push({
      area: 'Network target scope',
      reason: 'allowedTargets is empty (repo-only fail-closed policy)',
      impact: 'HIGH',
    });
  }

  for (const scanner of executedScanners) {
    testedAreas.push(`Scoped preset execution: ${scanner}`);
  }

  const verifiedCount = input.findings.filter((f) => f.verificationStatus === 'verified').length;
  if (verifiedCount > 0) {
    testedAreas.push(`Deterministic patch replay verification (${verifiedCount} finding(s) verified)`);
  } else if (input.findings.length > 0) {
    gaps.push({
      area: 'Deterministic patch replay verification',
      reason: `${input.findings.length} finding(s) recorded but 0 reached 'verified' status via baseline -> replay`,
      impact: 'MED',
    });
  }

  if (input.scope.scannerMode === 'off') {
    gaps.push({
      area: 'External SAST / DAST / CVE preset scanning',
      reason: 'scannerMode is set to off; preset scanner binaries did not execute',
      impact: 'MED',
    });
  } else {
    for (const expected of ['semgrep', 'gitleaks', 'osv', 'httpx', 'nuclei'] as const) {
      if (!executedScanners.has(expected)) {
        gaps.push({
          area: `Scanner coverage: ${expected}`,
          reason: `No audited scan.start run recorded for ${expected} in this engagement`,
          impact: expected === 'gitleaks' || expected === 'osv' ? 'MED' : 'LOW',
        });
      }
    }
  }

  if (executedScanners.has('ffuf')) {
    gaps.push({
      area: 'HTTP redirect chains during fuzzing (ffuf)',
      reason: 'ffuf intentionally omits -r (redirects disabled by Karo SSRF boundary)',
      impact: 'LOW',
    });
  }
  if (executedScanners.has('nmap')) {
    gaps.push({
      area: 'NSE script & UDP port coverage (nmap)',
      reason: 'nmap is constrained to unprivileged TCP connect (-sT -n -Pn), max /28 (16 hosts) and <= 100 ports',
      impact: 'LOW',
    });
  }

  gaps.push({
    area: 'Multi-role authenticated DAST replay',
    reason: 'Authenticated cookie/token differential replay matrix not configured in scope yet',
    impact: 'MED',
  });

  return {
    generatedAt: input.now.toISOString(),
    testedAreas,
    gaps,
    rootCauses: dedupeFindingsByRootCause(input.findings),
  };
}
