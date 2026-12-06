import {
  appendFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { checkDirectoryContainment } from '@core/scope/scopeEngine';
import { redactSecrets, redactUrl, wrapUntrustedPayload } from '@core/security/sanitizer';
import type { FindingItem, VerificationResultRecord } from '@shared/schemas';

const SAFE_PLAYBOOK_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,100}$/;

export function getPlaybooksDir(repoRoot: string): string {
  return path.join(repoRoot, '.karo', 'playbooks');
}

export function getVerifiedPlaybooksDir(repoRoot: string): string {
  return path.join(getPlaybooksDir(repoRoot), 'verified');
}

export function getRegressionsPath(repoRoot: string): string {
  return path.join(getPlaybooksDir(repoRoot), 'regressions.jsonl');
}

function isNonSymlinkDir(dirPath: string): boolean {
  if (!existsSync(dirPath)) return false;
  try {
    const stat = lstatSync(dirPath);
    return !stat.isSymbolicLink() && stat.isDirectory();
  } catch {
    return false;
  }
}

/**
 * Promotes a deterministically verified fix into .karo/playbooks/verified/<id>.md.
 * Fail-closed: only replay verification reaching 'verified' may write here.
 */
export function promoteVerifiedPlaybook(
  repoRoot: string,
  finding: FindingItem,
  record: VerificationResultRecord
): string | null {
  if (record.mode !== 'replay' || record.passed !== true || finding.verificationStatus !== 'verified') {
    return null;
  }
  if (!SAFE_PLAYBOOK_ID_RE.test(finding.id)) {
    return null;
  }

  const verifiedDir = getVerifiedPlaybooksDir(repoRoot);
  mkdirSync(verifiedDir, { recursive: true });
  if (!isNonSymlinkDir(verifiedDir)) {
    return null;
  }

  const filename = `${finding.id}.md`;
  const containment = checkDirectoryContainment(verifiedDir, filename);
  if (!containment.allowed || !containment.normalizedTarget) {
    return null;
  }
  const targetPath = containment.normalizedTarget;
  if (existsSync(targetPath) && lstatSync(targetPath).isSymbolicLink()) {
    return null;
  }

  const title = redactSecrets(finding.title).slice(0, 200);
  const target = redactUrl(finding.target).slice(0, 300);
  const pocKind = finding.pocSpec?.kind ?? record.kind;
  const pocCommand = redactSecrets(finding.pocCommand).slice(0, 400);
  const summary = redactSecrets(record.summary).slice(0, 300);
  const diffSummary = finding.diffSummary ? redactSecrets(finding.diffSummary).slice(0, 400) : '';
  const worktreeBranch = finding.worktreeBranch ? redactSecrets(finding.worktreeBranch) : '';
  const diffSha256 = record.diffSha256 ?? '';

  const lines = [
    `# Verified Fix: ${title}`,
    '',
    `- **Finding ID**: ${finding.id}`,
    `- **Severity**: ${finding.severity}`,
    `- **Target**: ${target}`,
    `- **Verification Kind**: ${pocKind}`,
    `- **PoC Command**: \`${pocCommand}\``,
    `- **Replay Summary**: ${summary}`,
    worktreeBranch ? `- **Worktree Branch**: ${worktreeBranch}` : '',
    diffSummary ? `- **Diff Summary**: ${diffSummary}` : '',
    diffSha256 ? `- **Diff SHA-256**: \`${diffSha256}\`` : '',
    `- **Verified At**: ${record.executedAt}`,
    '',
  ].filter((line, idx, arr) => line !== '' || (idx > 0 && arr[idx - 1] !== ''));

  writeFileSync(targetPath, lines.join('\n'), 'utf8');
  return targetPath;
}

/**
 * Appends failed replay / regression traces to .karo/playbooks/regressions.jsonl.
 * Fail-closed: ignores passing runs or baseline checks.
 */
export function appendRegressionTrace(
  repoRoot: string,
  finding: FindingItem,
  record: VerificationResultRecord
): boolean {
  if (record.mode !== 'replay' || (record.passed && finding.verificationStatus !== 'regression')) {
    return false;
  }

  const playbooksDir = getPlaybooksDir(repoRoot);
  mkdirSync(playbooksDir, { recursive: true });
  if (!isNonSymlinkDir(playbooksDir)) {
    return false;
  }

  const regressionsPath = getRegressionsPath(repoRoot);
  if (existsSync(regressionsPath) && lstatSync(regressionsPath).isSymbolicLink()) {
    return false;
  }

  const trace = {
    findingId: finding.id,
    severity: finding.severity,
    title: redactSecrets(finding.title).slice(0, 200),
    target: redactUrl(finding.target).slice(0, 300),
    kind: record.kind,
    passed: record.passed,
    statusAfter: record.statusAfter,
    summary: redactSecrets(record.summary).slice(0, 300),
    executedAt: record.executedAt,
  };

  appendFileSync(regressionsPath, `${JSON.stringify(trace)}\n`, 'utf8');
  return true;
}

/** Searches verified playbooks read-only, skipping symlinks and redacting secrets. */
export function searchPlaybooks(
  repoRoot: string,
  query?: string,
  maxResults = 5
): Array<{ id: string; excerpt: string }> {
  const verifiedDir = getVerifiedPlaybooksDir(repoRoot);
  if (!isNonSymlinkDir(verifiedDir)) {
    return [];
  }

  const files = readdirSync(verifiedDir).filter((f) => f.endsWith('.md')).sort();
  const q = query?.trim().toLowerCase();
  const out: Array<{ id: string; excerpt: string }> = [];

  for (const file of files) {
    const filePath = path.join(verifiedDir, file);
    let stat;
    try {
      stat = lstatSync(filePath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink() || !stat.isFile()) continue;

    const raw = readFileSync(filePath, 'utf8');
    if (q && !raw.toLowerCase().includes(q) && !file.toLowerCase().includes(q)) {
      continue;
    }
    const safe = redactSecrets(raw);
    out.push({
      id: file.slice(0, -3),
      excerpt: safe.length > 600 ? `${safe.slice(0, 600)}...` : safe,
    });
    if (out.length >= maxResults) break;
  }
  return out;
}

/** Wraps playbook search output in explicit untrusted delimiters for agent prompts. */
export function formatPlaybooksForAgent(repoRoot: string, query?: string, maxResults = 5): string {
  const results = searchPlaybooks(repoRoot, query, maxResults);
  return wrapUntrustedPayload('playbook-memory', JSON.stringify(results));
}

export function getPlaybookStats(repoRoot: string): { verifiedCount: number; regressionCount: number } {
  const verifiedDir = getVerifiedPlaybooksDir(repoRoot);
  let verifiedCount = 0;
  if (isNonSymlinkDir(verifiedDir)) {
    verifiedCount = readdirSync(verifiedDir).filter((f) => {
      if (!f.endsWith('.md')) return false;
      try {
        return !lstatSync(path.join(verifiedDir, f)).isSymbolicLink();
      } catch {
        return false;
      }
    }).length;
  }

  const regressionsPath = getRegressionsPath(repoRoot);
  let regressionCount = 0;
  if (existsSync(regressionsPath) && !lstatSync(regressionsPath).isSymbolicLink()) {
    const raw = readFileSync(regressionsPath, 'utf8');
    regressionCount = raw.split(/\r?\n/).filter((line) => line.trim().length > 0).length;
  }

  return { verifiedCount, regressionCount };
}
