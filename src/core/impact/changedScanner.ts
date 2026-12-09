import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { AuditLedger } from '@core/audit/auditLedger';
import { KARO_BUDGETS } from '@core/execution/budgets';
import type { KaroLogger } from '@core/logging/logger';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
import { EXIT_CODES, KaroError, type KaroExitCode } from '@errors/codes';
import type { ImpactMeta } from '@shared/schemas';

const SAFE_REF_RE = /^[a-zA-Z0-9._/~^@-]{1,128}$/;
const SAFE_RUN_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/;
const MIN_FIELDS_FOR_DIFF = 2;
const RENAME_FIELDS_LEN = 3;
const MAX_SOURCE_SCAN_BYTES = 512 * 1024;
const SKIP_DIRS = new Set(['node_modules', '.git', '.karo', 'dist', 'out', 'release', 'coverage']);
const CODE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py']);
const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.woff', '.woff2',
  '.ttf', '.pdf', '.zip', '.tar', '.gz', '.exe', '.dll', '.node', '.db', '.sqlite',
]);
const LOCKFILES = new Set(['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'Cargo.lock', 'poetry.lock']);
const IMPORT_RE = /(?:import\s+(?:[^'"]*from\s+)?|require\s*\(\s*|export\s+[^'"]*from\s+)['"](\.[^'"]+)['"]/g;
const ROUTE_DEF_RE = /\.(?:get|post|put|patch|delete|all)\(\s*['"`]([^'"`]+)['"`]/g;
const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__)\/|\.(?:test|spec)\.[mc]?[jt]sx?$|\.test\.py$/i;

export interface ChangedScanDeps {
  repoRoot: string;
  ledger: AuditLedger;
  logger?: KaroLogger;
}

export interface ChangedScanInput {
  runId?: string;
  baseRef: string;
  strict?: boolean;
  actor?: string;
  includeWorkingTree?: boolean;
}

export interface ChangedFileChange {
  status: 'A' | 'M' | 'D' | 'R' | 'C' | 'U';
  path: string;
  oldPath?: string;
}

export interface ChangedScanResult {
  schemaVersion: 2;
  runId: string;
  status: 'nothing_changed' | 'impact_computed' | 'coverage_gap';
  exitCode: KaroExitCode;
  baseRef: string;
  changedFiles: ChangedFileChange[];
  ignoredFiles: Array<{ path: string; reason: string }>;
  importers: string[];
  affectedEndpoints: string[];
  targetedTests: string[];
  uncoveredSourceFiles: string[];
  truncated: boolean;
  coverageGap: boolean;
  impactMeta: ImpactMeta;
  scannedAt: string;
}

function normalizeRelPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

function assertSafeRef(baseRef: string): void {
  if (!SAFE_REF_RE.test(baseRef) || baseRef.startsWith('-')) {
    throw new KaroError({
      code: 'KARO_CONFIG_INVALID_GIT_REF',
      errorClass: 'config',
      what: `Unsafe or invalid git base reference '${baseRef}'.`,
      why: 'Git reference must be non-flag alphanumeric/ref syntax cleanly bounded to 128 characters.',
      fix: 'Pass a valid git commit, branch, or tag such as "--changed main" or "--changed HEAD~1".',
    });
  }
}

function listSubmodulePaths(repoRoot: string): Set<string> {
  const out = new Set<string>();
  try {
    const raw = execFileSync('git', ['ls-files', '--stage'], {
      cwd: repoRoot,
      encoding: 'utf8',
      shell: false,
    });
    for (const line of raw.split(/\r?\n/)) {
      if (!line.startsWith('160000 ')) {
        continue;
      }
      const tabIdx = line.indexOf('\t');
      if (tabIdx > 0) {
        out.add(normalizeRelPath(line.slice(tabIdx + 1)));
      }
    }
  } catch {
    // Best-effort check when repository has no commits yet
  }
  return out;
}

function runGitDiffNameStatus(repoRoot: string, baseRef: string, includeWorkingTree: boolean): string {
  assertSafeRef(baseRef);
  const args = includeWorkingTree
    ? ['diff', '--name-status', '-M', baseRef]
    : ['diff', '--name-status', '-M', `${baseRef}...HEAD`];
  try {
    return execFileSync('git', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      shell: false,
    });
  } catch (err) {
    throw new KaroError({
      code: 'KARO_TOOL_GIT_DIFF_FAILED',
      errorClass: 'tool',
      what: `Failed to compute git diff against base ref '${baseRef}'.`,
      why: err instanceof Error ? err.message : String(err),
      fix: `Verify '${baseRef}' exists in git history ("git rev-parse --verify ${baseRef}") or fetch base branch depth.`,
      cause: err,
    });
  }
}

function parseDiffOutput(raw: string): ChangedFileChange[] {
  const changes: ChangedFileChange[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) {
      continue;
    }
    const fields = trimmed.split('\t');
    if (fields.length < MIN_FIELDS_FOR_DIFF) {
      continue;
    }
    const statusCode = fields[0]!.charAt(0).toUpperCase();
    if (statusCode === 'R' && fields.length >= RENAME_FIELDS_LEN) {
      changes.push({
        status: 'R',
        oldPath: normalizeRelPath(fields[1]!),
        path: normalizeRelPath(fields[MIN_FIELDS_FOR_DIFF]!),
      });
    } else if (statusCode === 'A' || statusCode === 'M' || statusCode === 'D' || statusCode === 'C') {
      changes.push({ status: statusCode, path: normalizeRelPath(fields[1]!) });
    } else {
      changes.push({ status: 'U', path: normalizeRelPath(fields[1]!) });
    }
  }
  return changes;
}

function classifyIgnoredFile(relPath: string, submodules: Set<string>): string | null {
  if (submodules.has(relPath)) {
    return 'git submodule skipped safely';
  }
  const topSeg = relPath.split('/')[0] ?? '';
  if (SKIP_DIRS.has(topSeg)) {
    return `generated/ignored directory (${topSeg})`;
  }
  const base = path.posix.basename(relPath);
  if (LOCKFILES.has(base)) {
    return 'lockfile';
  }
  const ext = path.posix.extname(relPath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) {
    return `binary extension (${ext})`;
  }
  return null;
}

function collectEntryInDir(
  entry: fs.Dirent,
  relDir: string,
  stack: string[],
  files: string[]
): void {
  if (entry.isSymbolicLink()) {
    return;
  }
  const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
  if (entry.isDirectory()) {
    if (!SKIP_DIRS.has(entry.name)) {
      stack.push(rel);
    }
    return;
  }
  if (entry.isFile() && CODE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
    files.push(normalizeRelPath(rel));
  }
}

function walkRepoCodeFiles(repoRoot: string): string[] {
  const files: string[] = [];
  const stack: string[] = [''];
  while (stack.length > 0) {
    const relDir = stack.pop()!;
    const absDir = path.join(repoRoot, relDir);
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      collectEntryInDir(entry, relDir, stack, files);
    }
  }
  return files.sort();
}

function resolveImportCandidate(fromFile: string, specifier: string, knownSet: Set<string>): string | null {
  const fromDir = path.posix.dirname(fromFile);
  const rawTarget = normalizeRelPath(path.posix.join(fromDir, specifier));
  const candidates = [rawTarget];
  for (const ext of CODE_EXTENSIONS) {
    candidates.push(`${rawTarget}${ext}`, `${rawTarget}/index${ext}`);
  }
  for (const candidate of candidates) {
    if (knownSet.has(candidate)) {
      return candidate;
    }
  }
  return null;
}

function buildReverseImporterMap(
  repoRoot: string,
  allCodeFiles: string[]
): { reverseMap: Map<string, Set<string>>; endpointMap: Map<string, string[]> } {
  const knownSet = new Set(allCodeFiles);
  const reverseMap = new Map<string, Set<string>>();
  const endpointMap = new Map<string, string[]>();

  for (const file of allCodeFiles) {
    const abs = path.join(repoRoot, file);
    let content = '';
    try {
      const stat = fs.statSync(abs);
      if (stat.size <= MAX_SOURCE_SCAN_BYTES) {
        content = fs.readFileSync(abs, 'utf8');
      }
    } catch {
      continue;
    }
    collectImportsAndRoutes(file, content, knownSet, reverseMap, endpointMap);
  }
  return { reverseMap, endpointMap };
}

function collectImportsAndRoutes(
  file: string,
  content: string,
  knownSet: Set<string>,
  reverseMap: Map<string, Set<string>>,
  endpointMap: Map<string, string[]>
): void {
  const importRegex = new RegExp(IMPORT_RE.source, 'g');
  let imp = importRegex.exec(content);
  while (imp !== null) {
    const resolved = resolveImportCandidate(file, imp[1]!, knownSet);
    if (resolved) {
      let set = reverseMap.get(resolved);
      if (!set) {
        set = new Set<string>();
        reverseMap.set(resolved, set);
      }
      set.add(file);
    }
    imp = importRegex.exec(content);
  }

  const routeRegex = new RegExp(ROUTE_DEF_RE.source, 'g');
  let routeMatch = routeRegex.exec(content);
  while (routeMatch !== null) {
    const list = endpointMap.get(file) ?? [];
    list.push(routeMatch[1]!);
    endpointMap.set(file, list);
    routeMatch = routeRegex.exec(content);
  }
}

function walkReverseImporters(
  seeds: string[],
  reverseMap: Map<string, Set<string>>
): { importers: string[]; truncated: boolean } {
  const visited = new Set<string>(seeds);
  const importers: string[] = [];
  const queue: string[] = [...seeds];
  let truncated = false;

  while (queue.length > 0) {
    const current = queue.shift()!;
    const parents = reverseMap.get(current);
    if (!parents) {
      continue;
    }
    for (const parent of Array.from(parents).sort()) {
      if (visited.has(parent)) {
        continue;
      }
      if (importers.length >= KARO_BUDGETS.IMPACT_MAX_IMPORTERS) {
        truncated = true;
        return { importers, truncated };
      }
      visited.add(parent);
      importers.push(parent);
      queue.push(parent);
    }
  }
  return { importers, truncated };
}

function findStemMatchingTests(activeFiles: string[], allCodeFiles: string[]): string[] {
  const testFiles = allCodeFiles.filter((file) => TEST_FILE_RE.test(file));
  const matched = new Set<string>();
  for (const file of activeFiles) {
    if (TEST_FILE_RE.test(file)) {
      matched.add(file);
      continue;
    }
    const baseStem = path.posix.basename(file, path.posix.extname(file)).toLowerCase();
    for (const tf of testFiles) {
      if (tf.toLowerCase().includes(baseStem)) {
        matched.add(tf);
      }
    }
  }
  return Array.from(matched).sort();
}

function writeImpactArtifact(repoRoot: string, runId: string, result: ChangedScanResult): void {
  const safeId = SAFE_RUN_ID_RE.test(runId) ? runId : `impact-${Date.now()}`;
  const dir = path.join(repoRoot, '.karo', 'impact');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${safeId}.json`), JSON.stringify(result, null, 2), 'utf8');
}

export function runChangedScan(deps: ChangedScanDeps, input: ChangedScanInput): ChangedScanResult {
  const runId = input.runId ?? `impact-${Date.now()}`;
  const scannedAt = new Date().toISOString();
  const submodules = listSubmodulePaths(deps.repoRoot);
  const diffRaw = runGitDiffNameStatus(deps.repoRoot, input.baseRef, input.includeWorkingTree ?? true);
  const parsed = parseDiffOutput(diffRaw);

  const ignoredFiles: Array<{ path: string; reason: string }> = [];
  const activeFiles: string[] = [];

  for (const ch of parsed) {
    if (ch.status === 'D') {
      ignoredFiles.push({ path: ch.path, reason: 'deleted file' });
      continue;
    }
    const skipReason = classifyIgnoredFile(ch.path, submodules);
    if (skipReason) {
      ignoredFiles.push({ path: ch.path, reason: skipReason });
      continue;
    }
    activeFiles.push(ch.path);
  }

  if (activeFiles.length === 0) {
    const emptyResult: ChangedScanResult = {
      schemaVersion: 2,
      runId,
      status: 'nothing_changed',
      exitCode: EXIT_CODES.CLEAN,
      baseRef: input.baseRef,
      changedFiles: parsed,
      ignoredFiles,
      importers: [],
      affectedEndpoints: [],
      targetedTests: [],
      uncoveredSourceFiles: [],
      truncated: false,
      coverageGap: false,
      impactMeta: {
        baseRef: input.baseRef,
        changedFiles: parsed.map((c) => c.path),
        affectedEndpoints: [],
        targetedTests: [],
        importerCount: 0,
        truncated: false,
        scannedAt,
      },
      scannedAt,
    };
    writeImpactArtifact(deps.repoRoot, runId, emptyResult);
    deps.ledger.append({
      actor: input.actor ?? 'operator',
      action: 'scan.changed',
      target: redactUrl(deps.repoRoot),
      decision: 'allow',
      reason: `runId=${runId} status=nothing_changed baseRef=${input.baseRef}`,
    });
    return emptyResult;
  }

  const allCodeFiles = walkRepoCodeFiles(deps.repoRoot);
  const { reverseMap, endpointMap } = buildReverseImporterMap(deps.repoRoot, allCodeFiles);
  const { importers, truncated } = walkReverseImporters(activeFiles, reverseMap);

  const impactedSet = Array.from(new Set([...activeFiles, ...importers])).sort();
  const endpointsSet = new Set<string>();
  for (const file of impactedSet) {
    for (const ep of endpointMap.get(file) ?? []) {
      endpointsSet.add(ep);
    }
  }
  const affectedEndpoints = Array.from(endpointsSet).sort();
  const targetedTests = findStemMatchingTests(impactedSet, allCodeFiles);
  const testSet = new Set(targetedTests);

  const uncoveredSourceFiles: string[] = [];
  for (const src of activeFiles) {
    if (TEST_FILE_RE.test(src) || !CODE_EXTENSIONS.has(path.posix.extname(src).toLowerCase())) {
      continue;
    }
    const reverseParents = reverseMap.get(src) ?? new Set<string>();
    const hasImportingTest = Array.from(reverseParents).some((parent) => testSet.has(parent));
    const stemMatch = targetedTests.some((tf) => tf.toLowerCase().includes(path.posix.basename(src, path.posix.extname(src)).toLowerCase()));
    if (!hasImportingTest && !stemMatch) {
      uncoveredSourceFiles.push(src);
    }
  }

  const coverageGap = Boolean(input.strict) && uncoveredSourceFiles.length > 0;
  const status = coverageGap ? 'coverage_gap' : 'impact_computed';
  const exitCode = coverageGap ? EXIT_CODES.OVER_THRESHOLD : EXIT_CODES.CLEAN;

  const result: ChangedScanResult = {
    schemaVersion: 2,
    runId,
    status,
    exitCode,
    baseRef: input.baseRef,
    changedFiles: parsed,
    ignoredFiles,
    importers,
    affectedEndpoints,
    targetedTests,
    uncoveredSourceFiles,
    truncated,
    coverageGap,
    impactMeta: {
      baseRef: input.baseRef,
      changedFiles: activeFiles,
      affectedEndpoints,
      targetedTests,
      importerCount: importers.length,
      truncated,
      scannedAt,
    },
    scannedAt,
  };

  writeImpactArtifact(deps.repoRoot, runId, result);
  deps.ledger.append({
    actor: input.actor ?? 'operator',
    action: 'scan.changed',
    target: redactUrl(deps.repoRoot),
    decision: coverageGap ? 'info' : 'allow',
    reason: redactSecrets(`runId=${runId} status=${status} changed=${activeFiles.length} importers=${importers.length} tests=${targetedTests.length}`),
  });
  deps.logger?.info('scan.changed.completed', `Impact scan status=${status}`, {
    runId,
    changedCount: activeFiles.length,
    importersCount: importers.length,
    coverageGap,
  });

  return result;
}
