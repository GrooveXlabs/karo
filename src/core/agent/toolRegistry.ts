import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { z } from 'zod';
import { FindingItemSchema, type AccessMode, type FindingItem, type HeaderAuditReport } from '@shared/schemas';
import type { ToolDefinition } from '@core/ai/routerClient';
import type { AuditLedger } from '@core/audit/auditLedger';
import type { WorktreeManager } from '@core/git/worktreeManager';
import { checkDirectoryContainment, type ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets, wrapUntrustedPayload } from '@core/security/sanitizer';

const execFileAsync = promisify(execFile);

const SKIP_DIRS = new Set(['node_modules', '.git', '.karo', 'dist', 'out', 'release']);
const MAX_SEARCH_BYTES = 512 * 1024;

export interface BrowserDomSnapshot {
  url: string;
  title: string;
  text: string;
  formsCount: number;
  links: string[];
}

export interface BrowserDriver {
  navigate: (url: string) => Promise<{ ok: boolean; url: string; title?: string; error?: string }>;
  readDom: () => Promise<BrowserDomSnapshot | null>;
}

export interface ToolExecutionContext {
  repoRoot: string;
  accessMode: AccessMode;
  engine: ScopeEngine;
  ledger: AuditLedger;
  worktrees: WorktreeManager;
  auditHeaders: (url: string) => Promise<HeaderAuditReport>;
  addFinding: (finding: FindingItem) => FindingItem;
  browser?: BrowserDriver;
  signal?: AbortSignal;
}

export interface ToolExecutionOutcome {
  ok: boolean;
  blocked: boolean;
  target: string;
  summary: string;
  output: string;
  findingAdded?: FindingItem;
}

export const KARO_TOOLS: ToolDefinition[] = [
  {
    type: 'function',
    function: {
      name: 'list_repo_files',
      description: 'List files inside the authorized repository directory (node_modules, .git, and build outputs skipped).',
      parameters: {
        type: 'object',
        properties: {
          dir: { type: 'string', description: 'Optional relative directory inside repo (defaults to ".").' },
          maxDepth: { type: 'number', description: 'Optional max recursion depth (1-4, defaults to 3).' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'read_repo_file',
      description: 'Read a line-bounded slice of a file inside the repository (secrets automatically redacted).',
      parameters: {
        type: 'object',
        required: ['path'],
        properties: {
          path: { type: 'string', description: 'Relative path inside the repository.' },
          startLine: { type: 'number', description: '1-based start line (default 1).' },
          endLine: { type: 'number', description: '1-based inclusive end line (default startLine + 199).' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'search_repo',
      description: 'Search text across files inside the repository without external grep dependencies.',
      parameters: {
        type: 'object',
        required: ['query'],
        properties: {
          query: { type: 'string', description: 'Case-insensitive substring to locate.' },
          subdir: { type: 'string', description: 'Optional relative subdirectory.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'audit_http_headers',
      description: 'Fetch HTTP response headers for an authorized target URL and compute OWASP header score.',
      parameters: {
        type: 'object',
        required: ['url'],
        properties: {
          url: { type: 'string', description: 'Target HTTP(S) URL matching ScopeConfig allowedTargets.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'browser_navigate',
      description: 'Navigate the scope-locked browser (or safe HTTP preview in CLI mode) to an authorized URL.',
      parameters: {
        type: 'object',
        required: ['url'],
        properties: {
          url: { type: 'string', description: 'Authorized HTTP(S) URL.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'browser_read_dom',
      description: 'Inspect visible text, page title, forms count, and sample links from the current scoped browser page.',
      parameters: {
        type: 'object',
        properties: {},
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'run_command',
      description: 'Run a single non-shell command enforced by ScopeEngine and current AccessMode.',
      parameters: {
        type: 'object',
        required: ['command'],
        properties: {
          command: { type: 'string', description: 'Single command without shell operators (no &&, |, ;, >).' },
          worktreeSlug: { type: 'string', description: 'Optional .karo/worktrees/<slug> directory to run inside.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'create_fix_worktree',
      description: 'Create an isolated Git branch and worktree (.karo/worktrees/<slug>) for staging security fixes.',
      parameters: {
        type: 'object',
        required: ['slug'],
        properties: {
          slug: { type: 'string', description: '2-48 alphanumeric, dash, or underscore worktree identifier.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'write_worktree_file',
      description: 'Write or update a file exclusively inside an isolated fix worktree (.karo/worktrees/<slug>).',
      parameters: {
        type: 'object',
        required: ['slug', 'path', 'content'],
        properties: {
          slug: { type: 'string', description: 'Target worktree slug created via create_fix_worktree.' },
          path: { type: 'string', description: 'Relative file path inside that worktree.' },
          content: { type: 'string', description: 'Full file content to write.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'get_worktree_diff',
      description: 'Inspect git status and diff against HEAD inside an isolated fix worktree.',
      parameters: {
        type: 'object',
        required: ['slug'],
        properties: {
          slug: { type: 'string', description: 'Worktree slug to inspect.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'record_finding',
      description: 'Persist a verified security finding with severity, target, reproduction PoC, and optional fix proof.',
      parameters: {
        type: 'object',
        required: ['severity', 'title', 'target', 'pocCommand', 'pocVerified'],
        properties: {
          severity: { type: 'string', enum: ['CRIT', 'HIGH', 'MED', 'LOW', 'INFO'] },
          title: { type: 'string' },
          target: { type: 'string' },
          description: { type: 'string' },
          pocCommand: { type: 'string' },
          pocVerified: { type: 'boolean' },
          worktreeBranch: { type: 'string' },
          diffSummary: { type: 'string' },
          testStatus: { type: 'string', enum: ['pending', 'passed', 'failed'] },
        },
      },
    },
  },
];

const ListFilesArgs = z.object({
  dir: z.string().optional(),
  maxDepth: z.number().int().min(1).max(4).optional(),
});

const ReadFileArgs = z.object({
  path: z.string().min(1),
  startLine: z.number().int().min(1).optional(),
  endLine: z.number().int().min(1).optional(),
});

const SearchArgs = z.object({
  query: z.string().min(1).max(200),
  subdir: z.string().optional(),
});

const UrlArgs = z.object({
  url: z.string().min(1),
});

const RunCmdArgs = z.object({
  command: z.string().min(1),
  worktreeSlug: z.string().optional(),
});

const SlugArgs = z.object({
  slug: z.string().min(2).max(48),
});

const WriteWorktreeArgs = z.object({
  slug: z.string().min(2).max(48),
  path: z.string().min(1),
  content: z.string(),
});

const RecordFindingArgs = z.object({
  severity: FindingItemSchema.shape.severity,
  title: z.string().min(1).max(160),
  target: z.string().min(1).max(300),
  description: z.string().max(1500).optional(),
  pocCommand: z.string().min(1).max(400),
  pocVerified: z.boolean(),
  worktreeBranch: z.string().max(100).optional(),
  diffSummary: z.string().max(500).optional(),
  testStatus: FindingItemSchema.shape.testStatus.optional(),
});

function blockOutcome(ctx: ToolExecutionContext, action: string, target: string, reason: string): ToolExecutionOutcome {
  ctx.ledger.append({
    actor: 'agent',
    action,
    target,
    decision: 'block',
    reason,
  });
  return {
    ok: false,
    blocked: true,
    target,
    summary: reason,
    output: JSON.stringify({ ok: false, blocked: true, error: reason }),
  };
}

function allowOutcome(
  ctx: ToolExecutionContext,
  action: string,
  target: string,
  summary: string,
  output: string,
  findingAdded?: FindingItem
): ToolExecutionOutcome {
  ctx.ledger.append({
    actor: 'agent',
    action,
    target,
    decision: 'allow',
    reason: summary,
  });
  return { ok: true, blocked: false, target, summary, output, findingAdded };
}

function parseJsonArgs(rawArgs: string): unknown {
  if (!rawArgs.trim()) return {};
  return JSON.parse(rawArgs);
}

export async function executeScopedTool(
  ctx: ToolExecutionContext,
  toolName: string,
  rawArgs: string
): Promise<ToolExecutionOutcome> {
  let parsedJson: unknown;
  try {
    parsedJson = parseJsonArgs(rawArgs);
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      target: toolName,
      summary: 'Malformed JSON tool arguments',
      output: JSON.stringify({ ok: false, error: `Invalid JSON arguments: ${String(err)}` }),
    };
  }

  switch (toolName) {
    case 'list_repo_files':
      return handleListFiles(ctx, parsedJson);
    case 'read_repo_file':
      return handleReadFile(ctx, parsedJson);
    case 'search_repo':
      return handleSearchRepo(ctx, parsedJson);
    case 'audit_http_headers':
      return handleAuditHeaders(ctx, parsedJson);
    case 'browser_navigate':
      return handleBrowserNavigate(ctx, parsedJson);
    case 'browser_read_dom':
      return handleBrowserReadDom(ctx);
    case 'run_command':
      return handleRunCommand(ctx, parsedJson);
    case 'create_fix_worktree':
      return handleCreateWorktree(ctx, parsedJson);
    case 'write_worktree_file':
      return handleWriteWorktreeFile(ctx, parsedJson);
    case 'get_worktree_diff':
      return handleGetWorktreeDiff(ctx, parsedJson);
    case 'record_finding':
      return handleRecordFinding(ctx, parsedJson);
    default:
      return blockOutcome(ctx, 'agent.tool', toolName, `Unknown tool '${toolName}' denied.`);
  }
}

function handleListFiles(ctx: ToolExecutionContext, raw: unknown): ToolExecutionOutcome {
  const parsed = ListFilesArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'repo.list', '.', parsed.error.message);

  const relDir = parsed.data.dir ?? '.';
  const check = ctx.engine.checkRepoPath(relDir);
  if (!check.allowed || !check.normalizedTarget) {
    return blockOutcome(ctx, 'repo.list', relDir, check.reason);
  }

  const maxDepth = parsed.data.maxDepth ?? 3;
  const entries: string[] = [];
  const walk = (dir: string, depth: number) => {
    if (depth > maxDepth || entries.length >= 150) return;
    let items: fs.Dirent[];
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    items.sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
    for (const ent of items) {
      if (SKIP_DIRS.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      const rel = path.relative(ctx.repoRoot, full).replace(/\\/g, '/');
      entries.push(ent.isDirectory() ? `${rel}/` : rel);
      if (entries.length >= 150) return;
      if (ent.isDirectory()) walk(full, depth + 1);
    }
  };
  walk(check.normalizedTarget, 0);

  return allowOutcome(
    ctx,
    'repo.list',
    relDir,
    `Listed ${entries.length} entries`,
    JSON.stringify({ ok: true, count: entries.length, entries })
  );
}

function handleReadFile(ctx: ToolExecutionContext, raw: unknown): ToolExecutionOutcome {
  const parsed = ReadFileArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'repo.read', 'invalid', parsed.error.message);

  const check = ctx.engine.checkRepoPath(parsed.data.path);
  if (!check.allowed || !check.normalizedTarget) {
    return blockOutcome(ctx, 'repo.read', parsed.data.path, check.reason);
  }
  if (!fs.existsSync(check.normalizedTarget) || fs.statSync(check.normalizedTarget).isDirectory()) {
    return {
      ok: false,
      blocked: false,
      target: parsed.data.path,
      summary: 'File not found',
      output: JSON.stringify({ ok: false, error: `Not a readable file: ${parsed.data.path}` }),
    };
  }

  const lines = fs.readFileSync(check.normalizedTarget, 'utf8').split(/\r?\n/);
  const start = Math.max(1, parsed.data.startLine ?? 1);
  const end = Math.min(lines.length, parsed.data.endLine ?? start + 199);
  const sliced = lines
    .slice(start - 1, end)
    .map((line, i) => `${start + i}: ${line}`)
    .join('\n')
    .slice(0, 20_000);

  return allowOutcome(
    ctx,
    'repo.read',
    parsed.data.path,
    `Read lines ${start}-${end} of ${lines.length}`,
    JSON.stringify({ ok: true, path: parsed.data.path, totalLines: lines.length, content: redactSecrets(sliced) })
  );
}

function handleSearchRepo(ctx: ToolExecutionContext, raw: unknown): ToolExecutionOutcome {
  const parsed = SearchArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'repo.search', 'invalid', parsed.error.message);

  const sub = parsed.data.subdir ?? '.';
  const check = ctx.engine.checkRepoPath(sub);
  if (!check.allowed || !check.normalizedTarget) {
    return blockOutcome(ctx, 'repo.search', sub, check.reason);
  }

  const needle = parsed.data.query.toLowerCase();
  const matches: string[] = [];
  const walk = (dir: string) => {
    if (matches.length >= 30) return;
    let items: fs.Dirent[];
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of items) {
      if (SKIP_DIRS.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else {
        try {
          const stat = fs.statSync(full);
          if (stat.size > MAX_SEARCH_BYTES) continue;
          const rawText = fs.readFileSync(full, 'utf8');
          if (rawText.includes('\0')) continue;
          const lines = rawText.split(/\r?\n/);
          const rel = path.relative(ctx.repoRoot, full).replace(/\\/g, '/');
          for (let i = 0; i < lines.length; i++) {
            if (lines[i]!.toLowerCase().includes(needle)) {
              matches.push(`${rel}:${i + 1}: ${redactSecrets(lines[i]!.trim()).slice(0, 180)}`);
              if (matches.length >= 30) return;
            }
          }
        } catch {
          // Ignore unreadable binary files
        }
      }
    }
  };
  walk(check.normalizedTarget);

  return allowOutcome(
    ctx,
    'repo.search',
    parsed.data.query,
    `Found ${matches.length} matches`,
    JSON.stringify({ ok: true, count: matches.length, matches })
  );
}

async function handleAuditHeaders(ctx: ToolExecutionContext, raw: unknown): Promise<ToolExecutionOutcome> {
  const parsed = UrlArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'http.headers', 'invalid', parsed.error.message);

  const decision = ctx.engine.isTargetAllowed(parsed.data.url);
  if (!decision.allowed) {
    return blockOutcome(ctx, 'http.headers', parsed.data.url, decision.reason);
  }

  try {
    const report = await ctx.auditHeaders(parsed.data.url);
    return allowOutcome(
      ctx,
      'http.headers',
      parsed.data.url,
      `Header audit score ${report.score}%`,
      wrapUntrustedPayload(parsed.data.url, JSON.stringify(report, null, 2))
    );
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      target: parsed.data.url,
      summary: redactSecrets(String(err)).slice(0, 140),
      output: JSON.stringify({ ok: false, error: redactSecrets(String(err)) }),
    };
  }
}

async function handleBrowserNavigate(ctx: ToolExecutionContext, raw: unknown): Promise<ToolExecutionOutcome> {
  const parsed = UrlArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'browser.navigate', 'invalid', parsed.error.message);

  const normalized = /^https?:\/\//i.test(parsed.data.url) ? parsed.data.url : `https://${parsed.data.url}`;
  const decision = ctx.engine.isTargetAllowed(normalized);
  if (!decision.allowed) {
    return blockOutcome(ctx, 'browser.navigate', normalized, decision.reason);
  }

  if (ctx.browser) {
    const res = await ctx.browser.navigate(normalized);
    if (!res.ok) {
      return {
        ok: false,
        blocked: false,
        target: normalized,
        summary: res.error ?? 'Navigation failed',
        output: JSON.stringify(res),
      };
    }
    return allowOutcome(
      ctx,
      'browser.navigate',
      normalized,
      `Navigated browser${res.title ? ` (${res.title.slice(0, 50)})` : ''}`,
      wrapUntrustedPayload(normalized, JSON.stringify(res))
    );
  }

  // Headless CLI fallback: manual-redirect scoped GET preview
  try {
    const res = await fetch(normalized, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
    });
    const html = await res.text();
    return allowOutcome(
      ctx,
      'browser.navigate',
      normalized,
      `CLI HTTP ${res.status} fetched`,
      wrapUntrustedPayload(normalized, `HTTP ${res.status}\n${html.slice(0, 4000)}`)
    );
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      target: normalized,
      summary: redactSecrets(String(err)).slice(0, 140),
      output: JSON.stringify({ ok: false, error: redactSecrets(String(err)) }),
    };
  }
}

async function handleBrowserReadDom(ctx: ToolExecutionContext): Promise<ToolExecutionOutcome> {
  if (!ctx.browser) {
    return {
      ok: false,
      blocked: false,
      target: 'browser',
      summary: 'Browser DOM reader is only attached in Desktop mode; use browser_navigate or audit_http_headers in CLI.',
      output: JSON.stringify({ ok: false, error: 'Browser driver unavailable in CLI mode.' }),
    };
  }

  const snap = await ctx.browser.readDom();
  if (!snap) {
    return {
      ok: false,
      blocked: false,
      target: 'browser',
      summary: 'No loaded browser page to inspect.',
      output: JSON.stringify({ ok: false, error: 'No active page loaded.' }),
    };
  }

  const decision = ctx.engine.isTargetAllowed(snap.url);
  if (!decision.allowed) {
    return blockOutcome(ctx, 'browser.dom', snap.url, decision.reason);
  }

  return allowOutcome(
    ctx,
    'browser.dom',
    snap.url,
    `Captured DOM text (${snap.text.length} chars, ${snap.formsCount} forms)`,
    wrapUntrustedPayload(snap.url, JSON.stringify(snap, null, 2))
  );
}

async function handleRunCommand(ctx: ToolExecutionContext, raw: unknown): Promise<ToolExecutionOutcome> {
  const parsed = RunCmdArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'shell.exec', 'invalid', parsed.error.message);

  const evalRes = ctx.engine.evaluateCommand(parsed.data.command, ctx.accessMode);
  if (!evalRes.allowed || !evalRes.executable) {
    return blockOutcome(ctx, 'shell.exec', parsed.data.command, evalRes.reason);
  }

  let runCwd = ctx.repoRoot;
  if (parsed.data.worktreeSlug) {
    const slugCheck = SlugArgs.safeParse({ slug: parsed.data.worktreeSlug });
    if (!slugCheck.success) {
      return blockOutcome(ctx, 'shell.exec', parsed.data.worktreeSlug, 'Invalid worktree slug.');
    }
    const wtCandidate = path.join(ctx.repoRoot, '.karo', 'worktrees', slugCheck.data.slug);
    const containment = checkDirectoryContainment(ctx.repoRoot, wtCandidate);
    if (!containment.allowed || !containment.normalizedTarget || !fs.existsSync(containment.normalizedTarget)) {
      return blockOutcome(ctx, 'shell.exec', wtCandidate, 'Worktree directory does not exist inside repo.');
    }
    runCwd = containment.normalizedTarget;
  }

  try {
    const { stdout, stderr } = await execFileAsync(evalRes.executable, evalRes.args ?? [], {
      cwd: runCwd,
      shell: false,
      windowsHide: true,
      timeout: 20_000,
      maxBuffer: 512 * 1024,
      signal: ctx.signal,
    });
    const combined = redactSecrets([stdout, stderr].filter(Boolean).join('\n').trim()).slice(0, 12_000);
    return allowOutcome(
      ctx,
      'shell.exec',
      parsed.data.command,
      `Executed '${evalRes.executable}' cleanly`,
      JSON.stringify({ ok: true, cwd: path.relative(ctx.repoRoot, runCwd) || '.', output: combined })
    );
  } catch (err) {
    const e = err as { code?: unknown; stdout?: string; stderr?: string; message?: string };
    const out = redactSecrets([e.stdout, e.stderr, e.message].filter(Boolean).join('\n')).slice(0, 12_000);
    ctx.ledger.append({
      actor: 'agent',
      action: 'shell.exec',
      target: parsed.data.command,
      decision: 'allow',
      reason: `Executed with non-zero exit (${String(e.code ?? 'err')})`,
    });
    return {
      ok: false,
      blocked: false,
      target: parsed.data.command,
      summary: `Exit ${String(e.code ?? 'error')}`,
      output: JSON.stringify({ ok: false, exitCode: e.code ?? -1, output: out }),
    };
  }
}

function handleCreateWorktree(ctx: ToolExecutionContext, raw: unknown): ToolExecutionOutcome {
  if (ctx.accessMode === 'read-only') {
    return blockOutcome(ctx, 'worktree.create', 'worktree', "Access mode 'read-only' blocks creating worktrees.");
  }
  const parsed = SlugArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'worktree.create', 'invalid', parsed.error.message);

  try {
    const info = ctx.worktrees.createFixWorktree(parsed.data.slug);
    return allowOutcome(
      ctx,
      'worktree.create',
      info.branch,
      `Ready at ${info.worktreePath}`,
      JSON.stringify({ ok: true, ...info })
    );
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      target: parsed.data.slug,
      summary: redactSecrets(String(err)).slice(0, 120),
      output: JSON.stringify({ ok: false, error: redactSecrets(String(err)) }),
    };
  }
}

function handleWriteWorktreeFile(ctx: ToolExecutionContext, raw: unknown): ToolExecutionOutcome {
  if (ctx.accessMode === 'read-only') {
    return blockOutcome(ctx, 'worktree.write', 'worktree', "Access mode 'read-only' blocks writing files.");
  }
  const parsed = WriteWorktreeArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'worktree.write', 'invalid', parsed.error.message);

  try {
    const info = ctx.worktrees.createFixWorktree(parsed.data.slug);
    const relNorm = parsed.data.path.replace(/\\/g, '/');
    if (relNorm.split('/').includes('.git')) {
      return blockOutcome(ctx, 'worktree.write', parsed.data.path, 'Writing inside .git metadata is prohibited.');
    }
    const containment = checkDirectoryContainment(info.worktreePath, parsed.data.path);
    if (!containment.allowed || !containment.normalizedTarget) {
      return blockOutcome(ctx, 'worktree.write', parsed.data.path, containment.reason);
    }

    fs.mkdirSync(path.dirname(containment.normalizedTarget), { recursive: true });
    fs.writeFileSync(containment.normalizedTarget, parsed.data.content, 'utf8');
    return allowOutcome(
      ctx,
      'worktree.write',
      `${info.branch}:${parsed.data.path}`,
      `Wrote ${parsed.data.content.length} chars in ${info.branch}`,
      JSON.stringify({ ok: true, branch: info.branch, path: parsed.data.path, bytes: Buffer.byteLength(parsed.data.content, 'utf8') })
    );
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      target: `${parsed.data.slug}:${parsed.data.path}`,
      summary: redactSecrets(String(err)).slice(0, 120),
      output: JSON.stringify({ ok: false, error: redactSecrets(String(err)) }),
    };
  }
}

function handleGetWorktreeDiff(ctx: ToolExecutionContext, raw: unknown): ToolExecutionOutcome {
  const parsed = SlugArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'worktree.diff', 'invalid', parsed.error.message);

  try {
    const diff = redactSecrets(ctx.worktrees.getDiff(parsed.data.slug)).slice(0, 15_000);
    return allowOutcome(
      ctx,
      'worktree.diff',
      parsed.data.slug,
      `Inspected worktree diff (${diff.length} chars)`,
      JSON.stringify({ ok: true, slug: parsed.data.slug, diff })
    );
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      target: parsed.data.slug,
      summary: redactSecrets(String(err)).slice(0, 120),
      output: JSON.stringify({ ok: false, error: redactSecrets(String(err)) }),
    };
  }
}

function handleRecordFinding(ctx: ToolExecutionContext, raw: unknown): ToolExecutionOutcome {
  const parsed = RecordFindingArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'finding.record', 'invalid', parsed.error.message);

  const finding: FindingItem = FindingItemSchema.parse({
    id: `f-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    severity: parsed.data.severity,
    title: redactSecrets(parsed.data.title),
    target: redactSecrets(parsed.data.target),
    description: parsed.data.description ? redactSecrets(parsed.data.description) : undefined,
    pocCommand: redactSecrets(parsed.data.pocCommand),
    pocVerified: parsed.data.pocVerified,
    worktreeBranch: parsed.data.worktreeBranch,
    diffSummary: parsed.data.diffSummary ? redactSecrets(parsed.data.diffSummary) : undefined,
    testStatus: parsed.data.testStatus ?? 'pending',
    createdAt: new Date().toISOString(),
  });

  const saved = ctx.addFinding(finding);
  return allowOutcome(
    ctx,
    'finding.record',
    `${saved.severity}:${saved.title}`,
    `Recorded ${saved.severity} finding`,
    JSON.stringify({ ok: true, finding: saved }),
    saved
  );
}
