import { execFile } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';
import { z } from 'zod';
import {
  FindingItemSchema,
  type AccessMode,
  type BrowserCapability,
  type FindingItem,
  type HeaderAuditReport,
  type ScannerBinaries,
  type ScannerMode,
  type ScreenshotEgress,
} from '@shared/schemas';
import type { ToolDefinition } from '@core/ai/routerClient';
import type { AuditLedger } from '@core/audit/auditLedger';
import { ValidatingEgressProxy } from '@core/network/egressProxy';
import { formatPlaybooksForAgent } from '@core/playbooks/playbookStore';
import {
  fetchWithRedirectGuard,
  validateFrameOriginAccess,
  validateNavigationHop,
  validateSelector,
  type DnsLookupFn,
} from '@core/browser/navigationGuard';
import {
  EphemeralScreenshotStore,
  evaluateScreenshotEgress,
  MAX_SCREENSHOT_WIDTH,
} from '@core/browser/screenshotPolicy';
import type { WorktreeManager } from '@core/git/worktreeManager';
import type { ApprovalGate } from '@core/policy/approvalGate';
import { checkDirectoryContainment, type ScopeEngine } from '@core/scope/scopeEngine';
import {
  probeScannerVersion,
  resolveScannerBinary,
  runScannerProcess,
} from '@core/scanners/scannerRunner';
import {
  FFUF_LIMITS,
  NMAP_LIMITS,
  SCANNER_LIMITS,
  buildScannerArgs,
  clampScanOptions,
  expandBoundedPorts,
  isRepoScanner,
  normalizeFfufTarget,
  normalizeNmapTargets,
  normalizeRepoScanTargets,
  normalizeScanTarget,
  parseGitleaksJson,
  parseNmapXml,
  parseOsvJson,
  parseScannerJsonl,
  parseSemgrepJson,
  sanitizeSeverities,
  summarizeRepoScanRecords,
  summarizeScanRecords,
  type RepoScannerId,
  type ScanRecord,
  type ScannerId,
} from '@core/scanners/scannerPresets';
import { redactSecrets, redactUrl, wrapUntrustedPayload } from '@core/security/sanitizer';

const execFileAsync = promisify(execFile);

const SKIP_DIRS = new Set(['node_modules', '.git', '.karo', 'dist', 'out', 'release']);
const MAX_SEARCH_BYTES = 512 * 1024;

export interface MaskedInputEntry {
  name?: string;
  type: string;
  autocomplete?: string;
  hasValue: boolean;
  maskedValue: string;
}

export interface BrowserDomSnapshot {
  url: string;
  title: string;
  text: string;
  formsCount: number;
  links: string[];
  maskedInputs?: MaskedInputEntry[];
}

export interface ClickTargetInspection {
  found: boolean;
  currentUrl: string;
  frameOrigin?: string;
  isFormSubmit: boolean;
  isDestructive: boolean;
  label: string;
  tag?: string;
  inputType?: string;
  autocomplete?: string;
  visible?: boolean;
}

export type ScreenshotCaptureResult =
  | {
      ok: true;
      mimeType: 'image/jpeg' | 'image/png';
      base64: string;
      bytes: number;
      origin: string;
      maskedSecretCount: number;
    }
  | { ok: false; reason: string };

export interface BrowserDriver {
  navigate: (url: string) => Promise<{ ok: boolean; url: string; title?: string; error?: string }>;
  getCurrentUrl?: () => Promise<string | null>;
  readDom: () => Promise<BrowserDomSnapshot | null>;
  inspectTarget?: (selector: string, frameUrl?: string) => Promise<ClickTargetInspection>;
  click?: (selector: string, frameUrl?: string) => Promise<{ ok: boolean; urlAfter?: string; error?: string }>;
  typeSecret?: (selector: string, secretValue: string, frameUrl?: string) => Promise<{ ok: boolean; error?: string }>;
  captureScreenshot?: (opts: { maxWidth: number }) => Promise<ScreenshotCaptureResult>;
}

export interface ScannerExec {
  resolveBinary: typeof resolveScannerBinary;
  run: typeof runScannerProcess;
  probeVersion: typeof probeScannerVersion;
}

export interface ToolExecutionContext {
  repoRoot: string;
  accessMode: AccessMode;
  modelId?: string;
  browserCapability?: BrowserCapability;
  screenshotEgress?: ScreenshotEgress;
  cloudEgressOptedIn?: boolean;
  scannerMode?: ScannerMode;
  scannerBinaries?: ScannerBinaries;
  nucleiTemplatesDir?: string;
  ffufWordlistsDir?: string;
  semgrepRulesDir?: string;
  toolVersion?: string;
  /** Injection seam for scanner process execution; defaults to the real sandboxed runner. */
  scannerExec?: ScannerExec;
  onProxyStats?: (summary: {
    safeUrl: string;
    allowedCount: number;
    blockedCount: number;
    authDeniedCount: number;
  }) => void;
  verifyFindingPatch?: (input: {
    findingId: string;
    mode: 'baseline' | 'replay';
    accessMode: AccessMode;
    worktreeSlug?: string;
    actor?: string;
  }) => Promise<{ ok: boolean; blocked: boolean; finding: FindingItem; record?: { summary: string }; error?: string; nextCommand?: string }>;
  markFindingsPatchedForWorktree?: (slug: string) => void;
  /** Re-reads the live scope engine so a scope change during an approval prompt cannot be bypassed. */
  getEngine?: () => ScopeEngine;
  engine: ScopeEngine;
  ledger: AuditLedger;
  worktrees: WorktreeManager;
  auditHeaders: (url: string) => Promise<HeaderAuditReport>;
  addFinding: (finding: FindingItem) => FindingItem;
  approvalGate?: ApprovalGate;
  resolveSecretRef?: (ref: string) => string | undefined;
  screenshotStore?: EphemeralScreenshotStore;
  dnsLookup?: DnsLookupFn;
  fetchFn?: typeof fetch;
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
  imageAttachment?: { mimeType: 'image/jpeg' | 'image/png'; base64: string };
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
          worktreeSlug: { type: 'string' },
          diffSummary: { type: 'string' },
          testStatus: { type: 'string', enum: ['pending', 'passed', 'failed'] },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'verify_finding_patch',
      description: 'Deterministically execute baseline or post-patch replay verification (http_poc or worktree_command) for a recorded finding.',
      parameters: {
        type: 'object',
        required: ['findingId', 'mode'],
        properties: {
          findingId: { type: 'string', description: 'Target finding ID in .karo/findings.json.' },
          mode: { type: 'string', enum: ['baseline', 'replay'] },
          worktreeSlug: { type: 'string', description: 'Optional isolated worktree slug (karo/fix-<slug>).' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'search_playbooks',
      description: 'Search read-only verified fix playbooks under .karo/playbooks/verified for proven remediation patterns.',
      parameters: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Optional keyword filter.' },
          maxResults: { type: 'number', description: 'Maximum playbook excerpts to return (1-10, default 5).' },
        },
      },
    },
  },
];

export const KARO_INTERACTIVE_BROWSER_TOOLS: ToolDefinition[] = [
  {
    type: 'function',
    function: {
      name: 'browser_click',
      description: 'Click an element matching a safe CSS selector in the scoped browser (subject to ApprovalGate and scope/iframe checks).',
      parameters: {
        type: 'object',
        required: ['selector'],
        properties: {
          selector: { type: 'string', description: 'Safe CSS selector (1-200 chars, no script/metacharacters).' },
          frameUrl: { type: 'string', description: 'Optional iframe URL if targeting an embedded frame.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'browser_type',
      description: 'Inject a vault-backed secretRef into a form field by CSS selector (plaintext secrets are never passed or returned).',
      parameters: {
        type: 'object',
        required: ['selector', 'secretRef'],
        properties: {
          selector: { type: 'string', description: 'Safe CSS selector for the input element.' },
          secretRef: { type: 'string', description: 'Named secret identifier in KeyVault (no raw passwords).' },
          frameUrl: { type: 'string', description: 'Optional iframe URL if targeting an embedded frame.' },
        },
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'browser_screenshot',
      description: 'Capture a secret-masked screenshot of the scoped viewport governed by screenshotEgress policy and ApprovalGate.',
      parameters: {
        type: 'object',
        properties: {
          deliverToModel: { type: 'boolean', description: 'True to attach masked pixels to model context (requires local-vision or confirmed cloud-opt-in).' },
        },
      },
    },
  },
];

export const KARO_SCANNER_TOOLS: ToolDefinition[] = [
  {
    type: 'function',
    function: {
      name: 'run_scoped_scanner',
      description:
        'Run the operator-configured httpx or nuclei preset against authorized targets. No flags are accepted from the model: rate and timeout are clamped, targets are scope- and DNS-revalidated before launch, redirects and Interactsh are disabled, and off-scope results are withheld. Each run requires explicit operator approval.',
      parameters: {
        type: 'object',
        required: ['scanner', 'targets'],
        properties: {
          scanner: {
            type: 'string',
            enum: ['httpx', 'nuclei', 'ffuf', 'nmap', 'semgrep', 'gitleaks', 'osv'],
            description: 'Preset identifier.',
          },
          targets: {
            type: 'array',
            items: { type: 'string' },
            description: `1-${SCANNER_LIMITS.maxTargets} authorized URLs/hosts/CIDRs (HTTP/nmap) or repo-contained relative paths (semgrep/gitleaks/osv).`,
          },
          rateLimit: {
            type: 'number',
            description: `Requests per second (1-${SCANNER_LIMITS.maxRateLimit}, clamped server-side; ffuf capped at ${FFUF_LIMITS.maxRateLimit}).`,
          },
          timeoutSec: {
            type: 'number',
            description: `Per-request timeout in seconds (${SCANNER_LIMITS.minTimeoutSec}-${SCANNER_LIMITS.maxTimeoutSec}, clamped).`,
          },
          severities: {
            type: 'array',
            items: { type: 'string', enum: ['info', 'low', 'medium', 'high', 'critical'] },
            description: 'nuclei only; defaults to all severities.',
          },
          wordlist: {
            type: 'string',
            description: 'ffuf only; relative filename inside configured ffufWordlistsDir (<= 5000 lines, non-symlink).',
          },
          ports: {
            type: 'string',
            description: `nmap only; bounded comma-separated ports/ranges (total expanded ports <= ${NMAP_LIMITS.maxPorts}).`,
          },
        },
      },
    },
  },
];

export function getActiveKaroTools(
  capability: BrowserCapability = 'read-only',
  opts: { scannerMode?: ScannerMode } = {}
): ToolDefinition[] {
  const tools = capability === 'interactive' ? [...KARO_TOOLS, ...KARO_INTERACTIVE_BROWSER_TOOLS] : [...KARO_TOOLS];
  if (opts.scannerMode === 'presets') tools.push(...KARO_SCANNER_TOOLS);
  return tools;
}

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

const ClickArgs = z
  .object({
    selector: z.string().min(1).max(200),
    frameUrl: z.string().optional(),
  })
  .strict();

const TypeSecretArgs = z
  .object({
    selector: z.string().min(1).max(200),
    secretRef: z.string().min(2).max(64).regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/),
    frameUrl: z.string().optional(),
  })
  .strict();

const ScreenshotArgs = z
  .object({
    deliverToModel: z.boolean().optional(),
  })
  .strict();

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
  worktreeSlug: z.string().min(2).max(48).optional(),
  diffSummary: z.string().max(500).optional(),
  testStatus: FindingItemSchema.shape.testStatus.optional(),
});

const VerifyFindingArgs = z
  .object({
    findingId: z.string().min(1).max(120),
    mode: z.enum(['baseline', 'replay']),
    worktreeSlug: z.string().min(2).max(48).optional(),
  })
  .strict();

const SearchPlaybooksArgs = z
  .object({
    query: z.string().max(120).optional(),
    maxResults: z.number().int().min(1).max(10).optional(),
  })
  .strict();

const ScanArgs = z
  .object({
    scanner: z.enum(['httpx', 'nuclei', 'ffuf', 'nmap', 'semgrep', 'gitleaks', 'osv']),
    targets: z
      .array(z.string().min(1).max(SCANNER_LIMITS.maxTargetLength))
      .min(1)
      .max(SCANNER_LIMITS.maxTargets),
    rateLimit: z.number().int().min(1).max(SCANNER_LIMITS.maxRateLimit).optional(),
    timeoutSec: z
      .number()
      .int()
      .min(SCANNER_LIMITS.minTimeoutSec)
      .max(SCANNER_LIMITS.maxTimeoutSec)
      .optional(),
    severities: z
      .array(z.enum(['info', 'low', 'medium', 'high', 'critical']))
      .min(1)
      .max(5)
      .optional(),
    wordlist: z.string().min(1).max(200).optional(),
    ports: z.string().min(1).max(200).optional(),
  })
  .strict();

function blockOutcome(ctx: ToolExecutionContext, action: string, target: string, reason: string): ToolExecutionOutcome {
  const safeTarget = redactUrl(target);
  const safeReason = redactUrl(reason);
  ctx.ledger.append({
    actor: 'agent',
    action,
    target: safeTarget,
    decision: 'block',
    reason: safeReason,
  });
  return {
    ok: false,
    blocked: true,
    target: safeTarget,
    summary: safeReason,
    output: JSON.stringify({ ok: false, blocked: true, error: safeReason }),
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
  const safeTarget = redactUrl(target);
  const safeSummary = redactUrl(summary);
  ctx.ledger.append({
    actor: 'agent',
    action,
    target: safeTarget,
    decision: 'allow',
    reason: safeSummary,
  });
  return { ok: true, blocked: false, target: safeTarget, summary: safeSummary, output: redactSecrets(output), findingAdded };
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
    case 'browser_click':
      return handleBrowserClick(ctx, parsedJson);
    case 'browser_type':
      return handleBrowserType(ctx, parsedJson);
    case 'browser_screenshot':
      return handleBrowserScreenshot(ctx, parsedJson);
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
    case 'verify_finding_patch':
      return handleVerifyFindingPatch(ctx, parsedJson);
    case 'search_playbooks':
      return handleSearchPlaybooks(ctx, parsedJson);
    case 'run_scoped_scanner':
      return handleRunScopedScanner(ctx, parsedJson);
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
    const safeUrl = redactUrl(parsed.data.url);
    const safeReport = { ...report, url: redactUrl(report.url) };
    return allowOutcome(
      ctx,
      'http.headers',
      safeUrl,
      `Header audit score ${report.score}%`,
      wrapUntrustedPayload(safeUrl, JSON.stringify(safeReport, null, 2))
    );
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      target: redactUrl(parsed.data.url),
      summary: redactSecrets(String(err)).slice(0, 140),
      output: JSON.stringify({ ok: false, error: redactSecrets(String(err)) }),
    };
  }
}

async function handleBrowserNavigate(ctx: ToolExecutionContext, raw: unknown): Promise<ToolExecutionOutcome> {
  const parsed = UrlArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'browser.navigate', 'invalid', parsed.error.message);

  const rawInput = parsed.data.url.trim();
  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawInput);
  const candidateUrl = hasExplicitScheme ? rawInput : `https://${rawInput}`;

  const hopCheck = await validateNavigationHop(candidateUrl, ctx.engine, ctx.dnsLookup);
  if (!hopCheck.allowed || !hopCheck.origin) {
    return blockOutcome(ctx, 'browser.navigate', candidateUrl, hopCheck.reason);
  }

  // Cross-origin navigation requires explicit interactive approval when transitioning from a loaded origin.
  const prevUrl = ctx.browser?.getCurrentUrl ? await ctx.browser.getCurrentUrl() : null;
  let prevOrigin: string | null = null;
  if (prevUrl && prevUrl !== 'about:blank') {
    try {
      prevOrigin = new URL(prevUrl).origin;
    } catch {
      prevOrigin = null;
    }
  }
  if (prevOrigin && prevOrigin !== hopCheck.origin && ctx.approvalGate) {
    const approval = await ctx.approvalGate.requestApproval({
      origin: hopCheck.origin,
      actionClass: 'navigate',
      riskClass: 'read',
      summary: `Cross-origin navigation from ${prevOrigin} to ${hopCheck.origin}`,
    });
    if (!approval.approved) {
      return blockOutcome(ctx, 'browser.navigate', candidateUrl, approval.reason);
    }
  }

  if (ctx.browser) {
    const res = await ctx.browser.navigate(candidateUrl);
    const safeUrl = redactUrl(res.url);
    const safeRes = {
      ok: res.ok,
      url: safeUrl,
      title: res.title ? redactSecrets(res.title) : undefined,
      error: res.error ? redactSecrets(res.error) : undefined,
    };
    if (!res.ok) {
      return {
        ok: false,
        blocked: false,
        target: redactUrl(candidateUrl),
        summary: safeRes.error ?? 'Navigation failed',
        output: JSON.stringify(safeRes),
      };
    }
    const postCheck = await validateNavigationHop(res.url, ctx.engine, ctx.dnsLookup);
    if (!postCheck.allowed) {
      return blockOutcome(ctx, 'browser.navigate', res.url, postCheck.reason);
    }
    return allowOutcome(
      ctx,
      'browser.navigate',
      redactUrl(candidateUrl),
      `Navigated browser${safeRes.title ? ` (${safeRes.title.slice(0, 50)})` : ''}`,
      wrapUntrustedPayload(redactUrl(candidateUrl), JSON.stringify(safeRes))
    );
  }

  // Headless CLI fallback: manual-redirect scoped GET preview (<=5 hops, DNS/CIDR verified at each hop)
  try {
    const { response, finalUrl, hops } = await fetchWithRedirectGuard(candidateUrl, ctx.engine, ctx.ledger, {
      fetchFn: ctx.fetchFn,
      dnsLookup: ctx.dnsLookup,
      maxHops: 5,
      timeoutMs: 10_000,
    });
    const html = await response.text();
    return allowOutcome(
      ctx,
      'browser.navigate',
      redactUrl(finalUrl),
      `CLI HTTP ${response.status} fetched (${hops} redirect hops)`,
      wrapUntrustedPayload(redactUrl(finalUrl), `HTTP ${response.status}\n${html.slice(0, 4000)}`)
    );
  } catch (err) {
    const msg = redactSecrets(String(err));
    const isBlocked = msg.toLowerCase().includes('scope blocked') || msg.toLowerCase().includes('redirect');
    return {
      ok: false,
      blocked: isBlocked,
      target: redactUrl(candidateUrl),
      summary: msg.slice(0, 140),
      output: JSON.stringify({ ok: false, blocked: isBlocked, error: msg }),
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

  const hopDecision = await validateNavigationHop(snap.url, ctx.engine, ctx.dnsLookup);
  if (!hopDecision.allowed) {
    return blockOutcome(ctx, 'browser.dom', snap.url, hopDecision.reason);
  }

  const safeUrl = redactUrl(snap.url);
  // Enforce default masking on all captured input fields regardless of driver source.
  const safeSnapshot: BrowserDomSnapshot = {
    url: safeUrl,
    title: redactSecrets(snap.title),
    text: redactSecrets(snap.text),
    formsCount: snap.formsCount,
    links: snap.links.slice(0, 20).map((link) => redactUrl(link)),
    maskedInputs: (snap.maskedInputs ?? []).map((inp) => ({
      name: inp.name,
      type: inp.type,
      autocomplete: inp.autocomplete,
      hasValue: inp.hasValue,
      maskedValue: inp.hasValue ? '[MASKED]' : '',
    })),
  };

  return allowOutcome(
    ctx,
    'browser.dom',
    safeUrl,
    `Captured DOM text (${safeSnapshot.text.length} chars, ${safeSnapshot.formsCount} forms, ${safeSnapshot.maskedInputs?.length ?? 0} masked inputs)`,
    wrapUntrustedPayload(safeUrl, JSON.stringify(safeSnapshot, null, 2))
  );
}

async function handleBrowserClick(ctx: ToolExecutionContext, raw: unknown): Promise<ToolExecutionOutcome> {
  if ((ctx.browserCapability ?? 'read-only') !== 'interactive') {
    return blockOutcome(
      ctx,
      'browser.click',
      'policy',
      "Browser capability is 'read-only'; enable 'interactive' capability in Scope policy to permit clicks."
    );
  }
  const parsed = ClickArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'browser.click', 'invalid', parsed.error.message);

  const selCheck = validateSelector(parsed.data.selector);
  if (!selCheck.ok) return blockOutcome(ctx, 'browser.click', parsed.data.selector, selCheck.reason);

  if (!ctx.browser?.click || !ctx.browser?.inspectTarget) {
    return {
      ok: false,
      blocked: false,
      target: selCheck.selector,
      summary: 'Interactive browser driver is unavailable.',
      output: JSON.stringify({ ok: false, error: 'Interactive browser driver unavailable.' }),
    };
  }

  const inspected = await ctx.browser.inspectTarget(selCheck.selector, parsed.data.frameUrl);
  if (!inspected.found) {
    return {
      ok: false,
      blocked: false,
      target: selCheck.selector,
      summary: `Element not found: ${selCheck.selector}`,
      output: JSON.stringify({ ok: false, error: `Element matching selector not found.` }),
    };
  }

  const mainHop = await validateNavigationHop(inspected.currentUrl, ctx.engine, ctx.dnsLookup);
  if (!mainHop.allowed || !mainHop.origin) {
    return blockOutcome(ctx, 'browser.click', inspected.currentUrl, mainHop.reason);
  }

  let frameOrigin: string | undefined = inspected.frameOrigin;
  if (parsed.data.frameUrl || (inspected.frameOrigin && inspected.frameOrigin !== mainHop.origin)) {
    const targetFrame = parsed.data.frameUrl ?? inspected.frameOrigin!;
    const frameCheck = await validateFrameOriginAccess(inspected.currentUrl, targetFrame, ctx.engine, ctx.dnsLookup);
    if (!frameCheck.allowed) {
      return blockOutcome(ctx, 'browser.click', targetFrame, frameCheck.reason);
    }
    frameOrigin = frameCheck.isCrossOrigin ? frameCheck.frameOrigin : undefined;
  }

  const actionClass = inspected.isFormSubmit ? 'submit' : 'click';
  const riskClass = inspected.isDestructive ? 'destructive' : inspected.isFormSubmit ? 'submit' : 'read';

  if (!ctx.approvalGate) {
    return blockOutcome(ctx, 'browser.click', mainHop.origin, 'ApprovalGate required for browser_click; denied fail-closed.');
  }

  const approval = await ctx.approvalGate.requestApproval({
    origin: mainHop.origin,
    actionClass,
    riskClass,
    selector: selCheck.selector,
    frameOrigin,
    fieldMeta: inspected.tag
      ? {
          tag: inspected.tag,
          type: inspected.inputType,
          autocomplete: inspected.autocomplete,
          visible: inspected.visible ?? true,
          frameOrigin,
        }
      : undefined,
    summary: `Click '${selCheck.selector}' (${inspected.label.slice(0, 60) || actionClass})`,
  });
  if (!approval.approved) {
    return blockOutcome(ctx, 'browser.click', mainHop.origin, approval.reason);
  }

  const clickRes = await ctx.browser.click(selCheck.selector, parsed.data.frameUrl);
  if (!clickRes.ok) {
    const safeErr = redactSecrets(clickRes.error ?? 'Click failed');
    return {
      ok: false,
      blocked: false,
      target: selCheck.selector,
      summary: safeErr,
      output: JSON.stringify({ ok: false, error: safeErr }),
    };
  }
  if (clickRes.urlAfter) {
    const postHop = await validateNavigationHop(clickRes.urlAfter, ctx.engine, ctx.dnsLookup);
    if (!postHop.allowed) {
      return blockOutcome(ctx, 'browser.click', clickRes.urlAfter, postHop.reason);
    }
  }

  return allowOutcome(
    ctx,
    'browser.click',
    `${mainHop.origin} (${selCheck.selector})`,
    `Clicked '${selCheck.selector}' (${riskClass})`,
    JSON.stringify({ ok: true, selector: selCheck.selector, urlAfter: redactUrl(clickRes.urlAfter ?? inspected.currentUrl) })
  );
}

async function handleBrowserType(ctx: ToolExecutionContext, raw: unknown): Promise<ToolExecutionOutcome> {
  if ((ctx.browserCapability ?? 'read-only') !== 'interactive') {
    return blockOutcome(
      ctx,
      'browser.type',
      'policy',
      "Browser capability is 'read-only'; enable 'interactive' capability in Scope policy to permit credential typing."
    );
  }

  const parsed = TypeSecretArgs.safeParse(raw);
  if (!parsed.success) {
    return blockOutcome(ctx, 'browser.type', 'invalid', 'browser_type accepts selector and secretRef only (plaintext strings rejected).');
  }

  const selCheck = validateSelector(parsed.data.selector);
  if (!selCheck.ok) return blockOutcome(ctx, 'browser.type', parsed.data.selector, selCheck.reason);

  if (!ctx.browser?.typeSecret || !ctx.browser?.inspectTarget) {
    return {
      ok: false,
      blocked: false,
      target: selCheck.selector,
      summary: 'Interactive browser driver is unavailable.',
      output: JSON.stringify({ ok: false, error: 'Interactive browser driver unavailable.' }),
    };
  }

  const inspected = await ctx.browser.inspectTarget(selCheck.selector, parsed.data.frameUrl);
  if (!inspected.found) {
    return {
      ok: false,
      blocked: false,
      target: selCheck.selector,
      summary: `Input element not found: ${selCheck.selector}`,
      output: JSON.stringify({ ok: false, error: 'Input element not found.' }),
    };
  }

  const mainHop = await validateNavigationHop(inspected.currentUrl, ctx.engine, ctx.dnsLookup);
  if (!mainHop.allowed || !mainHop.origin) {
    return blockOutcome(ctx, 'browser.type', inspected.currentUrl, mainHop.reason);
  }

  let frameOrigin: string | undefined = inspected.frameOrigin;
  if (parsed.data.frameUrl || (inspected.frameOrigin && inspected.frameOrigin !== mainHop.origin)) {
    const targetFrame = parsed.data.frameUrl ?? inspected.frameOrigin!;
    const frameCheck = await validateFrameOriginAccess(inspected.currentUrl, targetFrame, ctx.engine, ctx.dnsLookup);
    if (!frameCheck.allowed) {
      return blockOutcome(ctx, 'browser.type', targetFrame, frameCheck.reason);
    }
    frameOrigin = frameCheck.isCrossOrigin ? frameCheck.frameOrigin : undefined;
  }

  if (!ctx.approvalGate) {
    return blockOutcome(ctx, 'browser.type', mainHop.origin, 'ApprovalGate required for browser_type; denied fail-closed.');
  }

  const approval = await ctx.approvalGate.requestApproval({
    origin: mainHop.origin,
    actionClass: 'type',
    riskClass: 'credential',
    selector: selCheck.selector,
    frameOrigin,
    fieldMeta: {
      tag: inspected.tag ?? 'input',
      type: inspected.inputType,
      autocomplete: inspected.autocomplete,
      visible: inspected.visible ?? true,
      frameOrigin,
      note: 'Residual risk: once typed, the active page DOM can read this field value.',
    },
    summary: `Inject vault secretRef '${parsed.data.secretRef}' into '${selCheck.selector}'`,
  });
  if (!approval.approved) {
    return blockOutcome(ctx, 'browser.type', mainHop.origin, approval.reason);
  }

  // Re-query and verify element identity/visibility immediately before resolving & injecting secret
  const recheck = await ctx.browser.inspectTarget(selCheck.selector, parsed.data.frameUrl);
  if (
    !recheck.found ||
    recheck.currentUrl !== inspected.currentUrl ||
    recheck.tag !== inspected.tag ||
    recheck.inputType !== inspected.inputType ||
    recheck.visible === false
  ) {
    return blockOutcome(
      ctx,
      'browser.type',
      mainHop.origin,
      'Target input changed, disappeared, or became hidden between approval and injection; aborted fail-closed.'
    );
  }

  const secretValue = ctx.resolveSecretRef?.(parsed.data.secretRef);
  if (!secretValue) {
    return blockOutcome(ctx, 'browser.type', parsed.data.secretRef, `Vault secretRef '${parsed.data.secretRef}' is not configured.`);
  }

  try {
    const typed = await ctx.browser.typeSecret(selCheck.selector, secretValue, parsed.data.frameUrl);
    if (!typed.ok) {
      return {
        ok: false,
        blocked: false,
        target: `${mainHop.origin}:${selCheck.selector}`,
        summary: 'Failed to inject vault secret into target field.',
        output: JSON.stringify({ ok: false, error: 'Secret injection failed without echoing value.' }),
      };
    }
  } catch {
    return {
      ok: false,
      blocked: false,
      target: `${mainHop.origin}:${selCheck.selector}`,
      summary: 'Secret injection failed without echoing value.',
      output: JSON.stringify({ ok: false, error: 'Secret injection error (value suppressed).' }),
    };
  }

  return allowOutcome(
    ctx,
    'browser.type',
    `${mainHop.origin} (${selCheck.selector} <- secretRef:${parsed.data.secretRef})`,
    `Injected vault secretRef '${parsed.data.secretRef}'`,
    JSON.stringify({ ok: true, selector: selCheck.selector, secretRef: parsed.data.secretRef, masked: true })
  );
}

async function handleBrowserScreenshot(ctx: ToolExecutionContext, raw: unknown): Promise<ToolExecutionOutcome> {
  const parsed = ScreenshotArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'browser.screenshot', 'invalid', parsed.error.message);

  const deliverToModel = parsed.data.deliverToModel ?? false;
  const egressMode = ctx.screenshotEgress ?? 'deny';
  const modelId = ctx.modelId ?? 'unknown';

  if (deliverToModel) {
    const egressDecision = evaluateScreenshotEgress(egressMode, modelId, Boolean(ctx.cloudEgressOptedIn));
    if (!egressDecision.allowedForModel) {
      return blockOutcome(ctx, 'browser.screenshot', egressMode, egressDecision.reason);
    }
  }

  if (!ctx.browser?.captureScreenshot || !ctx.browser?.getCurrentUrl) {
    return {
      ok: false,
      blocked: false,
      target: 'browser',
      summary: 'Browser screenshot capture unavailable in CLI mode.',
      output: JSON.stringify({ ok: false, error: 'Browser screenshot unavailable.' }),
    };
  }

  const currentUrl = await ctx.browser.getCurrentUrl();
  if (!currentUrl || currentUrl === 'about:blank') {
    return {
      ok: false,
      blocked: false,
      target: 'browser',
      summary: 'No active page loaded to screenshot.',
      output: JSON.stringify({ ok: false, error: 'No active page.' }),
    };
  }

  const hopCheck = await validateNavigationHop(currentUrl, ctx.engine, ctx.dnsLookup);
  if (!hopCheck.allowed || !hopCheck.origin) {
    return blockOutcome(ctx, 'browser.screenshot', currentUrl, hopCheck.reason);
  }

  if (!ctx.approvalGate) {
    return blockOutcome(ctx, 'browser.screenshot', hopCheck.origin, 'ApprovalGate required for browser_screenshot; denied fail-closed.');
  }

  const approval = await ctx.approvalGate.requestApproval({
    origin: hopCheck.origin,
    actionClass: 'screenshot',
    riskClass: 'egress',
    summary: deliverToModel
      ? `Capture secret-masked screenshot (${egressMode}) for ${modelId}`
      : 'Capture local UI-only screenshot handle (zero model egress)',
  });
  if (!approval.approved) {
    return blockOutcome(ctx, 'browser.screenshot', hopCheck.origin, approval.reason);
  }

  const captured = await ctx.browser.captureScreenshot({ maxWidth: MAX_SCREENSHOT_WIDTH });
  if (!captured.ok) {
    return blockOutcome(ctx, 'browser.screenshot', hopCheck.origin, captured.reason);
  }

  const store = ctx.screenshotStore ?? new EphemeralScreenshotStore();
  const handle = store.put({
    mimeType: captured.mimeType,
    base64: captured.base64,
    bytes: captured.bytes,
    origin: captured.origin,
    maskedSecretCount: captured.maskedSecretCount,
  });

  const payload = JSON.stringify({
    ok: true,
    handleId: handle.id,
    mimeType: handle.mimeType,
    bytes: handle.bytes,
    origin: handle.origin,
    maskedSecretCount: handle.maskedSecretCount,
    deliveredToModel: deliverToModel,
  });

  ctx.ledger.append({
    actor: 'agent',
    action: 'browser.screenshot',
    target: `${handle.origin} (${egressMode}, model=${deliverToModel ? modelId : 'ui-only'})`,
    decision: 'allow',
    reason: `Captured handle ${handle.id} (${handle.bytes} bytes, masked=${handle.maskedSecretCount}).`,
  });

  return {
    ok: true,
    blocked: false,
    target: handle.origin,
    summary: `Screenshot ${handle.id} (${Math.round(handle.bytes / 1024)} KB, ${handle.maskedSecretCount} fields masked)`,
    output: payload,
    imageAttachment: deliverToModel ? { mimeType: handle.mimeType, base64: handle.base64 } : undefined,
  };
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
    if (ctx.worktrees.hasDiffChanges(parsed.data.slug)) {
      ctx.markFindingsPatchedForWorktree?.(parsed.data.slug);
    }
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
    // Never allow LLM self-attestation; deterministic verify_finding_patch owns verification state.
    pocVerified: false,
    verificationStatus: 'open',
    worktreeBranch: parsed.data.worktreeBranch,
    worktreeSlug: parsed.data.worktreeSlug ?? parsed.data.worktreeBranch?.replace(/^karo\/fix-/, ''),
    diffSummary: parsed.data.diffSummary ? redactSecrets(parsed.data.diffSummary) : undefined,
    testStatus: 'pending',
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

async function handleVerifyFindingPatch(ctx: ToolExecutionContext, raw: unknown): Promise<ToolExecutionOutcome> {
  const parsed = VerifyFindingArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'verify.patch', 'invalid', parsed.error.message);
  if (!ctx.verifyFindingPatch) {
    return blockOutcome(ctx, 'verify.patch', parsed.data.findingId, 'Deterministic verification runner unavailable in this context.');
  }

  const outcome = await ctx.verifyFindingPatch({
    findingId: parsed.data.findingId,
    mode: parsed.data.mode,
    accessMode: ctx.accessMode,
    worktreeSlug: parsed.data.worktreeSlug,
    actor: 'agent',
  });
  if (outcome.blocked) {
    return blockOutcome(ctx, `verify.${parsed.data.mode}`, parsed.data.findingId, outcome.error ?? 'Verification blocked.');
  }
  const summary = `${parsed.data.findingId} -> ${outcome.finding.verificationStatus} (${outcome.record?.summary ?? ''})`;
  return {
    ok: outcome.ok,
    blocked: false,
    target: parsed.data.findingId,
    summary: redactSecrets(summary),
    output: redactSecrets(JSON.stringify(outcome)),
  };
}

function handleSearchPlaybooks(ctx: ToolExecutionContext, raw: unknown): ToolExecutionOutcome {
  const parsed = SearchPlaybooksArgs.safeParse(raw);
  if (!parsed.success) return blockOutcome(ctx, 'playbook.search', 'invalid', parsed.error.message);
  const payload = formatPlaybooksForAgent(ctx.repoRoot, parsed.data.query, parsed.data.maxResults ?? 5);
  return allowOutcome(
    ctx,
    'playbook.search',
    parsed.data.query ?? '*',
    'Searched verified remediation playbooks.',
    payload
  );
}

interface ProxySummary {
  safeUrl: string;
  allowedCount: number;
  blockedCount: number;
  authDeniedCount: number;
}

async function withScopedEgressProxy<T>(
  ctx: ToolExecutionContext,
  fn: (proxyEnv: Record<string, string>) => Promise<T>
): Promise<{ result: T; proxySummary: ProxySummary }> {
  const proxy = new ValidatingEgressProxy({
    getEngine: () => ctx.getEngine?.() ?? ctx.engine,
    ledger: ctx.ledger,
    dnsLookup: ctx.dnsLookup,
  });
  await proxy.start();
  try {
    const result = await fn(proxy.proxyEnv());
    const proxySummary: ProxySummary = { safeUrl: proxy.safeUrl, ...proxy.getStats() };
    ctx.onProxyStats?.(proxySummary);
    return { result, proxySummary };
  } finally {
    await proxy.close();
  }
}

async function runRepoScopedScanner(
  ctx: ToolExecutionContext,
  scanner: RepoScannerId,
  rawTargets: string[],
  timeoutSec: number,
  rateLimit: number,
  severities: ReturnType<typeof sanitizeSeverities>,
  exec: ScannerExec,
  binaryPath: string,
  binarySha256: string,
  binaryBytes: number
): Promise<ToolExecutionOutcome> {
  const norm = normalizeRepoScanTargets(rawTargets, ctx.repoRoot);
  if (!norm.ok) return blockOutcome(ctx, 'scan.run', scanner, norm.reason);

  let templatesDir: string | undefined;
  if (scanner === 'semgrep') {
    templatesDir = ctx.semgrepRulesDir;
    if (!templatesDir || !path.isAbsolute(templatesDir)) {
      return blockOutcome(ctx, 'scan.run', 'semgrep', 'semgrep requires an absolute local semgrepRulesDir (no remote rules/telemetry).');
    }
    let st: fs.Stats;
    try {
      st = fs.lstatSync(templatesDir);
    } catch {
      return blockOutcome(ctx, 'scan.run', 'semgrep', `semgrepRulesDir not found: '${templatesDir}'.`);
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      return blockOutcome(ctx, 'scan.run', 'semgrep', `semgrepRulesDir must be a non-symlink directory.`);
    }
  }

  const origin = 'workspace://repo-scan';
  if (!ctx.approvalGate) {
    return blockOutcome(ctx, 'scan.run', origin, 'ApprovalGate required for repo scanning; denied fail-closed.');
  }
  const approval = await ctx.approvalGate.requestApproval({
    origin,
    actionClass: 'scan',
    riskClass: 'scan',
    summary: `Run ${scanner} against repo path(s): ${norm.targets.map((t) => t.relPath).join(', ')}`,
  });
  if (!approval.approved) return blockOutcome(ctx, 'scan.run', origin, approval.reason);

  const runId = `scan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const runDir = path.join(ctx.repoRoot, '.karo', 'evidence', 'scans', runId);
  fs.mkdirSync(runDir, { recursive: true });
  const repoArgs = norm.targets.map((t) => t.absPath);
  const osvIsFile = scanner === 'osv' && norm.targets.length === 1 && norm.targets[0]!.isFile;
  const args = buildScannerArgs(scanner, {
    targetFile: repoArgs[0]!,
    rateLimit,
    timeoutSec,
    severities,
    templatesDir,
    repoTargets: repoArgs,
    osvIsFile,
  });

  const version = await exec.probeVersion(binaryPath, scanner);
  ctx.ledger.append({
    actor: 'agent',
    action: 'scan.start',
    target: origin,
    decision: 'allow',
    reason: `runId=${runId} ${scanner} ${version} binarySha256=${binarySha256.slice(0, 16)} paths=${norm.targets.length}`,
  });

  const result = await exec.run({
    binaryPath,
    args,
    cwd: runDir,
    timeoutMs: SCANNER_LIMITS.defaultProcessTimeoutMs,
    signal: ctx.signal,
  });

  const parsedOutput =
    scanner === 'semgrep'
      ? parseSemgrepJson(result.stdout, ctx.repoRoot)
      : scanner === 'gitleaks'
        ? parseGitleaksJson(result.stdout, ctx.repoRoot)
        : parseOsvJson(result.stdout, ctx.repoRoot);
  const summary = summarizeRepoScanRecords(parsedOutput.records, ctx.repoRoot);
  const relativeRunDir = path.relative(ctx.repoRoot, runDir).replace(/\\/g, '/');

  fs.writeFileSync(
    path.join(runDir, 'command.json'),
    JSON.stringify(
      {
        scanner,
        binaryName: path.basename(binaryPath),
        binarySha256,
        binaryBytes,
        version,
        paths: norm.targets.map((t) => t.relPath),
        exitCode: result.exitCode,
        timedOut: result.timedOut,
        aborted: result.aborted,
        outputCapExceeded: result.outputCapExceeded,
      },
      null,
      2
    ),
    'utf8'
  );
  fs.writeFileSync(path.join(runDir, 'results.jsonl'), parsedOutput.records.map((r) => r.raw).join('\n'), 'utf8');
  fs.writeFileSync(path.join(runDir, 'results.json'), JSON.stringify(summary, null, 2), 'utf8');
  fs.writeFileSync(path.join(runDir, 'stderr.log'), redactSecrets(result.stderr).slice(0, SCANNER_LIMITS.maxStderrBytes), 'utf8');

  const failReason = result.spawnError
    ? `spawn error: ${result.spawnError}`
    : result.timedOut
      ? 'process timed out and was killed'
      : result.aborted
        ? 'process aborted by operator'
        : result.outputCapExceeded
          ? 'output cap exceeded and process was killed'
          : undefined;
  if (failReason) {
    return { ok: false, blocked: false, target: origin, summary: failReason, output: JSON.stringify({ ok: false, error: failReason, runId, evidence: relativeRunDir }) };
  }
  return allowOutcome(
    ctx,
    'scan.run',
    origin,
    `${scanner} run ${runId}: ${summary.results.length} contained repo finding(s)`,
    JSON.stringify({ ok: true, scanner, version, runId, evidence: relativeRunDir, results: summary.results, outOfScopeCount: summary.outOfScopeCount, omittedCount: summary.omittedCount })
  );
}

function resolveContainedWordlist(
  wordlistsDir: string | undefined,
  rawWordlist: string
): { ok: true; path: string; lines: number } | { ok: false; reason: string } {
  if (!wordlistsDir) {
    return {
      ok: false,
      reason: 'No ffufWordlistsDir configured; wordlists are never downloaded automatically. Run `karo scope scanners --wordlists <abs-dir>`.',
    };
  }
  if (!path.isAbsolute(wordlistsDir)) {
    return { ok: false, reason: 'ffufWordlistsDir must be an absolute operator path.' };
  }
  let dirLstat: fs.Stats;
  try {
    dirLstat = fs.lstatSync(wordlistsDir);
  } catch {
    return { ok: false, reason: `ffufWordlistsDir not found at '${wordlistsDir}'.` };
  }
  if (dirLstat.isSymbolicLink() || !dirLstat.isDirectory()) {
    return { ok: false, reason: `ffufWordlistsDir must be a non-symlink directory: '${wordlistsDir}'.` };
  }

  const check = checkDirectoryContainment(wordlistsDir, rawWordlist);
  if (!check.allowed || !check.normalizedTarget) {
    return { ok: false, reason: check.reason };
  }
  let fileLstat: fs.Stats;
  try {
    fileLstat = fs.lstatSync(check.normalizedTarget);
  } catch {
    return { ok: false, reason: `Wordlist '${rawWordlist}' not found inside ffufWordlistsDir.` };
  }
  if (fileLstat.isSymbolicLink() || !fileLstat.isFile()) {
    return { ok: false, reason: `Wordlist must be a regular non-symlink file inside ffufWordlistsDir.` };
  }
  if (fileLstat.size > FFUF_LIMITS.maxWordlistBytes) {
    return {
      ok: false,
      reason: `Wordlist exceeds ${FFUF_LIMITS.maxWordlistBytes} byte cap (${fileLstat.size} bytes).`,
    };
  }
  const content = fs.readFileSync(check.normalizedTarget, 'utf8');
  const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length === 0 || lines.length > FFUF_LIMITS.maxWordlistLines) {
    return {
      ok: false,
      reason: `Wordlist must contain 1-${FFUF_LIMITS.maxWordlistLines} non-empty lines (found ${lines.length}).`,
    };
  }
  return { ok: true, path: check.normalizedTarget, lines: lines.length };
}

async function handleRunScopedScanner(ctx: ToolExecutionContext, raw: unknown): Promise<ToolExecutionOutcome> {
  if ((ctx.scannerMode ?? 'off') !== 'presets') {
    return blockOutcome(
      ctx,
      'scan.run',
      'policy',
      "Scoped scanners are disabled. Set scannerMode to 'presets' and configure absolute scanner binary paths."
    );
  }

  const parsed = ScanArgs.safeParse(raw);
  if (!parsed.success) {
    return blockOutcome(
      ctx,
      'scan.run',
      'invalid',
      `Scanner arguments rejected: ${parsed.error.issues.map((issue) => issue.message).join('; ')}`
    );
  }

  const scanner: ScannerId = parsed.data.scanner;
  if (scanner !== 'nuclei' && parsed.data.severities) {
    return blockOutcome(ctx, 'scan.run', scanner, 'Severity filters are only valid for the nuclei preset.');
  }
  if (scanner !== 'ffuf' && parsed.data.wordlist) {
    return blockOutcome(ctx, 'scan.run', scanner, 'wordlist parameter is only valid for the ffuf preset.');
  }
  if (scanner !== 'nmap' && parsed.data.ports) {
    return blockOutcome(ctx, 'scan.run', scanner, 'ports parameter is only valid for the nmap preset.');
  }

  const engine = ctx.getEngine?.() ?? ctx.engine;
  const exec = ctx.scannerExec ?? {
    resolveBinary: resolveScannerBinary,
    run: runScannerProcess,
    probeVersion: probeScannerVersion,
  };
  const binary = exec.resolveBinary(scanner, ctx.scannerBinaries?.[scanner]);
  if (!binary.ok) {
    return blockOutcome(ctx, 'scan.run', scanner, binary.reason);
  }

  const opts = clampScanOptions(parsed.data);
  const severities = sanitizeSeverities(parsed.data.severities);

  if (isRepoScanner(scanner)) {
    return runRepoScopedScanner(
      ctx,
      scanner,
      parsed.data.targets,
      opts.timeoutSec,
      opts.rateLimit,
      severities,
      exec,
      binary.binary.path,
      binary.binary.sha256,
      binary.binary.bytes
    );
  }

  // Branch A: ffuf single-URL non-redirect directory fuzzing preset
  if (scanner === 'ffuf') {
    if (parsed.data.targets.length !== 1) {
      return blockOutcome(ctx, 'scan.run', 'ffuf', 'ffuf preset accepts exactly 1 target URL to bound total requests <= 5000.');
    }
    if (!parsed.data.wordlist) {
      return blockOutcome(ctx, 'scan.run', 'ffuf', 'ffuf preset requires a wordlist filename inside ffufWordlistsDir.');
    }
    const wl = resolveContainedWordlist(ctx.ffufWordlistsDir, parsed.data.wordlist);
    if (!wl.ok) return blockOutcome(ctx, 'scan.run', parsed.data.wordlist, wl.reason);

    const ffufUrl = normalizeFfufTarget(parsed.data.targets[0]!);
    if (!ffufUrl.ok) return blockOutcome(ctx, 'scan.run', parsed.data.targets[0]!, ffufUrl.reason);
    const urlCheck = engine.isTargetAllowed(ffufUrl.url);
    if (!urlCheck.allowed) return blockOutcome(ctx, 'scan.run', ffufUrl.url, urlCheck.reason);
    const hopCheck = await validateNavigationHop(ffufUrl.url, engine, ctx.dnsLookup);
    if (!hopCheck.allowed) return blockOutcome(ctx, 'scan.run', ffufUrl.url, hopCheck.reason);

    const origin = new URL(ffufUrl.url).origin;
    if (!ctx.approvalGate) {
      return blockOutcome(ctx, 'scan.run', origin, 'ApprovalGate required for ffuf scanning; denied fail-closed.');
    }
    const approval = await ctx.approvalGate.requestApproval({
      origin,
      actionClass: 'scan',
      riskClass: 'scan',
      summary: `Run ffuf (${wl.lines} words, rate<=${Math.min(opts.rateLimit, FFUF_LIMITS.maxRateLimit)}/s) against ${ffufUrl.url}`,
    });
    if (!approval.approved) return blockOutcome(ctx, 'scan.run', origin, approval.reason);

    const liveEngine = ctx.getEngine?.() ?? ctx.engine;
    const rehop = await validateNavigationHop(ffufUrl.url, liveEngine, ctx.dnsLookup);
    if (!rehop.allowed) return blockOutcome(ctx, 'scan.run', ffufUrl.url, rehop.reason);

    const runId = `scan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const runDir = path.join(ctx.repoRoot, '.karo', 'evidence', 'scans', runId);
    fs.mkdirSync(runDir, { recursive: true });
    const args = buildScannerArgs('ffuf', {
      targetFile: ffufUrl.url,
      rateLimit: Math.min(opts.rateLimit, FFUF_LIMITS.maxRateLimit),
      timeoutSec: opts.timeoutSec,
      severities,
      templatesDir: wl.path,
    });
    const version = await exec.probeVersion(binary.binary.path, 'ffuf');
    ctx.ledger.append({
      actor: 'agent',
      action: 'scan.start',
      target: origin,
      decision: 'allow',
      reason: `runId=${runId} ffuf ${version} binarySha256=${binary.binary.sha256.slice(0, 16)} words=${wl.lines}`,
    });
    const { result, proxySummary } = await withScopedEgressProxy(ctx, (proxyEnv) =>
      exec.run({
        binaryPath: binary.binary.path,
        args,
        cwd: runDir,
        timeoutMs: SCANNER_LIMITS.defaultProcessTimeoutMs,
        extraEnv: proxyEnv,
        signal: ctx.signal,
      })
    );
    const parsedOutput = parseScannerJsonl(result.stdout);
    const summary = summarizeScanRecords(parsedOutput.records, liveEngine);
    fs.writeFileSync(path.join(runDir, 'command.json'), JSON.stringify({ scanner, version, binarySha256: binary.binary.sha256, wordlistLines: wl.lines, proxy: proxySummary, exitCode: result.exitCode, timedOut: result.timedOut, aborted: result.aborted, outputCapExceeded: result.outputCapExceeded }, null, 2), 'utf8');
    fs.writeFileSync(path.join(runDir, 'results.jsonl'), parsedOutput.records.map((record) => record.raw).join('\n'), 'utf8');
    fs.writeFileSync(path.join(runDir, 'results.json'), JSON.stringify(summary, null, 2), 'utf8');
    fs.writeFileSync(path.join(runDir, 'stderr.log'), redactSecrets(result.stderr).slice(0, SCANNER_LIMITS.maxStderrBytes), 'utf8');
    const ffufFail = result.spawnError
      ? `spawn error: ${result.spawnError}`
      : result.timedOut
        ? 'process timed out and was killed'
        : result.aborted
          ? 'process aborted by operator'
          : result.outputCapExceeded
            ? 'output cap exceeded and process was killed'
            : result.exitCode !== 0 && summary.results.length === 0
              ? `ffuf exited with code ${result.exitCode}`
              : undefined;
    if (ffufFail) {
      return { ok: false, blocked: false, target: redactUrl(origin), summary: ffufFail, output: JSON.stringify({ ok: false, error: ffufFail, runId }) };
    }
    return allowOutcome(
      ctx,
      'scan.run',
      origin,
      `ffuf run ${runId}: ${summary.results.length} in-scope result(s), ${summary.outOfScopeCount} withheld`,
      JSON.stringify({ ok: true, scanner, runId, proxy: proxySummary, results: summary.results, outOfScopeCount: summary.outOfScopeCount })
    );
  }

  // Branch B: nmap unprivileged -sT -n connect scan with per-IP CIDR check & IPv4/-6 split
  if (scanner === 'nmap') {
    const nmapNorm = normalizeNmapTargets(parsed.data.targets);
    if (!nmapNorm.ok) return blockOutcome(ctx, 'scan.run', 'nmap', nmapNorm.reason);

    let portsArg: string | undefined;
    if (parsed.data.ports) {
      const pCheck = expandBoundedPorts(parsed.data.ports);
      if (!pCheck.ok) return blockOutcome(ctx, 'scan.run', 'nmap', pCheck.reason);
      portsArg = pCheck.portsArg;
    }

    const ipToHostMap = new Map<string, string>();
    const validatedIps: string[] = [];
    for (const targetHost of nmapNorm.targets) {
      const scopeRes = engine.isTargetAllowed(targetHost);
      if (!scopeRes.allowed) return blockOutcome(ctx, 'scan.run', targetHost, scopeRes.reason);
      const syntheticUrl = net.isIPv6(targetHost) ? `http://[${targetHost}]` : `http://${targetHost}`;
      const hop = await validateNavigationHop(syntheticUrl, engine, ctx.dnsLookup);
      if (!hop.allowed || !hop.resolvedIps?.length) {
        return blockOutcome(ctx, 'scan.run', targetHost, hop.reason);
      }
      for (const resolvedIp of hop.resolvedIps) {
        if (!validatedIps.includes(resolvedIp)) validatedIps.push(resolvedIp);
        if (!ipToHostMap.has(resolvedIp)) ipToHostMap.set(resolvedIp, targetHost);
      }
    }

    const origin = `nmap://${nmapNorm.targets[0]!}`;
    if (!ctx.approvalGate) {
      return blockOutcome(ctx, 'scan.run', origin, 'ApprovalGate required for nmap scanning; denied fail-closed.');
    }
    const approval = await ctx.approvalGate.requestApproval({
      origin,
      actionClass: 'scan',
      riskClass: 'scan',
      summary: `Run nmap -sT -n against ${nmapNorm.targets.length} authorized host(s) (${portsArg ? `ports ${portsArg}` : 'top-100 ports'})`,
    });
    if (!approval.approved) return blockOutcome(ctx, 'scan.run', origin, approval.reason);

    const liveEngine = ctx.getEngine?.() ?? ctx.engine;
    for (const targetHost of nmapNorm.targets) {
      const recheck = liveEngine.isTargetAllowed(targetHost);
      if (!recheck.allowed) {
        return blockOutcome(ctx, 'scan.run', targetHost, `Scope changed during approval; target no longer authorized: ${recheck.reason}`);
      }
      const syntheticUrl = net.isIPv6(targetHost) ? `http://[${targetHost}]` : `http://${targetHost}`;
      const rehop = await validateNavigationHop(syntheticUrl, liveEngine, ctx.dnsLookup);
      if (!rehop.allowed) {
        return blockOutcome(ctx, 'scan.run', targetHost, `Target failed DNS/SSRF revalidation before launch: ${rehop.reason}`);
      }
    }

    const runId = `scan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const runDir = path.join(ctx.repoRoot, '.karo', 'evidence', 'scans', runId);
    fs.mkdirSync(runDir, { recursive: true });
    const version = await exec.probeVersion(binary.binary.path, 'nmap');
    ctx.ledger.append({
      actor: 'agent',
      action: 'scan.start',
      target: origin,
      decision: 'allow',
      reason: `runId=${runId} nmap ${version} binarySha256=${binary.binary.sha256.slice(0, 16)} hosts=${validatedIps.length}`,
    });

    const v4Ips = validatedIps.filter((ip) => !net.isIPv6(ip));
    const v6Ips = validatedIps.filter((ip) => net.isIPv6(ip));
    const allRecords: ScanRecord[] = [];
    const stderrParts: string[] = [];
    let nmapFailure: string | undefined;
    const families: Array<{ ips: string[]; isV6: boolean }> = [];
    if (v4Ips.length > 0) families.push({ ips: v4Ips, isV6: false });
    if (v6Ips.length > 0) families.push({ ips: v6Ips, isV6: true });

    for (const batch of families) {
      const targetFile = path.join(runDir, batch.isV6 ? 'targets-v6.txt' : 'targets-v4.txt');
      fs.writeFileSync(targetFile, `${batch.ips.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });
      const args = buildScannerArgs('nmap', {
        targetFile,
        rateLimit: opts.rateLimit,
        timeoutSec: opts.timeoutSec,
        severities,
        templatesDir: portsArg,
        nmapIpv6: batch.isV6,
      });
      const result = await exec.run({
        binaryPath: binary.binary.path,
        args,
        cwd: runDir,
        timeoutMs: SCANNER_LIMITS.defaultProcessTimeoutMs,
        signal: ctx.signal,
      });
      if (result.stderr) stderrParts.push(result.stderr);
      if (result.spawnError || result.timedOut || result.aborted || result.outputCapExceeded) {
        nmapFailure = result.spawnError
          ? `spawn error: ${result.spawnError}`
          : result.timedOut
            ? 'process timed out and was killed'
            : result.aborted
              ? 'process aborted by operator'
              : 'output cap exceeded and process was killed';
        break;
      }
      if (result.stdout.trim()) {
        try {
          allRecords.push(...parseNmapXml(result.stdout, ipToHostMap));
        } catch (err) {
          nmapFailure = redactSecrets(String(err));
          break;
        }
      } else if (result.exitCode !== 0 && allRecords.length === 0) {
        nmapFailure = `nmap exited with code ${result.exitCode}`;
      }
    }

    const summary = summarizeScanRecords(allRecords, liveEngine, SCANNER_LIMITS.maxModelResults, ipToHostMap);
    fs.writeFileSync(
      path.join(runDir, 'command.json'),
      JSON.stringify({ scanner, version, binarySha256: binary.binary.sha256, hostCount: validatedIps.length, ports: portsArg ?? 'top-100', failure: nmapFailure }, null, 2),
      'utf8'
    );
    fs.writeFileSync(path.join(runDir, 'results.jsonl'), allRecords.map((record) => record.raw).join('\n'), 'utf8');
    fs.writeFileSync(path.join(runDir, 'results.json'), JSON.stringify(summary, null, 2), 'utf8');
    fs.writeFileSync(path.join(runDir, 'stderr.log'), redactSecrets(stderrParts.join('\n')).slice(0, SCANNER_LIMITS.maxStderrBytes), 'utf8');
    if (nmapFailure) {
      return { ok: false, blocked: false, target: redactUrl(origin), summary: nmapFailure, output: JSON.stringify({ ok: false, error: nmapFailure, runId }) };
    }
    return allowOutcome(
      ctx,
      'scan.run',
      origin,
      `nmap run ${runId}: ${summary.results.length} in-scope result(s), ${summary.outOfScopeCount} withheld`,
      JSON.stringify({ ok: true, scanner, runId, results: summary.results, outOfScopeCount: summary.outOfScopeCount })
    );
  }

  const engine2 = engine;
  const normalized: string[] = [];
  for (const rawTarget of parsed.data.targets) {
    const norm = normalizeScanTarget(rawTarget);
    if (!norm.ok) return blockOutcome(ctx, 'scan.run', rawTarget, norm.reason);
    if (normalized.includes(norm.url)) continue;

    const decision = engine2.isTargetAllowed(norm.url);
    if (!decision.allowed) {
      return blockOutcome(ctx, 'scan.run', norm.url, `Scan target rejected by scope: ${decision.reason}`);
    }
    const hop = await validateNavigationHop(norm.url, engine2, ctx.dnsLookup);
    if (!hop.allowed) {
      return blockOutcome(ctx, 'scan.run', norm.url, `Scan target failed DNS/SSRF validation: ${hop.reason}`);
    }
    normalized.push(norm.url);
  }
  if (normalized.length === 0) {
    return blockOutcome(ctx, 'scan.run', 'targets', 'No unique in-scope targets remain after validation.');
  }

  const origin = new URL(normalized[0]!).origin;

  let templatesDir: string | undefined;
  if (scanner === 'nuclei') {
    templatesDir = ctx.nucleiTemplatesDir;
    if (!templatesDir) {
      return blockOutcome(
        ctx,
        'scan.run',
        'nuclei',
        'No local nuclei templates directory is configured; templates are never downloaded automatically.'
      );
    }
    if (!path.isAbsolute(templatesDir)) {
      return blockOutcome(ctx, 'scan.run', 'nuclei', 'The nuclei templates directory must be an absolute operator path.');
    }
    let templatesStat: fs.Stats;
    try {
      templatesStat = fs.statSync(templatesDir);
    } catch {
      return blockOutcome(ctx, 'scan.run', 'nuclei', `nuclei templates directory not found at '${templatesDir}'.`);
    }
    if (!templatesStat.isDirectory()) {
      return blockOutcome(ctx, 'scan.run', 'nuclei', `nuclei templates path is not a directory: '${templatesDir}'.`);
    }
  }

  if (!ctx.approvalGate) {
    return blockOutcome(ctx, 'scan.run', origin, 'ApprovalGate required for active scanning; denied fail-closed.');
  }
  const preview =
    normalized.slice(0, 5).join(', ') + (normalized.length > 5 ? ` (+${normalized.length - 5} more)` : '');
  const approval = await ctx.approvalGate.requestApproval({
    origin,
    actionClass: 'scan',
    riskClass: 'scan',
    summary: `Run ${scanner} preset against ${normalized.length} authorized target(s): ${preview}`,
  });
  if (!approval.approved) {
    return blockOutcome(ctx, 'scan.run', origin, approval.reason);
  }

  // The operator may revoke or narrow scope while the approval prompt is open, and DNS may
  // have been rebound since the pre-approval check. Revalidate both immediately before spawn.
  const liveEngine = ctx.getEngine?.() ?? ctx.engine;
  for (const target of normalized) {
    const recheck = liveEngine.isTargetAllowed(target);
    if (!recheck.allowed) {
      return blockOutcome(
        ctx,
        'scan.run',
        target,
        `Scope changed during approval; target is no longer authorized: ${recheck.reason}`
      );
    }
    const rehop = await validateNavigationHop(target, liveEngine, ctx.dnsLookup);
    if (!rehop.allowed) {
      return blockOutcome(ctx, 'scan.run', target, `Target failed DNS/SSRF revalidation before launch: ${rehop.reason}`);
    }
  }

  const runId = `scan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const runDir = path.join(ctx.repoRoot, '.karo', 'evidence', 'scans', runId);
  fs.mkdirSync(runDir, { recursive: true });
  const targetFile = path.join(runDir, 'targets.txt');
  fs.writeFileSync(targetFile, `${normalized.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });

  let args: string[];
  try {
    args = buildScannerArgs(scanner, {
      targetFile,
      rateLimit: opts.rateLimit,
      timeoutSec: opts.timeoutSec,
      severities,
      templatesDir,
    });
  } catch (err) {
    return blockOutcome(ctx, 'scan.run', scanner, redactSecrets(String(err)));
  }

  const version = await exec.probeVersion(binary.binary.path, scanner);
  const startedAt = new Date().toISOString();
  ctx.ledger.append({
    actor: 'agent',
    action: 'scan.start',
    target: origin,
    decision: 'allow',
    reason: `runId=${runId} ${scanner} ${version} binarySha256=${binary.binary.sha256.slice(0, 16)} targets=${normalized.length} rate=${opts.rateLimit}/s timeout=${opts.timeoutSec}s`,
  });

  const { result, proxySummary } = await withScopedEgressProxy(ctx, (proxyEnv) =>
    exec.run({
      binaryPath: binary.binary.path,
      args,
      cwd: runDir,
      timeoutMs: SCANNER_LIMITS.defaultProcessTimeoutMs,
      extraEnv: proxyEnv,
      signal: ctx.signal,
    })
  );

  const parsedOutput = parseScannerJsonl(result.stdout);
  const summary = summarizeScanRecords(parsedOutput.records, liveEngine);
  const relativeRunDir = path.relative(ctx.repoRoot, runDir).replace(/\\/g, '/');

  const sanitizedArgv = args.map((arg) =>
    arg === targetFile ? '<targets-file>' : templatesDir && arg === templatesDir ? '<templates-dir>' : arg
  );
  const commandMeta = {
    scanner,
    binaryName: path.basename(binary.binary.path),
    binarySha256: binary.binary.sha256,
    binaryBytes: binary.binary.bytes,
    version,
    proxy: proxySummary,
    rateLimit: opts.rateLimit,
    timeoutSec: opts.timeoutSec,
    severities: scanner === 'nuclei' ? severities : undefined,
    targetCount: normalized.length,
    argv: sanitizedArgv,
    exitCode: result.exitCode,
    spawnError: result.spawnError,
    timedOut: result.timedOut,
    aborted: result.aborted,
    outputCapExceeded: result.outputCapExceeded,
    durationMs: result.durationMs,
    recordCount: summary.results.length,
    parsedRecords: parsedOutput.records.length,
    parseErrors: parsedOutput.parseErrors,
    truncated: parsedOutput.truncated,
    outOfScopeCount: summary.outOfScopeCount,
    omittedCount: summary.omittedCount,
    startedAt,
    finishedAt: new Date().toISOString(),
    toolVersion: ctx.toolVersion ?? 'unknown',
  };
  fs.writeFileSync(path.join(runDir, 'command.json'), JSON.stringify(commandMeta, null, 2), 'utf8');
  fs.writeFileSync(path.join(runDir, 'results.jsonl'), parsedOutput.records.map((record) => record.raw).join('\n'), 'utf8');
  fs.writeFileSync(path.join(runDir, 'results.json'), JSON.stringify(summary, null, 2), 'utf8');
  fs.writeFileSync(path.join(runDir, 'stderr.log'), redactSecrets(result.stderr).slice(0, SCANNER_LIMITS.maxStderrBytes), 'utf8');

  const failure = result.spawnError
    ? `spawn error: ${result.spawnError}`
    : result.timedOut
      ? 'process timed out and was killed'
      : result.aborted
        ? 'process aborted by operator'
        : result.outputCapExceeded
          ? 'output cap exceeded and process was killed'
          : result.exitCode !== 0 && summary.results.length === 0
            ? `scanner exited with code ${result.exitCode}`
            : undefined;

  if (failure) {
    const reason = `${scanner} run ${runId} failed: ${failure}`;
    ctx.ledger.append({ actor: 'agent', action: 'scan.run', target: origin, decision: 'block', reason });
    return {
      ok: false,
      blocked: false,
      target: redactUrl(origin),
      summary: redactUrl(reason),
      output: JSON.stringify({
        ok: false,
        error: redactUrl(reason),
        runId,
        evidence: relativeRunDir,
        timedOut: result.timedOut,
        aborted: result.aborted,
      }),
    };
  }

  return allowOutcome(
    ctx,
    'scan.run',
    origin,
    `${scanner} run ${runId}: ${summary.results.length} in-scope result(s), ${summary.outOfScopeCount} withheld off-scope`,
    JSON.stringify({
      ok: true,
      scanner,
      version,
      binarySha256Prefix: binary.binary.sha256.slice(0, 16),
      runId,
      evidence: relativeRunDir,
      proxy: proxySummary,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      targets: normalized.length,
      results: summary.results,
      outOfScopeCount: summary.outOfScopeCount,
      omittedCount: summary.omittedCount,
      parseErrors: parsedOutput.parseErrors,
      truncated: parsedOutput.truncated,
    })
  );
}
