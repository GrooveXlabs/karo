import { z } from 'zod';

export const AccessModeSchema = z.enum(['read-only', 'workspace', 'full']);
export type AccessMode = z.infer<typeof AccessModeSchema>;

export const BrowserCapabilitySchema = z.enum(['read-only', 'interactive']);
export type BrowserCapability = z.infer<typeof BrowserCapabilitySchema>;

export const ScreenshotEgressSchema = z.enum(['deny', 'local-vision', 'cloud-opt-in']);
export type ScreenshotEgress = z.infer<typeof ScreenshotEgressSchema>;

export const RiskClassSchema = z.enum(['read', 'submit', 'destructive', 'credential', 'egress', 'scan']);
export type RiskClass = z.infer<typeof RiskClassSchema>;

export const BrowserActionClassSchema = z.enum(['navigate', 'click', 'type', 'submit', 'screenshot', 'scan', 'verify']);
export type BrowserActionClass = z.infer<typeof BrowserActionClassSchema>;

export const ApprovalPromptSchema = z.object({
  id: z.string(),
  origin: z.string(),
  actionClass: BrowserActionClassSchema,
  riskClass: RiskClassSchema,
  summary: z.string(),
  selector: z.string().optional(),
  frameOrigin: z.string().optional(),
  fieldMeta: z
    .object({
      tag: z.string(),
      type: z.string().optional(),
      autocomplete: z.string().optional(),
      visible: z.boolean(),
      frameOrigin: z.string().optional(),
      note: z.string().optional(),
    })
    .optional(),
  allowGrantOption: z.boolean(),
  createdAt: z.string(),
});
export type ApprovalPrompt = z.infer<typeof ApprovalPromptSchema>;

export const ApprovalDecisionSchema = z.object({
  requestId: z.string(),
  approved: z.boolean(),
  grantTtlMinutes: z.number().int().min(1).max(15).optional(),
  grantMaxUses: z.number().int().min(1).max(20).optional(),
});
export type ApprovalDecision = z.infer<typeof ApprovalDecisionSchema>;

export const EffortLevelSchema = z.enum(['low', 'medium', 'high']);
export type EffortLevel = z.infer<typeof EffortLevelSchema>;

export const ScannerModeSchema = z.enum(['off', 'presets']);
export type ScannerMode = z.infer<typeof ScannerModeSchema>;

export const ScannerIdSchema = z.enum(['httpx', 'nuclei', 'ffuf', 'nmap', 'semgrep', 'gitleaks', 'osv']);
export type ScannerId = z.infer<typeof ScannerIdSchema>;

/** Absolute paths only: PATH resolution is rejected to avoid binary name collisions (e.g. Python httpx). */
export const ScannerBinariesSchema = z
  .object({
    httpx: z.string().min(3).optional(),
    nuclei: z.string().min(3).optional(),
    ffuf: z.string().min(3).optional(),
    nmap: z.string().min(3).optional(),
    semgrep: z.string().min(3).optional(),
    gitleaks: z.string().min(3).optional(),
    osv: z.string().min(3).optional(),
  })
  .default({});
export type ScannerBinaries = z.infer<typeof ScannerBinariesSchema>;

export const CURRENT_SCHEMA_VERSION = 2 as const;

export const ScopeConfigBudgetsSchema = z.object({
  assertionTimeoutMs: z.number().int().positive().max(300_000).optional(),
  bypassSweepTimeoutMs: z.number().int().positive().max(300_000).optional(),
  bypassMaxVariants: z.number().int().min(1).max(40).optional(),
  verifyAllTimeoutMs: z.number().int().positive().max(900_000).optional(),
});
export type ScopeConfigBudgets = z.infer<typeof ScopeConfigBudgetsSchema>;

export const ScopeConfigSchema = z
  .object({
    version: z.union([z.literal(1), z.literal(2)]).optional(),
    schemaVersion: z.union([z.literal(1), z.literal(2)]).optional(),
    engagementName: z.string().min(1).max(80).regex(/^[a-zA-Z0-9._-]+$/),
    repoRoot: z.string().min(1),
    allowedTargets: z.array(z.string().min(1)).default([]),
    deniedTargets: z.array(z.string().min(1)).default([]),
    allowPrivateNetwork: z.boolean().default(false),
    browserCapability: BrowserCapabilitySchema.default('read-only'),
    screenshotEgress: ScreenshotEgressSchema.default('deny'),
    scannerMode: ScannerModeSchema.default('off'),
    scannerBinaries: ScannerBinariesSchema,
    nucleiTemplatesDir: z.string().min(3).optional(),
    ffufWordlistsDir: z.string().min(3).optional(),
    semgrepRulesDir: z.string().min(3).optional(),
    locale: z.string().min(2).max(16).optional(),
    budgets: ScopeConfigBudgetsSchema.optional(),
    plugins: z.array(z.string().min(2).max(64)).optional(),
    createdAt: z.string(),
  })
  .refine((cfg) => cfg.version !== undefined || cfg.schemaVersion !== undefined, {
    message: 'ScopeConfig must specify version or schemaVersion.',
  });
export type ScopeConfig = z.infer<typeof ScopeConfigSchema>;

export const AuditEntrySchema = z.object({
  seq: z.number().int().nonnegative(),
  timestamp: z.string(),
  actor: z.string().min(1),
  action: z.string().min(1),
  target: z.string(),
  decision: z.enum(['allow', 'block', 'info']),
  reason: z.string(),
  prevHash: z.string().length(64),
  entryHash: z.string().length(64),
});
export type AuditEntry = z.infer<typeof AuditEntrySchema>;

export const HeaderCheckSchema = z.object({
  header: z.string(),
  status: z.enum(['pass', 'warn', 'fail']),
  detail: z.string(),
});
export type HeaderCheck = z.infer<typeof HeaderCheckSchema>;

export const HeaderAuditReportSchema = z.object({
  url: z.string(),
  statusCode: z.number().int().optional(),
  checkedAt: z.string(),
  score: z.number().min(0).max(100),
  checks: z.array(HeaderCheckSchema),
});
export type HeaderAuditReport = z.infer<typeof HeaderAuditReportSchema>;

export const VerificationStatusSchema = z.enum([
  'open',
  'patched',
  'asserting',
  'verified',
  'partial',
  'regression',
  'inconclusive',
]);
export type VerificationStatus = z.infer<typeof VerificationStatusSchema>;

export const AssertionKindSchema = z.enum([
  'exploit_fails',
  'targeted_suite',
  'build',
  'typecheck',
  'coverage_delta',
  'negative_control',
  'revert_confirm',
]);
export type AssertionKind = z.infer<typeof AssertionKindSchema>;

export const AssertionMatcherSchema = z
  .object({
    status: z
      .union([z.number().int().min(100).max(599), z.array(z.number().int().min(100).max(599)).min(1)])
      .optional(),
    bodyIncludes: z.string().max(1000).optional(),
    bodyExcludes: z.string().max(1000).optional(),
    headerName: z.string().max(120).optional(),
    headerValueIncludes: z.string().max(300).optional(),
    exitCode: z.number().int().optional(),
    stdoutIncludes: z.string().max(1000).optional(),
    stderrExcludes: z.string().max(1000).optional(),
    coverageDeltaMin: z.number().optional(),
  })
  .refine(
    (m) =>
      m.status !== undefined ||
      m.bodyIncludes !== undefined ||
      m.bodyExcludes !== undefined ||
      m.headerName !== undefined ||
      m.headerValueIncludes !== undefined ||
      m.exitCode !== undefined ||
      m.stdoutIncludes !== undefined ||
      m.stderrExcludes !== undefined ||
      m.coverageDeltaMin !== undefined,
    { message: 'AssertionMatcher must specify at least one deterministic matcher field.' }
  );
export type AssertionMatcher = z.infer<typeof AssertionMatcherSchema>;

export const AssertionSpecSchema = z.object({
  id: z.string().min(1).max(80).optional(),
  kind: AssertionKindSchema,
  description: z.string().max(400).optional(),
  required: z.boolean().default(true),
  repeats: z.number().int().min(1).max(20).optional(),
  timeoutMs: z.number().int().positive().max(300_000).optional(),
  method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']).optional(),
  url: z.string().url().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  body: z.string().max(16_384).optional(),
  command: z.string().min(1).max(500).optional(),
  baselineUrl: z.string().url().optional(),
  baselineRef: z.string().min(1).max(120).optional(),
  baselineCoveragePct: z.number().min(0).max(100).optional(),
  currentCoveragePct: z.number().min(0).max(100).optional(),
  matcher: AssertionMatcherSchema,
});
export type AssertionSpec = z.infer<typeof AssertionSpecSchema>;

export const AssertionRecordSchema = z.object({
  assertionId: z.string().min(1),
  kind: AssertionKindSchema,
  required: z.boolean().default(true),
  passed: z.boolean(),
  inconclusive: z.boolean().default(false),
  skipped: z.boolean().default(false),
  repeatsPlanned: z.number().int().min(1),
  repeatsCompleted: z.number().int().nonnegative(),
  repeatsPassed: z.number().int().nonnegative(),
  deterministic: z.boolean(),
  durationMs: z.number().nonnegative(),
  summary: z.string().max(1000),
  error: z.string().max(1000).optional(),
  executedAt: z.string(),
});
export type AssertionRecord = z.infer<typeof AssertionRecordSchema>;

export const AssertionSuiteResultSchema = z.object({
  findingId: z.string().min(1),
  statusBefore: VerificationStatusSchema,
  statusAfter: VerificationStatusSchema,
  passed: z.boolean(),
  records: z.array(AssertionRecordSchema),
  totalDurationMs: z.number().nonnegative(),
  summary: z.string().max(1000),
  executedAt: z.string(),
});
export type AssertionSuiteResult = z.infer<typeof AssertionSuiteResultSchema>;

export const ImpactMetaSchema = z.object({
  baseRef: z.string().min(1),
  changedFiles: z.array(z.string()),
  affectedEndpoints: z.array(z.string()).default([]),
  targetedTests: z.array(z.string()).default([]),
  importerCount: z.number().int().nonnegative().default(0),
  truncated: z.boolean().default(false),
  scannedAt: z.string(),
});
export type ImpactMeta = z.infer<typeof ImpactMetaSchema>;

export const HttpPocExpectationSchema = z.object({
  status: z.union([z.number().int().min(100).max(599), z.array(z.number().int().min(100).max(599)).min(1)]).optional(),
  bodyIncludes: z.string().max(500).optional(),
  bodyExcludes: z.string().max(500).optional(),
  headerName: z.string().max(120).optional(),
  headerValueIncludes: z.string().max(300).optional(),
});

export const PocSpecSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('http_poc'),
    method: z.enum(['GET', 'HEAD', 'POST']).default('GET'),
    url: z.string().url(),
    headers: z.record(z.string(), z.string()).optional(),
    body: z.string().max(16_384).optional(),
    expectVulnerable: HttpPocExpectationSchema,
    expectPatched: HttpPocExpectationSchema,
  }),
  z.object({
    kind: z.literal('worktree_command'),
    command: z.string().min(1).max(500),
    expectVulnerableExit: z.number().int().optional(),
    expectPatchedExit: z.number().int().default(0),
    stdoutIncludes: z.string().max(500).optional(),
  }),
]);
export type PocSpec = z.infer<typeof PocSpecSchema>;

export const VerificationResultRecordSchema = z.object({
  mode: z.enum(['baseline', 'replay']),
  kind: z.enum(['http_poc', 'worktree_command']),
  passed: z.boolean(),
  statusAfter: VerificationStatusSchema,
  summary: z.string(),
  worktreeSlug: z.string().optional(),
  diffSha256: z.string().optional(),
  executedAt: z.string(),
});
export type VerificationResultRecord = z.infer<typeof VerificationResultRecordSchema>;

export const FindingItemSchema = z.object({
  id: z.string(),
  severity: z.enum(['CRIT', 'HIGH', 'MED', 'LOW', 'INFO']),
  title: z.string(),
  target: z.string(),
  description: z.string().optional(),
  pocCommand: z.string(),
  pocVerified: z.boolean(),
  worktreeBranch: z.string().optional(),
  worktreeSlug: z.string().optional(),
  diffSummary: z.string().optional(),
  testStatus: z.enum(['pending', 'passed', 'failed']).default('pending'),
  verificationStatus: VerificationStatusSchema.default('open'),
  pocSpec: PocSpecSchema.optional(),
  baselineResult: VerificationResultRecordSchema.optional(),
  replayResult: VerificationResultRecordSchema.optional(),
  verificationHistory: z.array(VerificationResultRecordSchema).default([]),
  assertions: z.array(AssertionSpecSchema).optional(),
  lastAssertionSuite: AssertionSuiteResultSchema.optional(),
  impactMeta: ImpactMetaSchema.optional(),
  createdAt: z.string().optional(),
});
export type FindingItem = z.infer<typeof FindingItemSchema>;

export const AgentStepTraceSchema = z.object({
  id: z.string(),
  step: z.number().int().positive(),
  tool: z.string(),
  target: z.string(),
  status: z.enum(['running', 'ok', 'blocked', 'error']),
  summary: z.string(),
  timestamp: z.string(),
});
export type AgentStepTrace = z.infer<typeof AgentStepTraceSchema>;

export const ChatMessageSchema = z.object({
  id: z.string(),
  role: z.enum(['user', 'assistant', 'system']),
  content: z.string(),
  model: z.string().optional(),
  costUsd: z.number().optional(),
  steps: z.array(AgentStepTraceSchema).optional(),
  createdAt: z.string(),
});
export type ChatMessage = z.infer<typeof ChatMessageSchema>;

export const WorkspaceFileEntrySchema = z.object({
  path: z.string(),
  name: z.string(),
  isDir: z.boolean(),
  modified: z.boolean().default(false),
});
export type WorkspaceFileEntry = z.infer<typeof WorkspaceFileEntrySchema>;

export const JobItemSchema = z.object({
  id: z.string(),
  label: z.string(),
  kind: z.enum(['scan', 'terminal', 'ai', 'worktree']),
  status: z.enum(['running', 'done', 'stopped', 'failed']),
  startedAt: z.string(),
});
export type JobItem = z.infer<typeof JobItemSchema>;

export const ResumableCommandSchema = z.enum([
  'verify-all',
  'fix-bypass',
  'scan-changed',
  'secrets-validate',
]);
export type ResumableCommand = z.infer<typeof ResumableCommandSchema>;

export const RunCheckpointSchema = z.object({
  schemaVersion: z.literal(2),
  runId: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/),
  command: ResumableCommandSchema,
  status: z.enum(['running', 'paused', 'cancelled', 'completed', 'failed']),
  createdAt: z.string(),
  updatedAt: z.string(),
  totalItems: z.number().int().nonnegative(),
  completedIds: z.array(z.string()),
  pendingIds: z.array(z.string()),
  metadata: z.record(z.string(), z.unknown()).default({}),
});
export type RunCheckpoint = z.infer<typeof RunCheckpointSchema>;
