import { z } from 'zod';

export const AccessModeSchema = z.enum(['read-only', 'workspace', 'full']);
export type AccessMode = z.infer<typeof AccessModeSchema>;

export const BrowserCapabilitySchema = z.enum(['read-only', 'interactive']);
export type BrowserCapability = z.infer<typeof BrowserCapabilitySchema>;

export const ScreenshotEgressSchema = z.enum(['deny', 'local-vision', 'cloud-opt-in']);
export type ScreenshotEgress = z.infer<typeof ScreenshotEgressSchema>;

export const RiskClassSchema = z.enum(['read', 'submit', 'destructive', 'credential', 'egress', 'scan']);
export type RiskClass = z.infer<typeof RiskClassSchema>;

export const BrowserActionClassSchema = z.enum(['navigate', 'click', 'type', 'submit', 'screenshot', 'scan']);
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

/** Absolute paths only: PATH resolution is rejected to avoid binary name collisions (e.g. Python httpx). */
export const ScannerBinariesSchema = z
  .object({
    httpx: z.string().min(3).optional(),
    nuclei: z.string().min(3).optional(),
  })
  .default({});
export type ScannerBinaries = z.infer<typeof ScannerBinariesSchema>;

export const ScopeConfigSchema = z.object({
  version: z.literal(1),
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
  createdAt: z.string(),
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

export const FindingItemSchema = z.object({
  id: z.string(),
  severity: z.enum(['CRIT', 'HIGH', 'MED', 'LOW', 'INFO']),
  title: z.string(),
  target: z.string(),
  description: z.string().optional(),
  pocCommand: z.string(),
  pocVerified: z.boolean(),
  worktreeBranch: z.string().optional(),
  diffSummary: z.string().optional(),
  testStatus: z.enum(['pending', 'passed', 'failed']).default('pending'),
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
