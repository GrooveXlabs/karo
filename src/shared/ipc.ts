import type {
  AccessMode,
  AgentStepTrace,
  ApprovalDecision,
  ApprovalPrompt,
  BrowserCapability,
  EffortLevel,
  FindingItem,
  HeaderAuditReport,
  JobItem,
  ScopeConfig,
  ScannerBinaries,
  ScannerMode,
  ScreenshotEgress,
  WorkspaceFileEntry,
} from './schemas';

export const KARO_MODELS = [
  { id: 'deepseek/deepseek-v4-flash-0731', label: 'DeepSeek V4 Flash ($0.13/M · ZDR)' },
  { id: 'deepseek/deepseek-v4.1-flash', label: 'DeepSeek V4.1 Flash ($0.30/M · ZDR)' },
  { id: 'deepseek/deepseek-v4-pro', label: 'DeepSeek V4 Pro ($1.32/M · ZDR)' },
  { id: 'anthropic/claude-sonnet-5.5', label: 'Claude Sonnet 5.5 ($2/M · ZDR)' },
  { id: 'openai/gpt-5.6-sol', label: 'GPT-5.6 Sol · Cyber ($4/M · ZDR)' },
  { id: 'openai/gpt-5.3-codex', label: 'GPT-5.3 Codex ($1.75/M · ZDR)' },
  { id: 'google/gemini-4-hydrogen', label: 'Gemini 4 Hydrogen ($1.50/M · ZDR)' },
  { id: 'ollama/qwen2.5-coder:14b', label: 'Local Ollama (127.0.0.1 · $0)' },
] as const;

export interface BrowserBounds {
  x: number;
  y: number;
  width: number;
  height: number;
  visible: boolean;
}

export interface AgentRunRequest {
  prompt: string;
  model: string;
  effort: EffortLevel;
  accessMode: AccessMode;
}

export interface AgentRunResult {
  reply: string;
  costUsd?: number;
  blockedReason?: string;
  ledgerValid: boolean;
  steps: AgentStepTrace[];
  findingsAdded: FindingItem[];
}

export interface BrowserPolicyState {
  browserCapability: BrowserCapability;
  screenshotEgress: ScreenshotEgress;
  cloudEgressOptedIn: boolean;
  secretRefs: string[];
  activeGrants: Array<{ id: string; origin: string; actionClass: string; riskClass: string; remainingUses: number; expiresAt: string }>;
}

export interface EvidenceExportResult {
  ok: boolean;
  bundleId?: string;
  format?: string;
  dir?: string;
  files?: number;
  auditValid?: boolean;
  verified?: boolean;
  pqcVerified?: boolean;
  publicKey?: string;
  pqcPublicKey?: string;
  error?: string;
}

export interface PqcAuditUiResult {
  ok: boolean;
  repoFilesScanned: number;
  findingsCount: number;
  tlsProtocol?: string;
  tlsCipher?: string;
  error?: string;
}

export interface OcrIngestUiResult {
  ok: boolean;
  provider: string;
  filePath?: string;
  acceptedCount: number;
  blockedCount: number;
  error?: string;
}

export interface StorageStatus {
  sqlitePath: string;
  sqliteWal: boolean;
  findingsCount: number;
}

export interface PlaybookStats {
  verifiedCount: number;
  regressionCount: number;
}

export interface EgressProxySummary {
  safeUrl: string;
  allowedCount: number;
  blockedCount: number;
  authDeniedCount: number;
}

export interface KaroDesktopApi {
  getState: () => Promise<{
    workspaceRoot: string;
    scope: ScopeConfig;
    hasVaultKey: boolean;
    ledgerValid: boolean;
    ledgerCount: number;
    modifiedFiles: string[];
    findings: FindingItem[];
    jobs: JobItem[];
    browserPolicy: BrowserPolicyState;
    storageStatus?: StorageStatus;
    playbookStats?: PlaybookStats;
    lastProxyStats?: EgressProxySummary | null;
  }>;
  selectWorkspace: () => Promise<{ workspaceRoot: string; scope: ScopeConfig } | null>;
  saveScope: (
    scope: Partial<{
      allowedTargets: string[];
      deniedTargets: string[];
      allowPrivateNetwork: boolean;
      browserCapability: BrowserCapability;
      screenshotEgress: ScreenshotEgress;
      scannerMode: ScannerMode;
      scannerBinaries: ScannerBinaries;
      nucleiTemplatesDir?: string;
      ffufWordlistsDir?: string;
      semgrepRulesDir?: string;
    }>
  ) => Promise<ScopeConfig>;
  verifyFinding: (req: {
    findingId: string;
    mode: 'baseline' | 'replay';
    accessMode: AccessMode;
    worktreeSlug?: string;
  }) => Promise<{
    ok: boolean;
    blocked: boolean;
    finding: FindingItem;
    error?: string;
    nextCommand?: string;
  }>;
  exportEvidenceBundle: () => Promise<EvidenceExportResult>;
  runPqcAudit: (targetUrl?: string) => Promise<PqcAuditUiResult>;
  ingestOcrDocument: (opts: {
    provider: 'local-text' | 'unlimited-ocr' | 'ollama-glm-ocr' | 'cloud-vlm';
    localEndpointUrl?: string;
    modelSlug?: string;
  }) => Promise<OcrIngestUiResult>;
  confirmCloudEgress: (acceptedWarning: boolean) => Promise<{ cloudEgressOptedIn: boolean }>;
  revokeApprovalGrants: () => Promise<{ revoked: number }>;
  respondApproval: (decision: ApprovalDecision) => Promise<{ recorded: boolean }>;
  setSecretRef: (ref: string, value: string) => Promise<{ saved: boolean }>;
  clearSecretRef: (ref: string) => Promise<{ cleared: boolean }>;
  getScreenshotPreview: (handleId: string) => Promise<{ ok: boolean; dataUrl?: string; error?: string }>;
  listFiles: () => Promise<WorkspaceFileEntry[]>;
  readFilePreview: (relPath: string) => Promise<{ ok: boolean; content?: string; error?: string }>;
  setVaultKey: (apiKey: string) => Promise<{ saved: boolean }>;
  clearVaultKey: () => Promise<{ cleared: boolean }>;
  runAgentPrompt: (req: AgentRunRequest) => Promise<AgentRunResult>;
  runTerminalCommand: (command: string, accessMode: AccessMode) => Promise<{ ok: boolean; jobId?: string; error?: string }>;
  stopJob: (jobId: string) => Promise<{ stopped: boolean }>;
  navigateBrowser: (url: string) => Promise<{ allowed: boolean; url: string; reason?: string }>;
  setBrowserBounds: (bounds: BrowserBounds) => Promise<void>;
  getBrowserAudit: () => Promise<HeaderAuditReport | null>;
  createFixWorktree: (slug: string) => Promise<{ ok: boolean; branch?: string; path?: string; error?: string }>;
  getWorktreeDiff: (slug: string) => Promise<{ ok: boolean; diff?: string; error?: string }>;
  verifyLedger: () => Promise<{ valid: boolean; count: number; error?: string }>;
  onTerminalData: (cb: (payload: { jobId: string; chunk: string }) => void) => () => void;
  onBrowserEvent: (cb: (payload: { url: string; blocked?: string; audit?: HeaderAuditReport }) => void) => () => void;
  onJobsChanged: (cb: (jobs: JobItem[]) => void) => () => void;
  onAgentStep: (cb: (step: AgentStepTrace) => void) => () => void;
  onFindingsChanged: (cb: (findings: FindingItem[]) => void) => () => void;
  onApprovalRequest: (cb: (prompt: ApprovalPrompt) => void) => () => void;
  onPolicyChanged: (cb: (policy: BrowserPolicyState) => void) => () => void;
}
