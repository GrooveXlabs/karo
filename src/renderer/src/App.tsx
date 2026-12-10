import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';
import {
  Activity,
  FolderOpen,
  GitBranch,
  Globe,
  KeyRound,
  Lock,
  Play,
  ShieldAlert,
  ShieldCheck,
  Square,
  Terminal as TerminalIcon,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import {
  KARO_MODELS,
  type BrowserPolicyState,
  type EgressProxySummary,
  type EvidenceExportResult,
  type PlaybookStats,
  type StorageStatus,
} from '@shared/ipc';
import type {
  AccessMode,
  AgentStepTrace,
  ApprovalDecision,
  ApprovalPrompt,
  BrowserCapability,
  ChatMessage,
  EffortLevel,
  FindingItem,
  HeaderAuditReport,
  JobItem,
  ScopeConfig,
  ScannerMode,
  ScreenshotEgress,
  WorkspaceFileEntry,
} from '@shared/schemas';

type WorkbenchTab = 'browser' | 'terminal' | 'findings' | 'diff' | 'jobs';

export default function App() {
  const [workspaceRoot, setWorkspaceRoot] = useState<string>('');
  const [scope, setScope] = useState<ScopeConfig | null>(null);
  const [files, setFiles] = useState<WorkspaceFileEntry[]>([]);
  const [selectedFilePreview, setSelectedFilePreview] = useState<{ path: string; content: string } | null>(null);
  const [hasVaultKey, setHasVaultKey] = useState(false);
  const [ledgerStatus, setLedgerStatus] = useState<{ valid: boolean; count: number }>({ valid: true, count: 0 });
  const [jobs, setJobs] = useState<JobItem[]>([]);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [liveSteps, setLiveSteps] = useState<AgentStepTrace[]>([]);

  const [accessMode, setAccessMode] = useState<AccessMode>('workspace');
  const [model, setModel] = useState<string>(KARO_MODELS[0].id);
  const [effort, setEffort] = useState<EffortLevel>('medium');
  const [prompt, setPrompt] = useState('');
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'welcome',
      role: 'system',
      content: 'Karo ready. Lock your target scope, browse safely inside the scoped viewport, or run isolated worktree audits.',
      createdAt: new Date().toISOString(),
    },
  ]);
  const [sending, setSending] = useState(false);

  const [showFiles, setShowFiles] = useState(true);
  const [activeTab, setActiveTab] = useState<WorkbenchTab>('browser');
  const [highContrast, setHighContrast] = useState(false);

  // Browser state
  const [browserUrl, setBrowserUrl] = useState('https://example.com');
  const [browserNotice, setBrowserNotice] = useState<string | null>(null);
  const [headerAudit, setHeaderAudit] = useState<HeaderAuditReport | null>(null);
  const browserMountRef = useRef<HTMLDivElement>(null);

  // Terminal state
  const termMountRef = useRef<HTMLDivElement>(null);
  const termInstanceRef = useRef<Terminal | null>(null);
  const [termCommand, setTermCommand] = useState('git status');

  // Worktree / Diff & Verification state
  const [worktreeSlug, setWorktreeSlug] = useState('security-fix-01');
  const [worktreeDiff, setWorktreeDiff] = useState<string>('');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [verifyBusyMode, setVerifyBusyMode] = useState<'baseline' | 'replay' | null>(null);
  const [verifyFeedback, setVerifyFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  // Modals & Policy
  const [showScopeModal, setShowScopeModal] = useState(false);
  const [scopeAllowedInput, setScopeAllowedInput] = useState('');
  const [scopeDeniedInput, setScopeDeniedInput] = useState('');
  const [scopePrivateNet, setScopePrivateNet] = useState(false);
  const [scopeCapability, setScopeCapability] = useState<BrowserCapability>('read-only');
  const [scopeEgress, setScopeEgress] = useState<ScreenshotEgress>('deny');
  const [scopeScannerMode, setScopeScannerMode] = useState<ScannerMode>('off');
  const [scopeHttpxPath, setScopeHttpxPath] = useState('');
  const [scopeNucleiPath, setScopeNucleiPath] = useState('');
  const [scopeFfufPath, setScopeFfufPath] = useState('');
  const [scopeNmapPath, setScopeNmapPath] = useState('');
  const [scopeSemgrepPath, setScopeSemgrepPath] = useState('');
  const [scopeGitleaksPath, setScopeGitleaksPath] = useState('');
  const [scopeOsvPath, setScopeOsvPath] = useState('');
  const [scopeTemplatesDir, setScopeTemplatesDir] = useState('');
  const [scopeWordlistsDir, setScopeWordlistsDir] = useState('');
  const [scopeSemgrepRulesDir, setScopeSemgrepRulesDir] = useState('');
  const [storageStatus, setStorageStatus] = useState<StorageStatus | null>(null);
  const [playbookStats, setPlaybookStats] = useState<PlaybookStats | null>(null);
  const [lastProxyStats, setLastProxyStats] = useState<EgressProxySummary | null>(null);
  const [evidenceStatus, setEvidenceStatus] = useState<EvidenceExportResult | null>(null);
  const [ocrProvider, setOcrProvider] = useState<'local-text' | 'unlimited-ocr' | 'ollama-glm-ocr' | 'cloud-vlm'>('local-text');
  const [toolBanner, setToolBanner] = useState<{ ok: boolean; text: string } | null>(null);
  const [browserPolicy, setBrowserPolicy] = useState<BrowserPolicyState | null>(null);
  const [approvalQueue, setApprovalQueue] = useState<ApprovalPrompt[]>([]);
  const [showVaultModal, setShowVaultModal] = useState(false);
  const [vaultKeyInput, setVaultKeyInput] = useState('');
  const [secretRefNameInput, setSecretRefNameInput] = useState('');
  const [secretRefValueInput, setSecretRefValueInput] = useState('');

  async function refreshState() {
    const s = await window.karoApi.getState();
    setWorkspaceRoot(s.workspaceRoot);
    setScope(s.scope);
    setScopeAllowedInput(s.scope.allowedTargets.join(', '));
    setScopeDeniedInput(s.scope.deniedTargets.join(', '));
    setScopePrivateNet(s.scope.allowPrivateNetwork);
    setScopeCapability(s.scope.browserCapability ?? 'read-only');
    setScopeEgress(s.scope.screenshotEgress ?? 'deny');
    setScopeScannerMode(s.scope.scannerMode ?? 'off');
    setScopeHttpxPath(s.scope.scannerBinaries?.httpx ?? '');
    setScopeNucleiPath(s.scope.scannerBinaries?.nuclei ?? '');
    setScopeFfufPath(s.scope.scannerBinaries?.ffuf ?? '');
    setScopeNmapPath(s.scope.scannerBinaries?.nmap ?? '');
    setScopeSemgrepPath(s.scope.scannerBinaries?.semgrep ?? '');
    setScopeGitleaksPath(s.scope.scannerBinaries?.gitleaks ?? '');
    setScopeOsvPath(s.scope.scannerBinaries?.osv ?? '');
    setScopeTemplatesDir(s.scope.nucleiTemplatesDir ?? '');
    setScopeWordlistsDir(s.scope.ffufWordlistsDir ?? '');
    setScopeSemgrepRulesDir(s.scope.semgrepRulesDir ?? '');
    setStorageStatus(s.storageStatus ?? null);
    setPlaybookStats(s.playbookStats ?? null);
    setLastProxyStats(s.lastProxyStats ?? null);
    setBrowserPolicy(s.browserPolicy);
    setHasVaultKey(s.hasVaultKey);
    setLedgerStatus({ valid: s.ledgerValid, count: s.ledgerCount });
    setJobs(s.jobs);
    setFindings(s.findings);
    setFiles(await window.karoApi.listFiles());
  }

  useEffect(() => {
    void refreshState();

    const offTerm = window.karoApi.onTerminalData((payload) => {
      termInstanceRef.current?.write(payload.chunk.replace(/\r?\n/g, '\r\n'));
    });
    const offBrowser = window.karoApi.onBrowserEvent((ev) => {
      setBrowserUrl(ev.url);
      if (ev.blocked) setBrowserNotice(`Blocked by scope: ${ev.blocked}`);
      if (ev.audit) {
        setHeaderAudit(ev.audit);
        setBrowserNotice(null);
      }
    });
    const offJobs = window.karoApi.onJobsChanged((next) => setJobs(next));
    const offFindings = window.karoApi.onFindingsChanged((next) => setFindings(next));
    const offPolicy = window.karoApi.onPolicyChanged((p) => setBrowserPolicy(p));
    const offApproval = window.karoApi.onApprovalRequest((req) => setApprovalQueue((q) => [...q, req]));
    const onEscape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setApprovalQueue((q) => {
          const head = q[0];
          if (head) {
            void window.karoApi.respondApproval({ requestId: head.id, approved: false });
            return q.slice(1);
          }
          return q;
        });
      }
    };
    window.addEventListener('keydown', onEscape);
    const offStep = window.karoApi.onAgentStep((step) => {
      setLiveSteps((prev) => {
        const idx = prev.findIndex((p) => p.id === step.id);
        if (idx >= 0) {
          const clone = [...prev];
          clone[idx] = step;
          return clone;
        }
        return [...prev, step];
      });
    });
    return () => {
      window.removeEventListener('keydown', onEscape);
      offTerm();
      offBrowser();
      offJobs();
      offFindings();
      offPolicy();
      offApproval();
      offStep();
    };
  }, []);

  // Mount xterm.js once
  useEffect(() => {
    if (!termMountRef.current || termInstanceRef.current) return;
    const term = new Terminal({
      fontFamily: 'Geist Mono, JetBrains Mono, Consolas, monospace',
      fontSize: 12,
      lineHeight: 1.35,
      convertEol: true,
      theme: { background: '#08080A', foreground: '#E4E4E7', cursor: '#3B82F6' },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(termMountRef.current);
    fit.fit();
    term.writeln('Karo Scoped Terminal Ready (shell: false · ScopeEngine enforced)');
    termInstanceRef.current = term;

    const ro = new ResizeObserver(() => fit.fit());
    ro.observe(termMountRef.current);
    return () => {
      ro.disconnect();
      term.dispose();
      termInstanceRef.current = null;
    };
  }, []);

  const activeApproval = approvalQueue[0] ?? null;

  // Sync Electron WebContentsView bounds with Browser mount div
  useEffect(() => {
    const syncBounds = () => {
      const el = browserMountRef.current;
      const shouldShow = activeTab === 'browser' && !showScopeModal && !showVaultModal && !activeApproval && Boolean(el);
      if (!shouldShow || !el) {
        void window.karoApi.setBrowserBounds({ x: 0, y: 0, width: 0, height: 0, visible: false });
        return;
      }
      const rect = el.getBoundingClientRect();
      void window.karoApi.setBrowserBounds({
        x: rect.left,
        y: rect.top,
        width: rect.width,
        height: rect.height,
        visible: true,
      });
    };

    syncBounds();
    window.addEventListener('resize', syncBounds);
    const ro = browserMountRef.current ? new ResizeObserver(syncBounds) : null;
    if (browserMountRef.current && ro) ro.observe(browserMountRef.current);
    return () => {
      window.removeEventListener('resize', syncBounds);
      ro?.disconnect();
    };
  }, [activeTab, showFiles, showScopeModal, showVaultModal, activeApproval, headerAudit, browserNotice]);

  async function handlePickWorkspace() {
    const picked = await window.karoApi.selectWorkspace();
    if (picked) await refreshState();
  }

  async function handleSendPrompt() {
    const text = prompt.trim();
    if (!text || sending) return;
    setPrompt('');
    setLiveSteps([]);
    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: text,
      createdAt: new Date().toISOString(),
    };
    setMessages((prev) => [...prev, userMsg]);
    setSending(true);
    try {
      const res = await window.karoApi.runAgentPrompt({ prompt: text, model, effort, accessMode });
      setLedgerStatus((prev) => ({ ...prev, valid: res.ledgerValid }));
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: res.blockedReason ? `Blocked / Error: ${res.blockedReason}` : res.reply,
          model,
          costUsd: res.costUsd,
          steps: res.steps,
          createdAt: new Date().toISOString(),
        },
      ]);
      setLiveSteps([]);
      await refreshState();
    } finally {
      setSending(false);
    }
  }

  async function handleRunTerminal() {
    const cmd = termCommand.trim();
    if (!cmd) return;
    termInstanceRef.current?.writeln(`\r\n$ ${cmd}`);
    const res = await window.karoApi.runTerminalCommand(cmd, accessMode);
    if (!res.ok) {
      termInstanceRef.current?.writeln(`[BLOCKED] ${res.error ?? 'Denied by scope'}`);
    }
    await refreshState();
  }

  async function handleNavigate() {
    setBrowserNotice(null);
    const res = await window.karoApi.navigateBrowser(browserUrl);
    if (!res.allowed) {
      setBrowserNotice(`Blocked: ${res.reason ?? 'Outside scope'}`);
    }
    await refreshState();
  }

  async function handleSaveScope() {
    const parseList = (raw: string) =>
      raw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    const scannerBinaries: {
      httpx?: string;
      nuclei?: string;
      ffuf?: string;
      nmap?: string;
      semgrep?: string;
      gitleaks?: string;
      osv?: string;
    } = {};
    if (scopeHttpxPath.trim().length >= 3) scannerBinaries.httpx = scopeHttpxPath.trim();
    if (scopeNucleiPath.trim().length >= 3) scannerBinaries.nuclei = scopeNucleiPath.trim();
    if (scopeFfufPath.trim().length >= 3) scannerBinaries.ffuf = scopeFfufPath.trim();
    if (scopeNmapPath.trim().length >= 3) scannerBinaries.nmap = scopeNmapPath.trim();
    if (scopeSemgrepPath.trim().length >= 3) scannerBinaries.semgrep = scopeSemgrepPath.trim();
    if (scopeGitleaksPath.trim().length >= 3) scannerBinaries.gitleaks = scopeGitleaksPath.trim();
    if (scopeOsvPath.trim().length >= 3) scannerBinaries.osv = scopeOsvPath.trim();
    await window.karoApi.saveScope({
      allowedTargets: parseList(scopeAllowedInput),
      deniedTargets: parseList(scopeDeniedInput),
      allowPrivateNetwork: scopePrivateNet,
      browserCapability: scopeCapability,
      screenshotEgress: scopeEgress,
      scannerMode: scopeScannerMode,
      scannerBinaries,
      nucleiTemplatesDir: scopeTemplatesDir.trim().length >= 3 ? scopeTemplatesDir.trim() : undefined,
      ffufWordlistsDir: scopeWordlistsDir.trim().length >= 3 ? scopeWordlistsDir.trim() : undefined,
      semgrepRulesDir: scopeSemgrepRulesDir.trim().length >= 3 ? scopeSemgrepRulesDir.trim() : undefined,
    });
    setShowScopeModal(false);
    await refreshState();
  }

  async function handleVerifySelectedFinding(mode: 'baseline' | 'replay') {
    const targetFinding = findings.find((f) => f.id === selectedFindingId) ?? findings[0];
    if (!targetFinding || verifyBusyMode) return;
    setVerifyBusyMode(mode);
    setVerifyFeedback(null);
    try {
      const res = await window.karoApi.verifyFinding({
        findingId: targetFinding.id,
        mode,
        accessMode,
        worktreeSlug: worktreeSlug.trim() || undefined,
      });
      setVerifyFeedback({
        ok: res.ok,
        text: res.ok
          ? `${mode} verified -> status=${res.finding.verificationStatus}`
          : res.error ?? `Verification ${mode} failed${res.nextCommand ? ` (Next: ${res.nextCommand})` : ''}`,
      });
      await refreshState();
    } catch (err) {
      setVerifyFeedback({ ok: false, text: err instanceof Error ? err.message : String(err) });
    } finally {
      setVerifyBusyMode(null);
    }
  }

  async function handleExportEvidence() {
    const res = await window.karoApi.exportEvidenceBundle();
    setEvidenceStatus(res);
    await refreshState();
  }

  async function handleRunPqcAudit() {
    setToolBanner(null);
    const res = await window.karoApi.runPqcAudit();
    setToolBanner({
      ok: res.ok,
      text: res.ok
        ? `PQC audit scanned ${res.repoFilesScanned} files -> ${res.findingsCount} PQC finding(s) recorded in WAL.`
        : `PQC audit error: ${res.error ?? 'Unknown'}`,
    });
    await refreshState();
  }

  async function handleIngestOcr() {
    setToolBanner(null);
    const res = await window.karoApi.ingestOcrDocument({ provider: ocrProvider });
    if (res.error === 'Canceled.') return;
    setToolBanner({
      ok: res.ok,
      text: res.ok
        ? `OCR (${res.provider}) imported ${res.acceptedCount} finding(s), blocked ${res.blockedCount} out-of-scope target(s).`
        : `OCR ingest error: ${res.error ?? 'Failed'}`,
    });
    await refreshState();
  }

  async function handleApprovalDecision(approved: boolean, withGrant = false) {
    if (!activeApproval) return;
    const decision: ApprovalDecision = {
      requestId: activeApproval.id,
      approved,
      ...(approved && withGrant && activeApproval.allowGrantOption
        ? { grantTtlMinutes: 10, grantMaxUses: 5 }
        : {}),
    };
    setApprovalQueue((q) => q.slice(1));
    await window.karoApi.respondApproval(decision);
    await refreshState();
  }

  async function handleAddSecretRef() {
    if (!secretRefNameInput.trim() || !secretRefValueInput) return;
    await window.karoApi.setSecretRef(secretRefNameInput.trim(), secretRefValueInput);
    setSecretRefNameInput('');
    setSecretRefValueInput('');
    await refreshState();
  }

  async function handleSaveVault() {
    if (!vaultKeyInput.trim()) return;
    await window.karoApi.setVaultKey(vaultKeyInput);
    setVaultKeyInput('');
    setShowVaultModal(false);
    await refreshState();
  }

  async function handleCreateWorktree() {
    const res = await window.karoApi.createFixWorktree(worktreeSlug);
    if (res.ok) {
      const d = await window.karoApi.getWorktreeDiff(worktreeSlug);
      setWorktreeDiff(d.ok ? (d.diff ?? '') : (d.error ?? ''));
    } else {
      setWorktreeDiff(`Error: ${res.error ?? 'Failed'}`);
    }
    await refreshState();
  }

  async function handleLoadDiff() {
    const d = await window.karoApi.getWorktreeDiff(worktreeSlug);
    setWorktreeDiff(d.ok ? (d.diff ?? '') : (d.error ?? ''));
  }

  async function handleFileClick(f: WorkspaceFileEntry) {
    if (f.isDir) return;
    const res = await window.karoApi.readFilePreview(f.path);
    if (res.ok && res.content !== undefined) {
      setSelectedFilePreview({ path: f.path, content: res.content });
    }
  }

  const activeJobCount = jobs.filter((j) => j.status === 'running').length;

  return (
    <div
      className={`flex h-[100dvh] w-full flex-col bg-[#08080A] text-[#FAFAFA] text-xs${
        highContrast ? ' karo-high-contrast' : ''
      }`}
    >
      <div className="sr-only" role="status" aria-live="polite">
        {browserNotice ?? verifyFeedback?.text ?? ''}
      </div>
      {/* Top Bar */}
      <header className="flex h-11 shrink-0 items-center justify-between border-b border-white/[0.08] bg-[#0F0F12] px-3">
        <div className="flex items-center gap-3">
          <span className="font-mono text-sm font-semibold tracking-tight text-white">KARO</span>
          <button
            type="button"
            aria-label="Select Workspace Folder"
            onClick={() => void handlePickWorkspace()}
            className="flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#141418] px-2.5 py-1 font-mono text-[11px] text-zinc-300 hover:border-white/20 hover:text-white"
          >
            <FolderOpen className="h-3.5 w-3.5 text-zinc-400" />
            <span className="max-w-[240px] truncate">{workspaceRoot || 'Select Folder'}</span>
          </button>

          <button
            type="button"
            aria-label="Configure Target Scope"
            onClick={() => setShowScopeModal(true)}
            className="flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#141418] px-2.5 py-1 font-mono text-[11px] text-zinc-300 hover:border-blue-500/40"
          >
            <Lock className="h-3.5 w-3.5 text-emerald-400" />
            <span>
              Scope: {scope?.allowedTargets.length ? scope.allowedTargets.join(', ') : 'Repo-Only (Strict)'}
            </span>
          </button>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            aria-label="Toggle High Contrast Mode"
            aria-pressed={highContrast}
            onClick={() => setHighContrast((v) => !v)}
            className={`rounded border px-2 py-1 text-[11px] ${
              highContrast ? 'border-yellow-400 bg-yellow-950/40 text-yellow-200' : 'border-white/[0.08] text-zinc-400'
            }`}
          >
            Contrast
          </button>
          <button
            type="button"
            aria-label="Toggle Workspace Files Sidebar"
            aria-pressed={showFiles}
            onClick={() => setShowFiles((v) => !v)}
            className={`rounded border px-2 py-1 text-[11px] ${
              showFiles ? 'border-white/20 bg-white/10 text-white' : 'border-white/[0.08] text-zinc-400'
            }`}
          >
            Files
          </button>
          <button
            type="button"
            aria-label="Open Encrypted KeyVault Modal"
            onClick={() => setShowVaultModal(true)}
            className="flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#141418] px-2.5 py-1 text-[11px] text-zinc-300 hover:border-white/20"
          >
            <KeyRound className={`h-3.5 w-3.5 ${hasVaultKey ? 'text-emerald-400' : 'text-amber-400'}`} />
            <span>{hasVaultKey ? 'Vault Ready' : 'Set API Key'}</span>
          </button>
        </div>
      </header>

      {/* Main 3-Pane Split */}
      <div className="flex min-h-0 flex-1">
        {/* Left Rail: Scope & Files */}
        {showFiles && (
          <aside className="flex w-60 shrink-0 flex-col border-r border-white/[0.08] bg-[#0B0B0E]">
            <div className="border-b border-white/[0.08] px-3 py-2 font-mono text-[10px] uppercase tracking-wider text-zinc-400">
              Project Tree
            </div>
            <div className="flex-1 overflow-y-auto p-1.5 font-mono text-[11px]">
              {files.map((f) => (
                <button
                  key={f.path}
                  type="button"
                  onClick={() => void handleFileClick(f)}
                  className="flex w-full items-center justify-between rounded px-2 py-1 text-left text-zinc-300 hover:bg-white/[0.05] hover:text-white"
                >
                  <span className="truncate">{f.isDir ? `${f.name}/` : f.path}</span>
                  {f.modified && <span className="ml-1 text-[10px] text-amber-400">M</span>}
                </button>
              ))}
            </div>
            {selectedFilePreview && (
              <div className="h-44 border-t border-white/[0.08] bg-[#08080A] p-2">
                <div className="mb-1 flex items-center justify-between font-mono text-[10px] text-zinc-400">
                  <span className="truncate">{selectedFilePreview.path}</span>
                  <button type="button" onClick={() => setSelectedFilePreview(null)} className="text-zinc-500 hover:text-white">
                    ×
                  </button>
                </div>
                <pre className="h-32 overflow-auto font-mono text-[10px] leading-relaxed text-zinc-300">
                  {selectedFilePreview.content}
                </pre>
              </div>
            )}
          </aside>
        )}

        {/* Center Pane: Scoped Agent Chat */}
        <section className="flex min-w-[340px] flex-1 flex-col border-r border-white/[0.08] bg-[#08080A]">
          <div className="flex-1 space-y-3 overflow-y-auto p-4">
            {messages.map((m) => (
              <div
                key={m.id}
                className={`rounded border p-3 ${
                  m.role === 'user'
                    ? 'ml-8 border-blue-500/30 bg-blue-950/20'
                    : m.role === 'system'
                      ? 'border-white/[0.08] bg-[#0F0F12] text-zinc-400'
                      : 'mr-4 border-white/[0.08] bg-[#0F0F12]'
                }`}
              >
                <div className="mb-1 flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                  <span>{m.role}</span>
                  {typeof m.costUsd === 'number' && (
                    <span className="tabular-nums text-emerald-400">${m.costUsd.toFixed(5)}</span>
                  )}
                </div>
                {m.steps && m.steps.length > 0 && (
                  <div className="mb-2 space-y-1 border-b border-white/[0.06] pb-2 font-mono text-[10px]">
                    {m.steps.map((s) => (
                      <div key={s.id} className="flex items-center justify-between gap-2 text-zinc-400">
                        <span className="truncate">
                          #{s.step} {s.tool} <span className="text-zinc-500">({s.target})</span>
                        </span>
                        <span
                          className={
                            s.status === 'ok'
                              ? 'text-emerald-400'
                              : s.status === 'blocked'
                                ? 'text-amber-400'
                                : 'text-red-400'
                          }
                        >
                          {s.status.toUpperCase()}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
                <div className="whitespace-pre-wrap leading-relaxed text-zinc-100">{m.content}</div>
              </div>
            ))}
            {sending && liveSteps.length > 0 && (
              <div className="mr-4 rounded border border-blue-500/20 bg-[#0F0F12] p-3 font-mono text-[10px]">
                <div className="mb-1.5 text-zinc-400">AUTONOMOUS LOOP RUNNING</div>
                <div className="space-y-1">
                  {liveSteps.map((s) => (
                    <div key={s.id} className="flex items-center justify-between gap-2 text-zinc-300">
                      <span className="truncate">
                        #{s.step} {s.tool} · {s.summary}
                      </span>
                      <span
                        className={
                          s.status === 'running'
                            ? 'text-blue-400'
                            : s.status === 'ok'
                              ? 'text-emerald-400'
                              : s.status === 'blocked'
                                ? 'text-amber-400'
                                : 'text-red-400'
                        }
                      >
                        {s.status.toUpperCase()}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* 3-Pill Prompt Bar */}
          <div className="border-t border-white/[0.08] bg-[#0F0F12] p-3">
            <textarea
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  void handleSendPrompt();
                }
              }}
              placeholder="Ask Karo to audit an endpoint, inspect passive headers, or draft a fix in an isolated worktree..."
              rows={2}
              className="w-full resize-none rounded border border-white/[0.08] bg-[#08080A] p-2.5 text-xs text-white placeholder-zinc-500 focus:border-blue-500/50 focus:outline-none"
            />
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <select
                  aria-label="Access Mode"
                  value={accessMode}
                  onChange={(e) => setAccessMode(e.target.value as AccessMode)}
                  className="rounded border border-white/[0.08] bg-[#141418] px-2 py-1 font-mono text-[11px] text-zinc-200 focus:outline-none"
                >
                  <option value="read-only">Access: Read-Only</option>
                  <option value="workspace">Access: Workspace</option>
                  <option value="full">Access: Full</option>
                </select>

                <select
                  aria-label="AI Model"
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  className="max-w-[215px] rounded border border-white/[0.08] bg-[#141418] px-2 py-1 font-mono text-[11px] text-zinc-200 focus:outline-none"
                >
                  {KARO_MODELS.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="Reasoning Effort"
                  value={effort}
                  onChange={(e) => setEffort(e.target.value as EffortLevel)}
                  className="rounded border border-white/[0.08] bg-[#141418] px-2 py-1 font-mono text-[11px] text-zinc-200 focus:outline-none"
                >
                  <option value="low">Effort: Low</option>
                  <option value="medium">Effort: Med</option>
                  <option value="high">Effort: High</option>
                </select>
              </div>

              <button
                type="button"
                disabled={sending || !prompt.trim()}
                onClick={() => void handleSendPrompt()}
                className="flex items-center gap-1.5 rounded bg-blue-600 px-3 py-1 font-medium text-white hover:bg-blue-500 disabled:opacity-40"
              >
                <Play className="h-3 w-3" />
                <span>{sending ? 'Running...' : 'Run'}</span>
              </button>
            </div>
          </div>
        </section>

        {/* Right Workbench Pane */}
        <section className="flex w-[44%] min-w-[400px] shrink-0 flex-col bg-[#08080A]">
          <div
            role="tablist"
            aria-label="Workbench Views"
            className="flex border-b border-white/[0.08] bg-[#0F0F12] px-2 pt-1.5"
          >
            {(
              [
                { id: 'browser', label: 'Browser', icon: Globe },
                { id: 'terminal', label: 'Terminal', icon: TerminalIcon },
                { id: 'findings', label: `Findings (${findings.length})`, icon: ShieldAlert },
                { id: 'diff', label: 'Proof & Diff', icon: GitBranch },
                { id: 'jobs', label: `Jobs (${activeJobCount})`, icon: Activity },
              ] as const
            ).map((t, idx, list) => {
              const Icon = t.icon;
              const isSelected = activeTab === t.id;
              return (
                <button
                  key={t.id}
                  id={`tab-${t.id}`}
                  role="tab"
                  aria-selected={isSelected}
                  aria-controls={`tabpanel-${t.id}`}
                  tabIndex={isSelected ? 0 : -1}
                  type="button"
                  onClick={() => setActiveTab(t.id)}
                  onKeyDown={(e) => {
                    if (e.key === 'ArrowRight') {
                      const next = list[(idx + 1) % list.length]!;
                      setActiveTab(next.id);
                    } else if (e.key === 'ArrowLeft') {
                      const prev = list[(idx - 1 + list.length) % list.length]!;
                      setActiveTab(prev.id);
                    } else if (e.key === 'Home') {
                      setActiveTab(list[0]!.id);
                    } else if (e.key === 'End') {
                      setActiveTab(list[list.length - 1]!.id);
                    }
                  }}
                  className={`flex items-center gap-1.5 border-b-2 px-3 py-1.5 font-mono text-[11px] ${
                    isSelected
                      ? 'border-blue-500 text-white'
                      : 'border-transparent text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t.label}</span>
                </button>
              );
            })}
          </div>

          {/* Browser Tab */}
          <div
            id="tabpanel-browser"
            role="tabpanel"
            aria-labelledby="tab-browser"
            className={`flex flex-1 flex-col ${activeTab === 'browser' ? 'flex' : 'hidden'}`}
          >
            <div className="flex items-center gap-2 border-b border-white/[0.08] bg-[#0F0F12] p-2">
              <input
                aria-label="Target URL"
                value={browserUrl}
                onChange={(e) => setBrowserUrl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleNavigate();
                }}
                placeholder="https://staging.example.com"
                className="flex-1 rounded border border-white/[0.08] bg-[#08080A] px-2.5 py-1 font-mono text-[11px] text-white focus:border-blue-500/50 focus:outline-none"
              />
              <button
                type="button"
                aria-label="Navigate in Isolated Browser"
                onClick={() => void handleNavigate()}
                className="rounded border border-white/[0.08] bg-[#141418] px-2.5 py-1 font-mono text-[11px] text-zinc-200 hover:border-white/20"
              >
                Go
              </button>
            </div>

            {browserNotice && (
              <div className="flex items-center gap-2 border-b border-red-500/30 bg-red-950/30 px-3 py-1.5 font-mono text-[11px] text-red-300">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                <span>{browserNotice}</span>
              </div>
            )}

            {headerAudit && (
              <div className="flex flex-wrap items-center gap-2 border-b border-white/[0.08] bg-[#0B0B0E] px-3 py-1.5 font-mono text-[10px] tabular-nums">
                <span className="text-zinc-400">Headers Score: {headerAudit.score}%</span>
                {headerAudit.checks.map((c) => (
                  <span
                    key={c.header}
                    title={c.detail}
                    className={`rounded px-1.5 py-0.5 ${
                      c.status === 'pass'
                        ? 'bg-emerald-950/60 text-emerald-300'
                        : c.status === 'warn'
                          ? 'bg-amber-950/60 text-amber-300'
                          : 'bg-red-950/60 text-red-300'
                    }`}
                  >
                    {c.header.split(' ')[0]}: {c.status.toUpperCase()}
                  </span>
                ))}
              </div>
            )}

            <div ref={browserMountRef} className="relative flex-1 bg-[#08080A]">
              <div className="flex h-full items-center justify-center font-mono text-[11px] text-zinc-600">
                Scope-locked browser ready. Add target to Scope first, then navigate.
              </div>
            </div>
          </div>

          {/* Terminal Tab */}
          <div
            id="tabpanel-terminal"
            role="tabpanel"
            aria-labelledby="tab-terminal"
            className={`flex flex-1 flex-col ${activeTab === 'terminal' ? 'flex' : 'hidden'}`}
          >
            <div className="flex items-center gap-2 border-b border-white/[0.08] bg-[#0F0F12] p-2">
              <input
                value={termCommand}
                onChange={(e) => setTermCommand(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleRunTerminal();
                }}
                placeholder="git status"
                className="flex-1 rounded border border-white/[0.08] bg-[#08080A] px-2.5 py-1 font-mono text-[11px] text-white focus:border-blue-500/50 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => void handleRunTerminal()}
                className="rounded border border-white/[0.08] bg-[#141418] px-2.5 py-1 font-mono text-[11px] text-zinc-200 hover:border-white/20"
              >
                Exec
              </button>
            </div>
            <div ref={termMountRef} className="min-h-0 flex-1 bg-[#08080A] p-2" />
          </div>

          {/* Findings Tab */}
          <div
            id="tabpanel-findings"
            role="tabpanel"
            aria-labelledby="tab-findings"
            className={`flex flex-1 flex-col overflow-y-auto p-3 ${activeTab === 'findings' ? 'flex' : 'hidden'}`}
          >
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] pb-2 font-mono">
              <span className="text-[11px] text-zinc-400">
                {findings.length} finding(s) · Hybrid Ed25519 + ML-DSA-65 Evidence
              </span>
              <div className="flex flex-wrap items-center gap-1.5">
                <select
                  aria-label="OCR Provider"
                  value={ocrProvider}
                  onChange={(e) => setOcrProvider(e.target.value as typeof ocrProvider)}
                  className="rounded border border-white/[0.12] bg-[#08080A] px-2 py-1 text-[10px] text-zinc-200"
                >
                  <option value="local-text">OCR: Local PDF/Text</option>
                  <option value="unlimited-ocr">OCR: Baidu Unlimited-OCR (127.0.0.1)</option>
                  <option value="ollama-glm-ocr">OCR: Ollama GLM-OCR (127.0.0.1)</option>
                  <option value="cloud-vlm">OCR: AIRouter VLM (Opt-In)</option>
                </select>
                <button
                  type="button"
                  onClick={() => void handleIngestOcr()}
                  className="rounded border border-white/[0.12] bg-[#141418] px-2 py-1 text-[10px] text-zinc-200 hover:border-white/25"
                >
                  Import Audit Doc
                </button>
                <button
                  type="button"
                  onClick={() => void handleRunPqcAudit()}
                  className="rounded border border-white/[0.12] bg-[#141418] px-2 py-1 text-[10px] text-zinc-200 hover:border-white/25"
                >
                  Audit PQC
                </button>
                <button
                  type="button"
                  onClick={() => void handleExportEvidence()}
                  className="rounded border border-white/[0.12] bg-[#141418] px-2.5 py-1 text-[11px] text-zinc-200 hover:border-white/25"
                >
                  Export Evidence Bundle
                </button>
              </div>
            </div>
            {toolBanner && (
              <div
                className={`mb-3 rounded border p-2 font-mono text-[10px] ${
                  toolBanner.ok
                    ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-300'
                    : 'border-amber-500/30 bg-amber-950/20 text-amber-300'
                }`}
              >
                {toolBanner.text}
              </div>
            )}
            {evidenceStatus && (
              <div
                className={`mb-3 rounded border p-2 font-mono text-[10px] ${
                  evidenceStatus.ok && evidenceStatus.verified
                    ? 'border-emerald-500/30 bg-emerald-950/20 text-emerald-300'
                    : 'border-red-500/30 bg-red-950/20 text-red-300'
                }`}
              >
                {evidenceStatus.ok
                  ? `${evidenceStatus.bundleId} (${evidenceStatus.format ?? 'v1'}) · ${evidenceStatus.verified ? 'VERIFIED' : 'VERIFY FAILED'}${evidenceStatus.pqcVerified ? ' · ML-DSA-65 OK' : ''} · ${evidenceStatus.files} files · ${evidenceStatus.dir}`
                  : `Export error: ${evidenceStatus.error ?? 'Unknown'}`}
              </div>
            )}
            {findings.length === 0 ? (
              <div className="font-mono text-[11px] text-zinc-500">
                No verified findings recorded yet. Ask the agent to audit your repo or authorized targets.
              </div>
            ) : (
              <div className="space-y-2">
                {findings.map((f) => (
                  <div key={f.id} className="rounded border border-white/[0.08] bg-[#0F0F12] p-3 font-mono text-[11px]">
                    <div className="mb-1 flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">{f.title}</span>
                      <div className="flex items-center gap-1.5">
                        <span
                          aria-label={`Verification status ${f.verificationStatus ?? 'open'}`}
                          className={`rounded border px-1.5 py-0.5 text-[9px] uppercase tracking-wide ${
                            f.verificationStatus === 'verified'
                              ? 'border-emerald-500/30 bg-emerald-950/30 text-emerald-300'
                              : f.verificationStatus === 'regression'
                                ? 'border-rose-500/30 bg-rose-950/30 text-rose-300'
                                : f.verificationStatus === 'patched'
                                  ? 'border-amber-500/30 bg-amber-950/30 text-amber-300'
                                  : 'border-white/[0.1] bg-zinc-900 text-zinc-400'
                          }`}
                        >
                          [{(f.verificationStatus ?? 'open').toUpperCase()}]
                        </span>
                        <span
                          aria-label={`Severity ${f.severity}`}
                          className={`rounded px-1.5 py-0.5 text-[10px] ${
                            f.severity === 'CRIT' || f.severity === 'HIGH'
                              ? 'bg-red-950/60 text-red-300'
                              : f.severity === 'MED'
                                ? 'bg-amber-950/60 text-amber-300'
                                : 'bg-zinc-800 text-zinc-300'
                          }`}
                        >
                          [{f.severity}]
                        </span>
                      </div>
                    </div>
                    <div className="text-[10px] text-zinc-400">
                      Target: {f.target} · PoC: {f.pocVerified ? 'Verified' : 'Unverified'}
                    </div>
                    {f.description && <p className="mt-1.5 font-sans text-xs text-zinc-300">{f.description}</p>}
                    <pre className="mt-2 overflow-x-auto whitespace-pre rounded bg-[#08080A] p-2 text-[10px] text-zinc-300">{f.pocCommand}</pre>
                    <div className="mt-2 flex items-center justify-between text-[10px] text-emerald-400">
                      <span>{f.worktreeBranch ? `Worktree: ${f.worktreeBranch}` : 'No worktree attached'}</span>
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedFindingId(f.id);
                          const slug = (f.worktreeSlug ?? f.worktreeBranch?.replace(/^karo\/fix-/, '')) || `fix-${f.id}`;
                          setWorktreeSlug(slug);
                          setActiveTab('diff');
                          void window.karoApi.getWorktreeDiff(slug).then((d) => setWorktreeDiff(d.ok ? (d.diff ?? '') : (d.error ?? '')));
                        }}
                        className="rounded border border-white/[0.08] px-2 py-0.5 text-zinc-200 hover:border-white/20 focus-visible:outline focus-visible:outline-1 focus-visible:outline-white/50"
                      >
                        Inspect & Verify
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Proof & Diff Tab */}
          <div
            id="tabpanel-diff"
            role="tabpanel"
            aria-labelledby="tab-diff"
            className={`flex flex-1 flex-col p-3 ${activeTab === 'diff' ? 'flex' : 'hidden'}`}
          >
            {(() => {
              const activeFinding = findings.find((f) => f.id === selectedFindingId) ?? findings[0];
              if (!activeFinding) return null;
              const isWorktreeSpec = activeFinding.pocSpec?.kind === 'worktree_command';
              const readOnlyBlocked = isWorktreeSpec && accessMode === 'read-only';
              return (
                <div className="mb-2 rounded border border-white/[0.08] bg-[#0F0F12] p-2.5 font-mono text-[10px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-zinc-200">
                      <span className="font-semibold">{activeFinding.title}</span>{' '}
                      <span className="text-zinc-500">({activeFinding.verificationStatus ?? 'open'})</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        disabled={Boolean(verifyBusyMode) || readOnlyBlocked || !activeFinding.pocSpec}
                        onClick={() => void handleVerifySelectedFinding('baseline')}
                        className="rounded border border-white/[0.08] bg-[#141418] px-2 py-0.5 text-zinc-200 hover:border-white/20 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {verifyBusyMode === 'baseline' ? 'Running Baseline...' : 'Run Baseline'}
                      </button>
                      <button
                        type="button"
                        disabled={Boolean(verifyBusyMode) || readOnlyBlocked || !activeFinding.pocSpec}
                        onClick={() => void handleVerifySelectedFinding('replay')}
                        className="rounded border border-emerald-500/30 bg-emerald-950/30 px-2 py-0.5 text-emerald-300 hover:border-emerald-400/50 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {verifyBusyMode === 'replay' ? 'Verifying...' : 'Verify Patch'}
                      </button>
                    </div>
                  </div>
                  <div className="mt-1 flex flex-wrap gap-3 text-zinc-400">
                    <span>Baseline: {activeFinding.baselineResult ? (activeFinding.baselineResult.passed ? 'Matched fail' : 'Mismatch') : 'Not run'}</span>
                    <span>Patch: {activeFinding.worktreeBranch ?? 'Unlinked'}</span>
                    <span>Replay: {activeFinding.replayResult ? `${activeFinding.replayResult.statusAfter} (${activeFinding.replayResult.summary})` : 'Pending'}</span>
                  </div>
                  {readOnlyBlocked && (
                    <div className="mt-1 text-amber-300">Worktree command verification disabled in read-only mode. Switch Access pill to workspace.</div>
                  )}
                  {verifyFeedback && (
                    <div className={`mt-1 ${verifyFeedback.ok ? 'text-emerald-300' : 'text-rose-300'}`}>{verifyFeedback.text}</div>
                  )}
                </div>
              );
            })()}
            <div className="mb-2 flex items-center gap-2">
              <input
                value={worktreeSlug}
                onChange={(e) => setWorktreeSlug(e.target.value)}
                placeholder="fix-idor-01"
                className="flex-1 rounded border border-white/[0.08] bg-[#0F0F12] px-2.5 py-1 font-mono text-[11px] text-white"
              />
              <button
                type="button"
                onClick={() => void handleCreateWorktree()}
                className="rounded border border-white/[0.08] bg-[#141418] px-2.5 py-1 font-mono text-[11px] text-zinc-200 hover:border-white/20"
              >
                Create Worktree
              </button>
              <button
                type="button"
                onClick={() => void handleLoadDiff()}
                className="rounded border border-white/[0.08] bg-[#141418] px-2.5 py-1 font-mono text-[11px] text-zinc-200 hover:border-white/20"
              >
                Load Diff
              </button>
            </div>
            <pre className="flex-1 overflow-auto whitespace-pre rounded border border-white/[0.08] bg-[#0B0B0E] p-3 font-mono text-[11px] leading-relaxed text-zinc-300">
              {worktreeDiff || 'Create an isolated karo/fix-<slug> worktree to stage and verify patches without touching main.'}
            </pre>
          </div>

          {/* Jobs Tab */}
          <div
            id="tabpanel-jobs"
            role="tabpanel"
            aria-labelledby="tab-jobs"
            className={`flex flex-1 flex-col overflow-y-auto p-3 ${activeTab === 'jobs' ? 'flex' : 'hidden'}`}
          >
            {jobs.length === 0 ? (
              <div className="font-mono text-[11px] text-zinc-500">No jobs recorded yet in this session.</div>
            ) : (
              <div className="space-y-2">
                {jobs.map((j) => (
                  <div key={j.id} className="flex items-center justify-between rounded border border-white/[0.08] bg-[#0F0F12] px-3 py-2 font-mono text-[11px]">
                    <div>
                      <div className="text-zinc-200">{j.label}</div>
                      <div className="text-[10px] text-zinc-500">
                        {j.kind} · {j.status}
                      </div>
                    </div>
                    {j.status === 'running' && (
                      <button
                        type="button"
                        onClick={() => void window.karoApi.stopJob(j.id)}
                        className="flex items-center gap-1 rounded border border-red-500/40 bg-red-950/40 px-2 py-1 text-[10px] text-red-300"
                      >
                        <Square className="h-2.5 w-2.5" /> Stop
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Status Bar */}
      <footer className="flex h-7 shrink-0 items-center justify-between border-t border-white/[0.08] bg-[#0F0F12] px-3 font-mono text-[10px] tabular-nums text-zinc-400">
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1">
            <ShieldCheck className={`h-3 w-3 ${ledgerStatus.valid ? 'text-emerald-400' : 'text-red-400'}`} />
            Audit Ledger: {ledgerStatus.valid ? `VERIFIED (${ledgerStatus.count} entries)` : 'TAMPER DETECTED'}
          </span>
          <span>Mode: {accessMode}</span>
          <span>Browser: {browserPolicy?.browserCapability ?? scope?.browserCapability ?? 'read-only'}</span>
          <span>Egress: {browserPolicy?.screenshotEgress ?? scope?.screenshotEgress ?? 'deny'}</span>
          <span>Scanners: {scope?.scannerMode ?? 'off'}</span>
          <span>SQLite: {storageStatus?.sqliteWal ? 'WAL' : 'ready'}</span>
          <span>Playbooks: {playbookStats?.verifiedCount ?? 0}v/{playbookStats?.regressionCount ?? 0}r</span>
          {lastProxyStats && (
            <span>Proxy: {lastProxyStats.allowedCount}a/{lastProxyStats.blockedCount}b</span>
          )}
        </div>
        <span>Zero-Markup Engine · AIRouter / Ollama</span>
      </footer>

      {/* Scope Modal */}
      {showScopeModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="max-h-[85vh] w-full max-w-md overflow-y-auto rounded border border-white/[0.12] bg-[#0F0F12] p-4">
            <h2 className="mb-3 font-mono text-sm font-semibold text-white">Engagement Scope Policy</h2>
            <label className="mb-1 block font-mono text-[11px] text-zinc-400">
              Allowed Targets (comma-separated domains, *.subdomains, or CIDR)
            </label>
            <input
              value={scopeAllowedInput}
              onChange={(e) => setScopeAllowedInput(e.target.value)}
              placeholder="staging.example.com, *.staging.example.com"
              className="mb-3 w-full rounded border border-white/[0.08] bg-[#08080A] px-2.5 py-1.5 font-mono text-xs text-white"
            />
            <label className="mb-1 block font-mono text-[11px] text-zinc-400">Denied Targets (always override)</label>
            <input
              value={scopeDeniedInput}
              onChange={(e) => setScopeDeniedInput(e.target.value)}
              placeholder="prod.example.com, db.staging.example.com"
              className="mb-3 w-full rounded border border-white/[0.08] bg-[#08080A] px-2.5 py-1.5 font-mono text-xs text-white"
            />
            <label className="mb-3 flex items-center gap-2 font-mono text-[11px] text-zinc-300">
              <input
                type="checkbox"
                checked={scopePrivateNet}
                onChange={(e) => setScopePrivateNet(e.target.checked)}
              />
              Allow private/loopback network targets (e.g., localhost testing)
            </label>

            <div className="mb-3 grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block font-mono text-[11px] text-zinc-400">Browser Capability</label>
                <select
                  aria-label="Browser Capability"
                  value={scopeCapability}
                  onChange={(e) => setScopeCapability(e.target.value as BrowserCapability)}
                  className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1.5 font-mono text-[11px] text-white"
                >
                  <option value="read-only">read-only (default)</option>
                  <option value="interactive">interactive (gated)</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block font-mono text-[11px] text-zinc-400">Screenshot Egress</label>
                <select
                  aria-label="Screenshot Egress"
                  value={scopeEgress}
                  onChange={(e) => setScopeEgress(e.target.value as ScreenshotEgress)}
                  className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1.5 font-mono text-[11px] text-white"
                >
                  <option value="deny">deny (UI handle only)</option>
                  <option value="local-vision">local-vision (Ollama)</option>
                  <option value="cloud-opt-in">cloud-opt-in (session)</option>
                </select>
              </div>
            </div>

            <div className="mb-3 space-y-2 border-t border-white/[0.08] pt-3">
              <div className="flex items-center justify-between gap-2">
                <label className="shrink-0 font-mono text-[11px] text-zinc-400">Scanner Presets</label>
                <select
                  aria-label="Scanner Mode"
                  value={scopeScannerMode}
                  onChange={(e) => setScopeScannerMode(e.target.value as ScannerMode)}
                  className="min-w-0 max-w-[260px] rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[11px] text-white"
                >
                  <option value="off">off (default)</option>
                  <option value="presets">presets (httpx, nuclei, ffuf, nmap, semgrep, gitleaks, osv)</option>
                </select>
              </div>
              {scopeScannerMode === 'presets' && (
                <div className="space-y-2 rounded border border-white/[0.06] bg-[#08080A]/60 p-2">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">HTTP / Network Scanner Binaries</div>
                  <input
                    aria-label="httpx binary path"
                    value={scopeHttpxPath}
                    onChange={(e) => setScopeHttpxPath(e.target.value)}
                    placeholder="Absolute httpx binary path (e.g. D:\tools\httpx.exe)"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <input
                    aria-label="nuclei binary path"
                    value={scopeNucleiPath}
                    onChange={(e) => setScopeNucleiPath(e.target.value)}
                    placeholder="Absolute nuclei binary path (e.g. D:\tools\nuclei.exe)"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <input
                    aria-label="ffuf binary path"
                    value={scopeFfufPath}
                    onChange={(e) => setScopeFfufPath(e.target.value)}
                    placeholder="Absolute ffuf binary path (e.g. D:\tools\ffuf.exe)"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <input
                    aria-label="nmap binary path"
                    value={scopeNmapPath}
                    onChange={(e) => setScopeNmapPath(e.target.value)}
                    placeholder="Absolute nmap binary path (e.g. C:\Program Files (x86)\Nmap\nmap.exe)"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <div className="pt-1 font-mono text-[10px] uppercase tracking-wider text-zinc-500">SAST / Secret / CVE Scanner Binaries</div>
                  <input
                    aria-label="semgrep binary path"
                    value={scopeSemgrepPath}
                    onChange={(e) => setScopeSemgrepPath(e.target.value)}
                    placeholder="Absolute semgrep binary path"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <input
                    aria-label="gitleaks binary path"
                    value={scopeGitleaksPath}
                    onChange={(e) => setScopeGitleaksPath(e.target.value)}
                    placeholder="Absolute gitleaks binary path"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <input
                    aria-label="osv-scanner binary path"
                    value={scopeOsvPath}
                    onChange={(e) => setScopeOsvPath(e.target.value)}
                    placeholder="Absolute osv-scanner binary path"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <div className="pt-1 font-mono text-[10px] uppercase tracking-wider text-zinc-500">Templates, Rules & Wordlists (offline dirs)</div>
                  <input
                    aria-label="nuclei templates directory"
                    value={scopeTemplatesDir}
                    onChange={(e) => setScopeTemplatesDir(e.target.value)}
                    placeholder="Absolute local nuclei templates directory"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <input
                    aria-label="ffuf wordlists directory"
                    value={scopeWordlistsDir}
                    onChange={(e) => setScopeWordlistsDir(e.target.value)}
                    placeholder="Absolute local ffuf wordlists directory"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <input
                    aria-label="semgrep rules directory"
                    value={scopeSemgrepRulesDir}
                    onChange={(e) => setScopeSemgrepRulesDir(e.target.value)}
                    placeholder="Absolute local semgrep rules directory"
                    className="w-full rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[10px] text-white"
                  />
                  <div className="font-mono text-[9px] text-zinc-500">
                    HTTP scanners (httpx, nuclei, ffuf) route via Karo's ephemeral connect-time HTTP/CONNECT proxy enforcing DNS/CIDR/IP pinning (no MITM CA). nmap uses -n with pre-resolved IPs.
                  </div>
                </div>
              )}
            </div>

            {scopeEgress === 'cloud-opt-in' && (
              <div className="mb-3 rounded border border-amber-500/30 bg-amber-950/20 p-2 font-mono text-[10px] text-amber-200">
                <div>Warning: page pixels leave this machine when confirmed for a cloud vision model.</div>
                <button
                  type="button"
                  onClick={() => void window.karoApi.confirmCloudEgress(!(browserPolicy?.cloudEgressOptedIn ?? false))}
                  className="mt-1.5 rounded border border-amber-400/40 px-2 py-0.5 text-[10px] text-amber-100 hover:bg-amber-900/30"
                >
                  {browserPolicy?.cloudEgressOptedIn ? 'Revoke Session Cloud Opt-In' : 'Confirm Cloud Egress for Session'}
                </button>
              </div>
            )}

            {(browserPolicy?.activeGrants.length ?? 0) > 0 && (
              <div className="mb-3 flex items-center justify-between rounded border border-white/[0.08] bg-[#08080A] px-2.5 py-1.5 font-mono text-[10px] text-zinc-300">
                <span>Active origin grants: {browserPolicy?.activeGrants.length}</span>
                <button
                  type="button"
                  onClick={() => void window.karoApi.revokeApprovalGrants().then(() => refreshState())}
                  className="text-red-300 hover:text-red-200"
                >
                  Revoke All
                </button>
              </div>
            )}

            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShowScopeModal(false)} className="rounded border border-white/[0.08] px-3 py-1 text-zinc-300">
                Cancel
              </button>
              <button type="button" onClick={() => void handleSaveScope()} className="rounded bg-blue-600 px-3 py-1 text-white">
                Save Scope
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Vault Modal */}
      {showVaultModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="vault-modal-heading"
            className="w-full max-w-md rounded border border-white/[0.12] bg-[#0F0F12] p-4"
          >
            <h2 id="vault-modal-heading" className="mb-2 font-mono text-sm font-semibold text-white">
              Encrypted KeyVault (OS SafeStorage)
            </h2>
            <p className="mb-3 text-[11px] text-zinc-400">
              Your AIRouter API key is encrypted at rest via OS safeStorage and never exposed to the UI.
            </p>
            <input
              aria-label="AIRouter API Key"
              type="password"
              value={vaultKeyInput}
              onChange={(e) => setVaultKeyInput(e.target.value)}
              placeholder="sk-air-v1-..."
              className="mb-3 w-full rounded border border-white/[0.08] bg-[#08080A] px-2.5 py-1.5 font-mono text-xs text-white"
            />
            <div className="mb-4 border-t border-white/[0.08] pt-3">
              <div className="mb-1.5 font-mono text-[11px] font-semibold text-zinc-200">
                Browser SecretRefs (never exposed to model)
              </div>
              <div className="mb-2 flex gap-1.5">
                <input
                  value={secretRefNameInput}
                  onChange={(e) => setSecretRefNameInput(e.target.value)}
                  placeholder="staging-pass"
                  className="w-32 rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[11px] text-white"
                />
                <input
                  type="password"
                  value={secretRefValueInput}
                  onChange={(e) => setSecretRefValueInput(e.target.value)}
                  placeholder="secret value"
                  className="flex-1 rounded border border-white/[0.08] bg-[#08080A] px-2 py-1 font-mono text-[11px] text-white"
                />
                <button
                  type="button"
                  onClick={() => void handleAddSecretRef()}
                  className="rounded border border-white/[0.08] bg-[#141418] px-2 py-1 font-mono text-[11px] text-zinc-200"
                >
                  Add
                </button>
              </div>
              {(browserPolicy?.secretRefs.length ?? 0) > 0 && (
                <div className="flex flex-wrap gap-1">
                  {browserPolicy?.secretRefs.map((ref) => (
                    <span key={ref} className="inline-flex items-center gap-1 rounded border border-white/[0.08] bg-[#08080A] px-2 py-0.5 font-mono text-[10px] text-zinc-300">
                      {ref}
                      <button
                        type="button"
                        onClick={() => void window.karoApi.clearSecretRef(ref).then(() => refreshState())}
                        className="text-zinc-500 hover:text-red-300"
                      >
                        ×
                      </button>
                    </span>
                  ))}
                </div>
              )}
            </div>
            <div className="flex justify-between">
              <button
                type="button"
                onClick={async () => {
                  await window.karoApi.clearVaultKey();
                  setShowVaultModal(false);
                  await refreshState();
                }}
                className="rounded border border-red-500/40 px-3 py-1 text-red-300"
              >
                Clear Key
              </button>
              <div className="flex gap-2">
                <button type="button" onClick={() => setShowVaultModal(false)} className="rounded border border-white/[0.08] px-3 py-1 text-zinc-300">
                  Cancel
                </button>
                <button type="button" onClick={() => void handleSaveVault()} className="rounded bg-blue-600 px-3 py-1 text-white">
                  Store Encrypted
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
      {/* Interactive Approval Prompt (#5) */}
      {activeApproval && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          onClick={() => void handleApprovalDecision(false)}
        >
          <div
            className="w-full max-w-md rounded border border-white/[0.14] bg-[#0F0F12] p-4 font-mono"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold text-white">Action Approval Required</span>
              <span className="rounded bg-amber-950/60 px-1.5 py-0.5 text-[10px] uppercase text-amber-300">
                RISK: {activeApproval.riskClass}
              </span>
            </div>
            <div className="mb-2 text-[11px] text-zinc-300">{activeApproval.summary}</div>
            <div className="mb-3 space-y-1 rounded border border-white/[0.08] bg-[#08080A] p-2 text-[10px] text-zinc-400">
              <div>Origin: {activeApproval.origin}</div>
              <div>Action: {activeApproval.actionClass}</div>
              {activeApproval.frameOrigin && <div>Frame Origin: {activeApproval.frameOrigin}</div>}
              {activeApproval.selector && <div>Selector: {activeApproval.selector}</div>}
              {activeApproval.fieldMeta && (
                <div>
                  Field: &lt;{activeApproval.fieldMeta.tag}&gt;
                  {activeApproval.fieldMeta.type ? ` type=${activeApproval.fieldMeta.type}` : ''}
                  {activeApproval.fieldMeta.autocomplete ? ` autocomplete=${activeApproval.fieldMeta.autocomplete}` : ''}
                  {` visible=${String(activeApproval.fieldMeta.visible)}`}
                </div>
              )}
              {activeApproval.fieldMeta?.note && <div className="text-amber-300">{activeApproval.fieldMeta.note}</div>}
            </div>
            <div className="flex flex-wrap justify-end gap-2 text-[11px]">
              <button
                type="button"
                onClick={() => void handleApprovalDecision(false)}
                className="rounded border border-red-500/40 bg-red-950/30 px-3 py-1 text-red-200"
              >
                Deny
              </button>
              <button
                type="button"
                onClick={() => void handleApprovalDecision(true, false)}
                className="rounded border border-white/[0.12] bg-[#141418] px-3 py-1 text-white"
              >
                Approve Once
              </button>
              {activeApproval.allowGrantOption && (
                <button
                  type="button"
                  onClick={() => void handleApprovalDecision(true, true)}
                  className="rounded bg-blue-600 px-3 py-1 text-white hover:bg-blue-500"
                >
                  Grant (10m · 5 uses)
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
