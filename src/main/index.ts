import { app, BrowserWindow, dialog, ipcMain, session, WebContentsView } from 'electron';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { AgentRunRequest, BrowserBounds } from '@shared/ipc';
import type { AccessMode, FindingItem, HeaderAuditReport, JobItem, WorkspaceFileEntry } from '@shared/schemas';
import { analyzeSecurityHeaders } from '@core/browser/headerAudit';
import { KaroRuntime } from '@core/karoRuntime';
import { redactSecrets } from '@core/security/sanitizer';
import { KeyVault } from './keyVault';

let mainWindow: BrowserWindow | null = null;
let targetBrowserView: WebContentsView | null = null;
let runtime!: KaroRuntime;
let vault!: KeyVault;
let lastBrowserAudit: HeaderAuditReport | null = null;

interface DesktopSettings {
  lastWorkspace?: string;
}

function getSettingsPath(): string {
  return path.join(app.getPath('userData'), 'settings.json');
}

function loadDesktopSettings(): DesktopSettings {
  try {
    const file = getSettingsPath();
    if (!fs.existsSync(file)) return {};
    return JSON.parse(fs.readFileSync(file, 'utf8')) as DesktopSettings;
  } catch {
    return {};
  }
}

function saveLastWorkspace(workspaceRoot: string): void {
  try {
    fs.mkdirSync(app.getPath('userData'), { recursive: true });
    fs.writeFileSync(getSettingsPath(), JSON.stringify({ lastWorkspace: workspaceRoot }, null, 2), 'utf8');
  } catch {
    // Non-fatal persistence miss
  }
}

function isExistingDirectory(candidate: string | undefined): candidate is string {
  if (!candidate) return false;
  try {
    return fs.existsSync(candidate) && fs.statSync(candidate).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Resolves a writable workspace root for both dev (`electron-vite dev`) and packaged `.exe` launches
 * so desktop shortcuts starting in Program Files or System32 never write `.karo/` into read-only paths.
 */
function resolveInitialWorkspaceRoot(): string {
  const cliArgs = process.argv.slice(app.isPackaged ? 1 : 2);
  for (const arg of cliArgs) {
    if (!arg || arg.startsWith('-') || arg === '.') continue;
    const resolved = path.resolve(arg);
    if (isExistingDirectory(resolved)) return resolved;
  }
  if (isExistingDirectory(process.env.KARO_WORKSPACE)) {
    return path.resolve(process.env.KARO_WORKSPACE);
  }
  const saved = loadDesktopSettings().lastWorkspace;
  if (isExistingDirectory(saved)) return saved;
  if (!app.isPackaged) return process.cwd();

  const fallback = path.join(app.getPath('documents'), 'KaroWorkspace');
  fs.mkdirSync(fallback, { recursive: true });
  return fallback;
}
const activeProcesses = new Map<string, ChildProcess>();
const jobs: JobItem[] = [];
const findings: FindingItem[] = [];

function emitJobs(): void {
  mainWindow?.webContents.send('karo:jobs-changed', [...jobs]);
}

function updateJobStatus(jobId: string, status: JobItem['status']): void {
  const item = jobs.find((j) => j.id === jobId);
  if (item) {
    item.status = status;
    emitJobs();
  }
}

function listWorkspaceFiles(root: string): WorkspaceFileEntry[] {
  const modified = new Set(runtime.getWorktrees().getModifiedFiles());
  const out: WorkspaceFileEntry[] = [];
  const skip = new Set(['node_modules', '.git', '.karo', 'dist', 'out', 'release']);

  const walk = (dir: string, depth: number) => {
    if (depth > 3 || out.length > 250) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (skip.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      const rel = path.relative(root, full).replace(/\\/g, '/');
      out.push({
        path: rel,
        name: ent.name,
        isDir: ent.isDirectory(),
        modified: modified.has(rel),
      });
      if (ent.isDirectory()) walk(full, depth + 1);
    }
  };

  walk(root, 0);
  return out;
}

function setupTargetBrowserView(win: BrowserWindow): void {
  const targetSession = session.fromPartition('karo-target');

  targetSession.webRequest.onBeforeRequest((details, callback) => {
    if (details.url === 'about:blank') {
      callback({ cancel: false });
      return;
    }
    const decision = runtime.getEngine().isTargetAllowed(details.url);
    if (!decision.allowed) {
      try {
        runtime.getLedger().append({
          actor: 'browser',
          action: 'browser.request',
          target: details.url,
          decision: 'block',
          reason: decision.reason,
        });
      } catch {
        // Fail closed below regardless
      }
      if (details.resourceType === 'mainFrame') {
        mainWindow?.webContents.send('karo:browser-event', {
          url: details.url,
          blocked: decision.reason,
        });
      }
      callback({ cancel: true });
      return;
    }
    callback({ cancel: false });
  });

  targetSession.webRequest.onHeadersReceived((details, callback) => {
    if (details.resourceType === 'mainFrame' && details.responseHeaders) {
      lastBrowserAudit = analyzeSecurityHeaders(details.url, details.responseHeaders, details.statusCode);
      mainWindow?.webContents.send('karo:browser-event', {
        url: details.url,
        audit: lastBrowserAudit,
      });
    }
    callback({ responseHeaders: details.responseHeaders });
  });

  targetBrowserView = new WebContentsView({
    webPreferences: {
      partition: 'karo-target',
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
    },
  });
  targetBrowserView.setBackgroundColor('#08080A');
  targetBrowserView.setVisible(false);
  targetBrowserView.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.contentView.addChildView(targetBrowserView);
}

function createWindow(): void {
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    const isDev = Boolean(process.env.ELECTRON_RENDERER_URL);
    const csp = isDev
      ? "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: http://localhost:*; img-src 'self' data:;"
      : "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';";

    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [csp],
        'X-Content-Type-Options': ['nosniff'],
        'X-Frame-Options': ['DENY'],
      },
    });
  });

  const iconCandidate = path.join(__dirname, '../../build/icon.png');
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1080,
    minHeight: 700,
    backgroundColor: '#08080A',
    title: 'Karo — Autonomous AppSec Studio',
    ...(fs.existsSync(iconCandidate) ? { icon: iconCandidate } : {}),
    webPreferences: {
      preload: path.join(__dirname, '../preload/index.js'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
    },
  });

  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  setupTargetBrowserView(mainWindow);

  if (process.env.ELECTRON_RENDERER_URL) {
    void mainWindow.loadURL(process.env.ELECTRON_RENDERER_URL);
  } else {
    void mainWindow.loadFile(path.join(__dirname, '../renderer/index.html'));
  }

  mainWindow.on('closed', () => {
    for (const child of activeProcesses.values()) {
      try {
        child.kill();
      } catch {
        // Ignore cleanup errors
      }
    }
    activeProcesses.clear();
    targetBrowserView = null;
    mainWindow = null;
  });
}

function registerIpc(): void {
  ipcMain.handle('karo:get-state', () => {
    const verification = runtime.getLedger().verify();
    return {
      workspaceRoot: runtime.getRepoRoot(),
      scope: runtime.getScope(),
      hasVaultKey: vault.hasKey(),
      ledgerValid: verification.valid,
      ledgerCount: verification.count,
      modifiedFiles: runtime.getWorktrees().getModifiedFiles(),
      findings: [...findings],
      jobs: [...jobs],
    };
  });

  ipcMain.handle('karo:select-workspace', async () => {
    if (!mainWindow) return null;
    const picked = await dialog.showOpenDialog(mainWindow, {
      properties: ['openDirectory'],
      title: 'Select Repository / Assessment Folder',
    });
    if (picked.canceled || !picked.filePaths[0]) return null;
    const nextRoot = picked.filePaths[0];
    runtime = new KaroRuntime(nextRoot);
    saveLastWorkspace(nextRoot);
    return { workspaceRoot: nextRoot, scope: runtime.getScope() };
  });

  ipcMain.handle('karo:save-scope', (_e, patch) => runtime.updateScope(patch));
  ipcMain.handle('karo:list-files', () => listWorkspaceFiles(runtime.getRepoRoot()));

  ipcMain.handle('karo:read-file', (_e, relPath: string) => {
    const check = runtime.getEngine().checkRepoPath(relPath);
    if (!check.allowed || !check.normalizedTarget) {
      return { ok: false, error: check.reason };
    }
    try {
      const content = fs.readFileSync(check.normalizedTarget, 'utf8').slice(0, 60_000);
      return { ok: true, content: redactSecrets(content) };
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  });

  ipcMain.handle('karo:vault-set', (_e, apiKey: string) => ({ saved: vault.setKey(apiKey) }));
  ipcMain.handle('karo:vault-clear', () => ({ cleared: vault.clearKey() }));

  ipcMain.handle('karo:agent-run', async (_e, req: AgentRunRequest) => {
    const jobId = `ai-${Date.now()}`;
    jobs.unshift({ id: jobId, label: `AI: ${req.prompt.slice(0, 42)}`, kind: 'ai', status: 'running', startedAt: new Date().toISOString() });
    emitJobs();
    try {
      const res = await runtime.runSecurityPrompt({
        ...req,
        apiKey: vault.getKey(),
        untrustedContext: lastBrowserAudit
          ? { source: lastBrowserAudit.url, body: JSON.stringify(lastBrowserAudit) }
          : undefined,
      });
      updateJobStatus(jobId, 'done');
      const v = runtime.getLedger().verify();
      return { reply: res.reply, costUsd: res.costUsd, ledgerValid: v.valid };
    } catch (err) {
      updateJobStatus(jobId, 'failed');
      const v = runtime.getLedger().verify();
      return {
        reply: '',
        blockedReason: err instanceof Error ? err.message : String(err),
        ledgerValid: v.valid,
      };
    }
  });

  ipcMain.handle('karo:term-run', (_e, command: string, accessMode: AccessMode) => {
    const evalRes = runtime.getEngine().evaluateCommand(command, accessMode);
    runtime.getLedger().append({
      actor: 'terminal',
      action: 'shell.exec',
      target: command,
      decision: evalRes.allowed ? 'allow' : 'block',
      reason: evalRes.reason,
    });
    if (!evalRes.allowed || !evalRes.executable) {
      return { ok: false, error: evalRes.reason };
    }

    const jobId = `term-${Date.now()}`;
    jobs.unshift({ id: jobId, label: `$ ${command.slice(0, 45)}`, kind: 'terminal', status: 'running', startedAt: new Date().toISOString() });
    emitJobs();

    const child = spawn(evalRes.executable, evalRes.args ?? [], {
      cwd: runtime.getRepoRoot(),
      shell: false,
      windowsHide: true,
    });
    activeProcesses.set(jobId, child);

    const pushChunk = (buf: Buffer) => {
      mainWindow?.webContents.send('karo:term-data', {
        jobId,
        chunk: redactSecrets(buf.toString('utf8')),
      });
    };
    child.stdout.on('data', pushChunk);
    child.stderr.on('data', pushChunk);
    child.on('close', (code) => {
      activeProcesses.delete(jobId);
      updateJobStatus(jobId, code === 0 ? 'done' : 'failed');
      mainWindow?.webContents.send('karo:term-data', {
        jobId,
        chunk: `\r\n[exit ${code ?? -1}]\r\n`,
      });
    });
    child.on('error', (err) => {
      activeProcesses.delete(jobId);
      updateJobStatus(jobId, 'failed');
      mainWindow?.webContents.send('karo:term-data', {
        jobId,
        chunk: `\r\n[spawn error: ${err.message}]\r\n`,
      });
    });

    return { ok: true, jobId };
  });

  ipcMain.handle('karo:job-stop', (_e, jobId: string) => {
    const proc = activeProcesses.get(jobId);
    if (proc) {
      proc.kill();
      activeProcesses.delete(jobId);
      updateJobStatus(jobId, 'stopped');
      return { stopped: true };
    }
    return { stopped: false };
  });

  ipcMain.handle('karo:browser-nav', async (_e, rawUrl: string) => {
    const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    const decision = runtime.getEngine().isTargetAllowed(normalized);
    runtime.getLedger().append({
      actor: 'browser',
      action: 'browser.navigate',
      target: normalized,
      decision: decision.allowed ? 'allow' : 'block',
      reason: decision.reason,
    });
    if (!decision.allowed) {
      return { allowed: false, url: normalized, reason: decision.reason };
    }
    if (targetBrowserView) {
      void targetBrowserView.webContents.loadURL(normalized);
    }
    return { allowed: true, url: normalized };
  });

  ipcMain.handle('karo:browser-bounds', (_e, bounds: BrowserBounds) => {
    if (!targetBrowserView) return;
    if (!bounds.visible || bounds.width < 10 || bounds.height < 10) {
      targetBrowserView.setVisible(false);
      return;
    }
    targetBrowserView.setBounds({
      x: Math.round(bounds.x),
      y: Math.round(bounds.y),
      width: Math.round(bounds.width),
      height: Math.round(bounds.height),
    });
    targetBrowserView.setVisible(true);
  });

  ipcMain.handle('karo:browser-audit', () => lastBrowserAudit);

  ipcMain.handle('karo:worktree-create', (_e, slug: string) => {
    try {
      const info = runtime.getWorktrees().createFixWorktree(slug);
      runtime.getLedger().append({
        actor: 'desktop',
        action: 'worktree.create',
        target: info.branch,
        decision: 'allow',
        reason: `Created isolated fix branch at ${info.worktreePath}`,
      });
      return { ok: true, branch: info.branch, path: info.worktreePath };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  });

  ipcMain.handle('karo:worktree-diff', (_e, slug: string) => {
    try {
      return { ok: true, diff: runtime.getWorktrees().getDiff(slug) };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  });

  ipcMain.handle('karo:ledger-verify', () => runtime.getLedger().verify());
}

void app.whenReady().then(() => {
  const initialRoot = resolveInitialWorkspaceRoot();
  runtime = new KaroRuntime(initialRoot);
  vault = new KeyVault(app.getPath('userData'));
  registerIpc();
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
