import { app, BrowserWindow, dialog, ipcMain, nativeImage, session, WebContentsView, type IpcMainInvokeEvent, type WebFrameMain } from 'electron';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AgentRunRequest, BrowserBounds, BrowserPolicyState } from '@shared/ipc';
import {
  ApprovalDecisionSchema,
  BrowserCapabilitySchema,
  ScannerBinariesSchema,
  ScannerModeSchema,
  ScreenshotEgressSchema,
  type AccessMode,
  type HeaderAuditReport,
  type JobItem,
  type WorkspaceFileEntry,
} from '@shared/schemas';
import { z } from 'zod';
import { KARO_VERSION } from '@shared/version';
import { createEvidenceBundle, verifyEvidenceBundle } from '@core/evidence/evidenceBundle';
import type { BrowserDriver } from '@core/agent/toolRegistry';
import { DOM_MASK_COLLECT_SCRIPT, hasClosedShadowRoot } from '@core/browser/domMasker';
import { selectExecutionFrame } from '@core/browser/frameResolver';
import { analyzeSecurityHeaders } from '@core/browser/headerAudit';
import { hideFieldsForCapture, type CdpDomNode } from '@core/browser/maskTargets';
import { validateNavigationHop, type DnsLookupFn } from '@core/browser/navigationGuard';
import { MAX_SCREENSHOT_BYTES } from '@core/browser/screenshotPolicy';
import { KaroRuntime } from '@core/karoRuntime';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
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
const activeAborts = new Map<string, AbortController>();
const jobs: JobItem[] = [];

function emitJobs(): void {
  mainWindow?.webContents.send('karo:jobs-changed', [...jobs]);
}

function getBrowserPolicyState(): BrowserPolicyState {
  const scope = runtime.getScope();
  return {
    browserCapability: scope.browserCapability,
    screenshotEgress: scope.screenshotEgress,
    cloudEgressOptedIn: runtime.isCloudEgressOptedIn(),
    secretRefs: vault.listSecretRefs(),
    activeGrants: runtime.getApprovalGate().listActiveGrants(),
  };
}

function emitPolicyChanged(): void {
  mainWindow?.webContents.send('karo:policy-changed', getBrowserPolicyState());
}

function bindApprovalResponder(): void {
  runtime.getApprovalGate().setResponder(
    runtime.getApprovalGate().createIpcResponder((prompt) => {
      mainWindow?.webContents.send('karo:approval-request', prompt);
    })
  );
}

function getSessionDnsLookup(): DnsLookupFn {
  const targetSession = session.fromPartition('karo-target');
  return async (hostname: string) => {
    const resolved = await targetSession.resolveHost(hostname);
    return resolved.endpoints.map((ep) => ({ address: ep.address }));
  };
}

function resolveExecutionFrame(view: WebContentsView, frameUrl?: string): WebFrameMain | null {
  const mainFrame = view.webContents.mainFrame;
  return selectExecutionFrame(mainFrame, Array.from(mainFrame.framesInSubtree), frameUrl);
}

/**
 * The preload bridge must only ever run in Karo's own renderer. In dev this is the exact
 * Vite origin; in production it is the packaged renderer/index.html file, with query/hash
 * ignored. Everything else (remote pages, dropped local files, about:blank) is denied.
 */
function isTrustedMainWindowUrl(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  const devUrl = process.env.ELECTRON_RENDERER_URL;
  if (devUrl) {
    try {
      const dev = new URL(devUrl);
      return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.origin === dev.origin;
    } catch {
      return false;
    }
  }

  if (parsed.protocol !== 'file:' || parsed.username || parsed.password) return false;
  try {
    const clean = new URL(parsed.href);
    clean.search = '';
    clean.hash = '';
    return path.resolve(fileURLToPath(clean)) === path.resolve(__dirname, '../renderer/index.html');
  } catch {
    return false;
  }
}

function buildDesktopBrowserDriver(): BrowserDriver | undefined {
  if (!targetBrowserView) return undefined;
  const view = targetBrowserView;
  return {
    navigate: (url: string) =>
      new Promise((resolve) => {
        let settled = false;
        const cleanup = () => {
          view.webContents.removeListener('did-finish-load', onLoad);
          view.webContents.removeListener('did-fail-load', onFail);
          clearTimeout(timer);
        };
        const onLoad = () => {
          if (settled) return;
          settled = true;
          cleanup();
          const currentUrl = view.webContents.getURL() || url;
          mainWindow?.webContents.send('karo:browser-event', { url: redactUrl(currentUrl), audit: lastBrowserAudit ?? undefined });
          resolve({ ok: true, url: currentUrl, title: view.webContents.getTitle() });
        };
        const onFail = (_e: Electron.Event, code: number, desc: string) => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve({ ok: false, url, error: `Navigation failed (${code}): ${desc}` });
        };
        const timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve({ ok: true, url: view.webContents.getURL() || url, title: view.webContents.getTitle() });
        }, 8000);

        view.webContents.once('did-finish-load', onLoad);
        view.webContents.once('did-fail-load', onFail);
        void view.webContents.loadURL(url);
      }),
    getCurrentUrl: async () => view.webContents.getURL() || null,
    readDom: async () => {
      const url = view.webContents.getURL();
      if (!url || url === 'about:blank') return null;
      try {
        const snap = (await view.webContents.executeJavaScript(DOM_MASK_COLLECT_SCRIPT)) as {
          url: string;
          title: string;
          text: string;
          formsCount: number;
          links: string[];
          maskedInputs: Array<{ name?: string; type: string; autocomplete?: string; hasValue: boolean; maskedValue: string }>;
        };
        return snap;
      } catch {
        return { url, title: view.webContents.getTitle(), text: '', formsCount: 0, links: [], maskedInputs: [] };
      }
    },
    inspectTarget: async (selector: string, frameUrl?: string) => {
      const currentUrl = view.webContents.getURL() || 'about:blank';
      const targetFrame = resolveExecutionFrame(view, frameUrl);
      if (!targetFrame) {
        return { found: false, currentUrl, isFormSubmit: false, isDestructive: false, label: '' };
      }
      const selLiteral = JSON.stringify(selector);
      try {
        const res = (await targetFrame.executeJavaScript(`(() => {
          const el = document.querySelector(${selLiteral});
          if (!el) return { found: false, isFormSubmit: false, isDestructive: false, label: '' };
          const tag = el.tagName.toLowerCase();
          const type = (el.getAttribute('type') || '').toLowerCase();
          const autocomplete = el.getAttribute('autocomplete') || undefined;
          const rect = el.getBoundingClientRect();
          const style = getComputedStyle(el);
          const visible = rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
          const txt = (el.textContent || el.getAttribute('aria-label') || el.getAttribute('value') || '').trim().slice(0, 80);
          const insideForm = Boolean(el.closest('form'));
          const isFormSubmit = tag === 'form' || type === 'submit' || (insideForm && tag === 'button' && type !== 'button' && type !== 'reset');
          const isDestructive = /delete|remove|destroy|drop|purge|revoke|transfer|pay/i.test(txt + ' ' + (el.id || '') + ' ' + (el.className || ''));
          return { found: true, isFormSubmit, isDestructive, label: txt, tag, inputType: type || undefined, autocomplete, visible };
        })()`)) as {
          found: boolean;
          isFormSubmit: boolean;
          isDestructive: boolean;
          label: string;
          tag?: string;
          inputType?: string;
          autocomplete?: string;
          visible?: boolean;
        };
        return {
          found: res.found,
          currentUrl,
          frameOrigin: frameUrl ? new URL(frameUrl).origin : undefined,
          isFormSubmit: res.isFormSubmit,
          isDestructive: res.isDestructive,
          label: res.label,
          tag: res.tag,
          inputType: res.inputType,
          autocomplete: res.autocomplete,
          visible: res.visible,
        };
      } catch {
        return { found: false, currentUrl, isFormSubmit: false, isDestructive: false, label: '' };
      }
    },
    click: async (selector: string, frameUrl?: string) => {
      const targetFrame = resolveExecutionFrame(view, frameUrl);
      if (!targetFrame) return { ok: false, error: 'Target iframe not found or not loaded.' };
      const selLiteral = JSON.stringify(selector);
      try {
        const clicked = (await targetFrame.executeJavaScript(`(() => {
          const el = document.querySelector(${selLiteral});
          if (!el) return false;
          el.scrollIntoView({ block: 'center' });
          el.click();
          return true;
        })()`)) as boolean;
        if (!clicked) return { ok: false, error: 'Element not found.' };
        await new Promise((r) => setTimeout(r, 350));
        return { ok: true, urlAfter: view.webContents.getURL() };
      } catch (err) {
        return { ok: false, error: redactSecrets(String(err)) };
      }
    },
    typeSecret: async (selector: string, secretValue: string, frameUrl?: string) => {
      const targetFrame = resolveExecutionFrame(view, frameUrl);
      if (!targetFrame) return { ok: false, error: 'Target iframe not found.' };
      const selLiteral = JSON.stringify(selector);
      try {
        const ready = (await targetFrame.executeJavaScript(`(() => {
          const el = document.querySelector(${selLiteral});
          if (!el || typeof el.focus !== 'function') return false;
          const rect = el.getBoundingClientRect();
          const style = getComputedStyle(el);
          if (rect.width <= 0 || rect.height <= 0 || style.visibility === 'hidden' || style.display === 'none') return false;
          el.focus();
          return document.activeElement === el;
        })()`)) as boolean;
        if (!ready) return { ok: false, error: 'Target field is not visible or could not retain focus.' };
        // Clear existing characters only after verifying live focus; insertText never touches JS strings
        await targetFrame.executeJavaScript(`(() => {
          const el = document.activeElement;
          if (el && 'value' in el) el.value = '';
        })()`);
        const stillFocused = (await targetFrame.executeJavaScript(`(() => {
          const el = document.querySelector(${selLiteral});
          return Boolean(el && document.activeElement === el);
        })()`)) as boolean;
        if (!stillFocused) return { ok: false, error: 'Focus moved away before credential injection.' };
        await view.webContents.insertText(secretValue);
        return { ok: true };
      } catch {
        return { ok: false, error: 'Failed to inject credential cleanly.' };
      }
    },
    captureScreenshot: async ({ maxWidth }) => {
      const url = view.webContents.getURL();
      let origin: string;
      try {
        origin = new URL(url).origin;
      } catch {
        return { ok: false, reason: 'Screenshot denied: target URL is not inspectable.' };
      }

      const dbg = view.webContents.debugger;
      let attachedDebugger = false;
      let scriptExecutionDisabled = false;
      let restoreMasks: (() => Promise<void>) | null = null;

      try {
        // Cross-origin subframes cannot be traversed or masked from the top target, so deny.
        for (const f of view.webContents.mainFrame.framesInSubtree) {
          if (f === view.webContents.mainFrame || !f.url || f.url === 'about:blank') continue;
          if (new URL(f.url).origin !== origin) {
            return {
              ok: false,
              reason: `Screenshot denied: cross-origin iframe (${new URL(f.url).origin}) cannot be safely masked.`,
            };
          }
        }

        if (!dbg.isAttached()) {
          dbg.attach('1.3');
          attachedDebugger = true;
        }
        await dbg.sendCommand('DOM.enable');
        await dbg.sendCommand('Page.enable');

        // Freeze page scripts BEFORE inspecting or masking. Any mask created while page JS
        // runs can be stripped by a MutationObserver before control returns to main.
        try {
          await dbg.sendCommand('Emulation.setScriptExecutionDisabled', { value: true });
          scriptExecutionDisabled = true;
        } catch {
          return {
            ok: false,
            reason: 'Screenshot denied: unable to freeze page scripts while masking secret fields.',
          };
        }

        const docTree = (await dbg.sendCommand('DOM.getDocument', {
          depth: -1,
          pierce: true,
        })) as { root?: CdpDomNode };

        if (!docTree.root) {
          return { ok: false, reason: 'Screenshot denied: could not inspect target DOM.' };
        }
        if (hasClosedShadowRoot(docTree.root)) {
          return {
            ok: false,
            reason: 'Screenshot denied: closed shadow root detected; secret masking cannot be guaranteed.',
          };
        }

        // Hides secret-bearing fields through the DOM domain (no page JS). Inline
        // `!important` outranks page CSS, and the frozen page cannot undo it.
        const mask = await hideFieldsForCapture(
          (method, params) => dbg.sendCommand(method, params),
          docTree.root
        );
        restoreMasks = mask.restore;

        // Let the compositor paint the hidden fields before capturing.
        await new Promise((resolve) => setTimeout(resolve, 120));
        const shot = (await dbg.sendCommand('Page.captureScreenshot', {
          format: 'png',
          captureBeyondViewport: false,
        })) as { data?: string };
        if (!shot.data) {
          return { ok: false, reason: 'Screenshot denied: capture returned no image data.' };
        }

        const nativeImg = nativeImage.createFromBuffer(Buffer.from(shot.data, 'base64'));
        if (nativeImg.isEmpty()) {
          return { ok: false, reason: 'Screenshot denied: captured image could not be decoded.' };
        }
        const size = nativeImg.getSize();
        const scaled = size.width > maxWidth ? nativeImg.resize({ width: maxWidth }) : nativeImg;
        let buf = scaled.toJPEG(80);
        if (buf.length > MAX_SCREENSHOT_BYTES) {
          buf = scaled.toJPEG(60);
        }
        if (buf.length > MAX_SCREENSHOT_BYTES) {
          return { ok: false, reason: `Screenshot exceeds max payload cap (${buf.length} > ${MAX_SCREENSHOT_BYTES} bytes).` };
        }
        return {
          ok: true,
          mimeType: 'image/jpeg',
          base64: buf.toString('base64'),
          bytes: buf.length,
          origin,
          maskedSecretCount: mask.maskedCount,
        };
      } catch (err) {
        return { ok: false, reason: `Screenshot failed fail-closed: ${redactSecrets(String(err))}` };
      } finally {
        if (restoreMasks) {
          await restoreMasks().catch(() => {});
        }
        if (scriptExecutionDisabled && dbg.isAttached()) {
          try {
            await dbg.sendCommand('Emulation.setScriptExecutionDisabled', { value: false });
          } catch {
            // Detach below also clears emulation state.
          }
        }
        if (attachedDebugger && dbg.isAttached()) {
          try {
            dbg.detach();
          } catch {
            // Ignore detach error
          }
        }
      }
    },
  };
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
  const sessionDnsLookup = getSessionDnsLookup();

  targetSession.webRequest.onBeforeRequest((details, callback) => {
    if (details.url === 'about:blank') {
      callback({ cancel: false });
      return;
    }
    void validateNavigationHop(details.url, runtime.getEngine(), sessionDnsLookup)
      .then((decision) => {
        if (!decision.allowed) {
          const safeUrl = redactUrl(details.url);
          try {
            runtime.getLedger().append({
              actor: 'browser',
              action: 'browser.request',
              target: safeUrl,
              decision: 'block',
              reason: decision.reason,
            });
          } catch {
            // Fail closed below regardless
          }
          if (details.resourceType === 'mainFrame') {
            mainWindow?.webContents.send('karo:browser-event', {
              url: safeUrl,
              blocked: decision.reason,
            });
          }
          callback({ cancel: true });
          return;
        }
        callback({ cancel: false });
      })
      .catch(() => {
        callback({ cancel: true });
      });
  });

  targetSession.webRequest.onHeadersReceived((details, callback) => {
    if (details.resourceType === 'mainFrame' && details.responseHeaders) {
      lastBrowserAudit = analyzeSecurityHeaders(redactUrl(details.url), details.responseHeaders, details.statusCode);
      mainWindow?.webContents.send('karo:browser-event', {
        url: redactUrl(details.url),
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

  const checkSyncScope = (rawUrl: string, action: string): boolean => {
    if (rawUrl === 'about:blank') return true;
    const dec = runtime.getEngine().isTargetAllowed(rawUrl);
    if (!dec.allowed) {
      const safeUrl = redactUrl(rawUrl);
      runtime.getLedger().append({ actor: 'browser', action, target: safeUrl, decision: 'block', reason: dec.reason });
      mainWindow?.webContents.send('karo:browser-event', { url: safeUrl, blocked: dec.reason });
      return false;
    }
    return true;
  };

  targetBrowserView.webContents.setWindowOpenHandler(({ url }) => {
    const safeUrl = url ? redactUrl(url) : '(empty)';
    runtime.getLedger().append({
      actor: 'browser',
      action: 'browser.window_open',
      target: safeUrl,
      decision: 'block',
      reason: 'Popup window.open blocked by scope guard.',
    });
    mainWindow?.webContents.send('karo:browser-event', {
      url: url ? safeUrl : 'about:blank',
      blocked: `Blocked popup window.open to ${safeUrl}`,
    });
    return { action: 'deny' };
  });

  targetBrowserView.webContents.on('will-navigate', (ev, url) => {
    if (!checkSyncScope(url, 'browser.will_navigate')) {
      ev.preventDefault();
    }
  });

  targetBrowserView.webContents.on('will-redirect', (ev, url) => {
    if (!checkSyncScope(url, 'browser.will_redirect')) {
      ev.preventDefault();
    }
  });

  targetBrowserView.webContents.on('did-frame-navigate', (_ev, url, _httpCode, _statusText, isMainFrame) => {
    if (url === 'about:blank') return;
    void validateNavigationHop(url, runtime.getEngine(), sessionDnsLookup)
      .then((res) => {
        if (!res.allowed) {
          const safeUrl = redactUrl(url);
          runtime.getLedger().append({ actor: 'browser', action: 'browser.frame_navigated', target: safeUrl, decision: 'block', reason: res.reason });
          if (isMainFrame) {
            void targetBrowserView?.webContents.loadURL('about:blank');
            mainWindow?.webContents.send('karo:browser-event', { url: safeUrl, blocked: res.reason });
          }
        }
      })
      .catch(() => {
        if (isMainFrame) void targetBrowserView?.webContents.loadURL('about:blank');
      });
  });

  targetSession.on('will-download', (ev, item) => {
    ev.preventDefault();
    runtime.getLedger().append({
      actor: 'browser',
      action: 'browser.download',
      target: redactUrl(item.getURL()),
      decision: 'block',
      reason: 'Downloads denied by default.',
    });
  });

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

  const blockMainWindowNavigation = (event: Electron.Event, rawUrl: string, action: string): void => {
    if (isTrustedMainWindowUrl(rawUrl)) return;
    event.preventDefault();
    const safeUrl = redactUrl(rawUrl);
    try {
      runtime.getLedger().append({
        actor: 'security',
        action,
        target: safeUrl,
        decision: 'block',
        reason: 'Main window navigation outside the trusted Karo renderer was blocked.',
      });
    } catch {
      // Fail closed even if the audit write fails.
    }
  };

  mainWindow.webContents.on('will-frame-navigate', (details) => {
    blockMainWindowNavigation(details, details.url, 'browser.main_frame_navigate');
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    blockMainWindowNavigation(event, url, 'browser.main_will_navigate');
  });
  mainWindow.webContents.on('will-redirect', (event, url) => {
    blockMainWindowNavigation(event, url, 'browser.main_will_redirect');
  });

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
    runtime.getApprovalGate().dismissAllPending();
    for (const ctrl of activeAborts.values()) {
      ctrl.abort();
    }
    activeAborts.clear();
    activeProcesses.clear();
    targetBrowserView = null;
    mainWindow = null;
  });
}

function registerIpc(): void {
  const handle = <TArgs extends unknown[], TResult>(
    channel: string,
    listener: (event: IpcMainInvokeEvent, ...args: TArgs) => TResult
  ): void => {
    ipcMain.handle(channel, (event, ...args) => {
      const frame = event.senderFrame;
      const senderUrl = frame?.url ?? event.sender.getURL();
      const trusted =
        Boolean(mainWindow) &&
        event.sender === mainWindow!.webContents &&
        frame === mainWindow!.webContents.mainFrame &&
        isTrustedMainWindowUrl(senderUrl);
      if (!trusted) {
        try {
          runtime.getLedger().append({
            actor: 'security',
            action: 'ipc.untrusted_sender',
            target: redactUrl(senderUrl),
            decision: 'block',
            reason: 'IPC invocation from a frame outside the trusted Karo renderer was denied.',
          });
        } catch {
          // Throw below regardless.
        }
        throw new Error('IPC denied: untrusted sender frame.');
      }
      return listener(event, ...(args as TArgs));
    });
  };

  handle('karo:get-state', () => {
    const verification = runtime.getLedger().verify();
    return {
      workspaceRoot: runtime.getRepoRoot(),
      scope: runtime.getScope(),
      hasVaultKey: vault.hasKey(),
      ledgerValid: verification.valid,
      ledgerCount: verification.count,
      modifiedFiles: runtime.getWorktrees().getModifiedFiles(),
      findings: runtime.getFindings(),
      jobs: [...jobs],
      browserPolicy: getBrowserPolicyState(),
      storageStatus: runtime.getStorageStatus(),
      playbookStats: runtime.getPlaybookStats(),
      lastProxyStats: runtime.getLastProxyStats(),
    };
  });

  handle('karo:select-workspace', async () => {
    if (!mainWindow) return null;
    const picked = await dialog.showOpenDialog(mainWindow, {
      properties: ['openDirectory'],
      title: 'Select Repository / Assessment Folder',
    });
    if (picked.canceled || !picked.filePaths[0]) return null;
    const nextRoot = picked.filePaths[0];
    runtime = new KaroRuntime(nextRoot);
    bindApprovalResponder();
    saveLastWorkspace(nextRoot);
    emitPolicyChanged();
    return { workspaceRoot: nextRoot, scope: runtime.getScope() };
  });

  const ScopePatchSchema = z
    .object({
      allowedTargets: z.array(z.string().min(1)).optional(),
      deniedTargets: z.array(z.string().min(1)).optional(),
      allowPrivateNetwork: z.boolean().optional(),
      browserCapability: BrowserCapabilitySchema.optional(),
      screenshotEgress: ScreenshotEgressSchema.optional(),
      scannerMode: ScannerModeSchema.optional(),
      scannerBinaries: ScannerBinariesSchema.optional(),
      nucleiTemplatesDir: z.string().min(3).optional(),
      ffufWordlistsDir: z.string().min(3).optional(),
      semgrepRulesDir: z.string().min(3).optional(),
    })
    .strict();

  handle('karo:save-scope', (_e, rawPatch: unknown) => {
    const patch = ScopePatchSchema.parse(rawPatch);
    const next = runtime.updateScope(patch);
    emitPolicyChanged();
    return next;
  });

  const VerifyFindingSchema = z
    .object({
      findingId: z.string().min(1).max(120),
      mode: z.enum(['baseline', 'replay']),
      accessMode: z.enum(['read-only', 'workspace', 'full']),
      worktreeSlug: z.string().min(2).max(48).optional(),
    })
    .strict();

  handle('karo:verify-finding', async (_e, rawReq: unknown) => {
    const req = VerifyFindingSchema.parse(rawReq);
    const outcome = await runtime.verifyFindingPatch({
      findingId: req.findingId,
      mode: req.mode,
      accessMode: req.accessMode,
      worktreeSlug: req.worktreeSlug,
      actor: 'desktop-ui',
    });
    mainWindow?.webContents.send('karo:findings-changed', runtime.getFindings());
    return {
      ok: outcome.ok,
      blocked: outcome.blocked,
      finding: outcome.finding,
      error: outcome.error,
      nextCommand: outcome.nextCommand,
    };
  });

  handle('karo:evidence-export', async () => {
    try {
      runtime.getLedger().append({
        actor: 'desktop',
        action: 'evidence.export',
        target: runtime.getScope().engagementName,
        decision: 'info',
        reason: 'Operator exported a signed evidence bundle from Desktop.',
      });
      const created = await createEvidenceBundle(runtime.getRepoRoot(), {
        findings: runtime.getFindings(),
        scope: runtime.getScope(),
        worktrees: runtime.getWorktrees(),
        ledgerPath: runtime.getLedger().getPath(),
        toolVersion: KARO_VERSION,
      });
      const verified = await verifyEvidenceBundle(created.dir);
      return {
        ok: true,
        bundleId: created.bundleId,
        format: created.format,
        dir: created.dir,
        files: created.files,
        auditValid: created.auditValid,
        verified: verified.valid,
        pqcVerified: verified.pqcSignatureValid,
        publicKey: created.publicKey,
        pqcPublicKey: created.pqcPublicKey,
      };
    } catch (err) {
      return {
        ok: false,
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      };
    }
  });

  handle('karo:pqc-audit', async (_e, rawTargetUrl?: unknown) => {
    try {
      const targetUrl = z.string().max(1_000).optional().parse(rawTargetUrl);
      const summary = await runtime.runPqcAudit(targetUrl?.trim() || undefined);
      mainWindow?.webContents.send('karo:findings-changed', runtime.getFindings());
      return {
        ok: true,
        repoFilesScanned: summary.repoFilesScanned,
        findingsCount: summary.findings.length,
        tlsProtocol: summary.tlsProtocol,
        tlsCipher: summary.tlsCipher,
      };
    } catch (err) {
      return {
        ok: false,
        repoFilesScanned: 0,
        findingsCount: 0,
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      };
    }
  });

  const OcrIngestReqSchema = z
    .object({
      provider: z.enum(['local-text', 'unlimited-ocr', 'ollama-glm-ocr', 'cloud-vlm']),
      localEndpointUrl: z.string().url().optional(),
      modelSlug: z.string().min(1).max(120).optional(),
    })
    .strict();

  handle('karo:ocr-ingest', async (_e, rawReq: unknown) => {
    try {
      const req = OcrIngestReqSchema.parse(rawReq);
      if (!mainWindow) {
        return { ok: false, provider: req.provider, acceptedCount: 0, blockedCount: 0, error: 'Main window unavailable.' };
      }
      const picked = await dialog.showOpenDialog(mainWindow, {
        properties: ['openFile'],
        title: 'Select VAPT Report, Spec PDF, or Screenshot for OCR Ingest',
        filters: [{ name: 'Documents & Images', extensions: ['pdf', 'md', 'txt', 'json', 'png', 'jpg', 'jpeg'] }],
      });
      if (picked.canceled || !picked.filePaths[0]) {
        return { ok: false, provider: req.provider, acceptedCount: 0, blockedCount: 0, error: 'Canceled.' };
      }
      const res = await runtime.ingestOcrDocument({
        filePath: picked.filePaths[0],
        provider: req.provider,
        localEndpointUrl: req.localEndpointUrl,
        modelSlug: req.modelSlug,
        cloudOptIn: runtime.isCloudEgressOptedIn(),
        apiKey: vault.getKey() ?? undefined,
      });
      if (res.ok) {
        mainWindow.webContents.send('karo:findings-changed', runtime.getFindings());
      }
      return {
        ok: res.ok,
        provider: res.provider,
        filePath: res.filePath,
        acceptedCount: res.acceptedFindings.length,
        blockedCount: res.blockedTargets.length,
        error: res.error,
      };
    } catch (err) {
      return {
        ok: false,
        provider: 'local-text',
        acceptedCount: 0,
        blockedCount: 0,
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      };
    }
  });

  handle('karo:confirm-cloud-egress', (_e, acceptedWarning: boolean) => {
    const optedIn = runtime.confirmCloudEgress(acceptedWarning);
    emitPolicyChanged();
    return { cloudEgressOptedIn: optedIn };
  });

  handle('karo:revoke-grants', () => {
    const revoked = runtime.getApprovalGate().revokeAll();
    emitPolicyChanged();
    return { revoked };
  });

  handle('karo:approval-respond', (_e, rawDecision) => {
    const decision = ApprovalDecisionSchema.parse(rawDecision);
    const recorded = runtime.getApprovalGate().resolvePendingPrompt(decision);
    emitPolicyChanged();
    return { recorded };
  });

  handle('karo:secret-ref-set', (_e, ref: string, value: string) => {
    const saved = vault.setSecretRef(ref, value);
    if (saved) {
      runtime.getLedger().append({
        actor: 'operator',
        action: 'vault.secret_set',
        target: ref,
        decision: 'info',
        reason: 'Stored DPAPI-encrypted secretRef in KeyVault (value never logged).',
      });
    }
    emitPolicyChanged();
    return { saved };
  });

  handle('karo:secret-ref-clear', (_e, ref: string) => {
    const cleared = vault.clearSecretRef(ref);
    emitPolicyChanged();
    return { cleared };
  });

  handle('karo:screenshot-preview', (_e, handleId: string) => {
    const entry = runtime.getScreenshotStore().get(handleId);
    if (!entry) return { ok: false, error: 'Screenshot handle expired or unavailable.' };
    return { ok: true, dataUrl: `data:${entry.mimeType};base64,${entry.base64}` };
  });
  handle('karo:list-files', () => listWorkspaceFiles(runtime.getRepoRoot()));

  handle('karo:read-file', (_e, relPath: string) => {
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

  handle('karo:vault-set', (_e, apiKey: string) => ({ saved: vault.setKey(apiKey) }));
  handle('karo:vault-clear', () => ({ cleared: vault.clearKey() }));

  handle('karo:agent-run', async (_e, req: AgentRunRequest) => {
    const jobId = `ai-${Date.now()}`;
    const controller = new AbortController();
    activeAborts.set(jobId, controller);
    jobs.unshift({ id: jobId, label: `AI: ${req.prompt.slice(0, 42)}`, kind: 'ai', status: 'running', startedAt: new Date().toISOString() });
    emitJobs();
    try {
      const res = await runtime.runSecurityPrompt({
        ...req,
        apiKey: vault.getKey(),
        browser: buildDesktopBrowserDriver(),
        resolveSecretRef: (ref) => vault.resolveSecretRef(ref),
        dnsLookup: getSessionDnsLookup(),
        signal: controller.signal,
        untrustedContext: lastBrowserAudit
          ? { source: lastBrowserAudit.url, body: JSON.stringify(lastBrowserAudit) }
          : undefined,
        onStep: (step) => {
          mainWindow?.webContents.send('karo:agent-step', step);
        },
      });
      activeAborts.delete(jobId);
      updateJobStatus(jobId, 'done');
      emitPolicyChanged();
      if (res.findingsAdded.length > 0) {
        mainWindow?.webContents.send('karo:findings-changed', runtime.getFindings());
      }
      const v = runtime.getLedger().verify();
      return {
        reply: res.reply,
        costUsd: res.costUsd,
        ledgerValid: v.valid,
        steps: res.steps,
        findingsAdded: res.findingsAdded,
      };
    } catch (err) {
      activeAborts.delete(jobId);
      updateJobStatus(jobId, controller.signal.aborted ? 'stopped' : 'failed');
      const v = runtime.getLedger().verify();
      return {
        reply: '',
        blockedReason: err instanceof Error ? err.message : String(err),
        ledgerValid: v.valid,
        steps: [],
        findingsAdded: [],
      };
    }
  });

  handle('karo:term-run', (_e, command: string, accessMode: AccessMode) => {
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

  handle('karo:job-stop', (_e, jobId: string) => {
    const abortCtrl = activeAborts.get(jobId);
    if (abortCtrl) {
      abortCtrl.abort();
      activeAborts.delete(jobId);
      updateJobStatus(jobId, 'stopped');
      return { stopped: true };
    }
    const proc = activeProcesses.get(jobId);
    if (proc) {
      proc.kill();
      activeProcesses.delete(jobId);
      updateJobStatus(jobId, 'stopped');
      return { stopped: true };
    }
    return { stopped: false };
  });

  handle('karo:browser-nav', async (_e, rawUrl: string) => {
    const trimmed = rawUrl.trim();
    const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
    const normalized = hasExplicitScheme ? trimmed : `https://${trimmed}`;
    const safeUrl = redactUrl(normalized);
    const decision = await validateNavigationHop(normalized, runtime.getEngine(), getSessionDnsLookup());
    runtime.getLedger().append({
      actor: 'browser',
      action: 'browser.navigate',
      target: safeUrl,
      decision: decision.allowed ? 'allow' : 'block',
      reason: decision.reason,
    });
    if (!decision.allowed) {
      return { allowed: false, url: safeUrl, reason: decision.reason };
    }
    if (targetBrowserView) {
      void targetBrowserView.webContents.loadURL(normalized);
    }
    return { allowed: true, url: safeUrl };
  });

  handle('karo:browser-bounds', (_e, bounds: BrowserBounds) => {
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

  handle('karo:browser-audit', () => lastBrowserAudit);

  handle('karo:worktree-create', (_e, slug: string) => {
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

  handle('karo:worktree-diff', (_e, slug: string) => {
    try {
      return { ok: true, diff: runtime.getWorktrees().getDiff(slug) };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  });

  handle('karo:ledger-verify', () => runtime.getLedger().verify());
}

void app.whenReady().then(() => {
  const initialRoot = resolveInitialWorkspaceRoot();
  runtime = new KaroRuntime(initialRoot);
  vault = new KeyVault(app.getPath('userData'));
  bindApprovalResponder();
  registerIpc();
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
