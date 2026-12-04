import { contextBridge, ipcRenderer } from 'electron';
import type { KaroDesktopApi } from '@shared/ipc';

const api: KaroDesktopApi = {
  getState: () => ipcRenderer.invoke('karo:get-state'),
  selectWorkspace: () => ipcRenderer.invoke('karo:select-workspace'),
  saveScope: (patch) => ipcRenderer.invoke('karo:save-scope', patch),
  listFiles: () => ipcRenderer.invoke('karo:list-files'),
  readFilePreview: (relPath) => ipcRenderer.invoke('karo:read-file', relPath),
  setVaultKey: (apiKey) => ipcRenderer.invoke('karo:vault-set', apiKey),
  clearVaultKey: () => ipcRenderer.invoke('karo:vault-clear'),
  runAgentPrompt: (req) => ipcRenderer.invoke('karo:agent-run', req),
  runTerminalCommand: (command, accessMode) => ipcRenderer.invoke('karo:term-run', command, accessMode),
  stopJob: (jobId) => ipcRenderer.invoke('karo:job-stop', jobId),
  navigateBrowser: (url) => ipcRenderer.invoke('karo:browser-nav', url),
  setBrowserBounds: (bounds) => ipcRenderer.invoke('karo:browser-bounds', bounds),
  getBrowserAudit: () => ipcRenderer.invoke('karo:browser-audit'),
  createFixWorktree: (slug) => ipcRenderer.invoke('karo:worktree-create', slug),
  getWorktreeDiff: (slug) => ipcRenderer.invoke('karo:worktree-diff', slug),
  verifyLedger: () => ipcRenderer.invoke('karo:ledger-verify'),
  onTerminalData: (cb) => {
    const listener = (_e: Electron.IpcRendererEvent, payload: { jobId: string; chunk: string }) => cb(payload);
    ipcRenderer.on('karo:term-data', listener);
    return () => ipcRenderer.removeListener('karo:term-data', listener);
  },
  onBrowserEvent: (cb) => {
    const listener = (_e: Electron.IpcRendererEvent, payload: Parameters<Parameters<KaroDesktopApi['onBrowserEvent']>[0]>[0]) => cb(payload);
    ipcRenderer.on('karo:browser-event', listener);
    return () => ipcRenderer.removeListener('karo:browser-event', listener);
  },
  onJobsChanged: (cb) => {
    const listener = (_e: Electron.IpcRendererEvent, jobs: Parameters<Parameters<KaroDesktopApi['onJobsChanged']>[0]>[0]) => cb(jobs);
    ipcRenderer.on('karo:jobs-changed', listener);
    return () => ipcRenderer.removeListener('karo:jobs-changed', listener);
  },
};

contextBridge.exposeInMainWorld('karoApi', api);
