import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { beforeAll, describe, expect, it } from 'vitest';
import { collectMaskTargets, hideFieldsForCapture, type CdpDomNode } from '@core/browser/maskTargets';
import { loadOrCreateScope } from '@core/karoRuntime';

const REPO_ROOT = path.resolve(__dirname, '..');
const ELECTRON_EXE = path.join(REPO_ROOT, 'node_modules', 'electron', 'dist', 'electron.exe');
const CDP_PORT = 9352;

interface CdpTarget {
  type: string;
  url: string;
  webSocketDebuggerUrl: string;
}

interface CdpMessage {
  id?: number;
  error?: { message?: string };
  result?: {
    result?: { value?: unknown };
    exceptionDetails?: { text?: string; exception?: { description?: string } };
    root?: CdpDomNode;
    data?: string;
  } & Record<string, unknown>;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function listTargets(): Promise<CdpTarget[]> {
  const res = await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`);
  if (!res.ok) return [];
  return (await res.json()) as CdpTarget[];
}

async function waitForTarget(predicate: (target: CdpTarget) => boolean, timeoutMs: number): Promise<CdpTarget> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const target = (await listTargets()).find(predicate);
      if (target) return target;
    } catch {
      // Electron is still binding the CDP port.
    }
    await sleep(200);
  }
  throw new Error('Timed out waiting for Electron CDP target');
}

async function connectCdp(wsUrl: string) {
  const ws = new WebSocket(wsUrl);
  const pending = new Map<number, (message: CdpMessage) => void>();
  let nextId = 1;
  ws.onmessage = (event) => {
    const message = JSON.parse(String(event.data)) as CdpMessage;
    if (message.id && pending.has(message.id)) {
      pending.get(message.id)!(message);
      pending.delete(message.id);
    }
  };
  await new Promise<void>((resolve, reject) => {
    ws.onopen = () => resolve();
    ws.onerror = (event) => reject(event);
  });
  const send = (method: string, params: Record<string, unknown> = {}) =>
    new Promise<CdpMessage>((resolve) => {
      const id = nextId++;
      pending.set(id, resolve);
      ws.send(JSON.stringify({ id, method, params }));
    });
  const command = async (method: string, params: Record<string, unknown> = {}): Promise<CdpMessage['result']> => {
    const response = await send(method, params);
    if (response.error) throw new Error(`${method} failed: ${response.error.message ?? 'unknown error'}`);
    return response.result;
  };
  const evaluate = async (expression: string): Promise<unknown> => {
    const response = await send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (response.result?.exceptionDetails) {
      throw new Error(
        response.result.exceptionDetails.exception?.description ?? response.result.exceptionDetails.text ?? 'CDP evaluation failed'
      );
    }
    return response.result?.result?.value;
  };
  await send('Runtime.enable');
  return { ws, evaluate, send, command };
}

function startServer(host: string, handler: http.RequestListener): Promise<{ server: http.Server; port: number }> {
  const server = http.createServer(handler);
  return new Promise((resolve) => {
    server.listen(0, host, () => resolve({ server, port: (server.address() as { port: number }).port }));
  });
}

interface Rect {
  left: number;
  top: number;
  width: number;
  height: number;
}

/** Minimal 8-bit PNG decoder (filters 0-4) so the test can prove secret pixels are gone. */
function decodePng(buf: Buffer): { width: number; height: number; channels: number; pixels: Buffer } {
  if (buf.length < 8 || buf.readUInt32BE(0) !== 0x89504e47) throw new Error('Not a PNG');
  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idat: Buffer[] = [];
  while (offset + 8 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.toString('ascii', offset + 4, offset + 8);
    const data = buf.subarray(offset + 8, offset + 8 + length);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8] ?? 0;
      colorType = data[9] ?? 0;
    } else if (type === 'IDAT') {
      idat.push(data);
    } else if (type === 'IEND') {
      break;
    }
    offset += 12 + length;
  }
  if (bitDepth !== 8) throw new Error(`Unsupported PNG bit depth ${bitDepth}`);
  const channels = colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 0 ? 1 : 0;
  if (!channels) throw new Error(`Unsupported PNG color type ${colorType}`);

  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = width * channels;
  const out = Buffer.alloc(stride * height);
  let pos = 0;
  for (let y = 0; y < height; y++) {
    const filter = raw[pos++]!;
    const row = y * stride;
    for (let x = 0; x < stride; x++) {
      const byte = raw[pos++]!;
      const left = x >= channels ? out[row + x - channels]! : 0;
      const up = y > 0 ? out[row - stride + x]! : 0;
      const upLeft = y > 0 && x >= channels ? out[row - stride + x - channels]! : 0;
      let value: number;
      switch (filter) {
        case 0:
          value = byte;
          break;
        case 1:
          value = (byte + left) & 0xff;
          break;
        case 2:
          value = (byte + up) & 0xff;
          break;
        case 3:
          value = (byte + ((left + up) >> 1)) & 0xff;
          break;
        case 4: {
          const p = left + up - upLeft;
          const pa = Math.abs(p - left);
          const pb = Math.abs(p - up);
          const pc = Math.abs(p - upLeft);
          const pred = pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft;
          value = (byte + pred) & 0xff;
          break;
        }
        default:
          throw new Error(`Unsupported PNG filter ${filter}`);
      }
      out[row + x] = value;
    }
  }
  return { width, height, channels, pixels: out };
}

function countDarkPixels(base64Png: string, rect: Rect): number {
  const image = decodePng(Buffer.from(base64Png, 'base64'));
  const x0 = Math.max(0, Math.floor(rect.left));
  const y0 = Math.max(0, Math.floor(rect.top));
  const x1 = Math.min(image.width, Math.ceil(rect.left + rect.width));
  const y1 = Math.min(image.height, Math.ceil(rect.top + rect.height));
  let dark = 0;
  for (let y = y0; y < y1; y++) {
    for (let x = x0; x < x1; x++) {
      const i = (y * image.width + x) * image.channels;
      const r = image.pixels[i] ?? 0;
      const g = image.pixels[image.channels > 1 ? i + 1 : i] ?? r;
      const b = image.pixels[image.channels > 2 ? i + 2 : i] ?? r;
      if (0.299 * r + 0.587 * g + 0.114 * b < 100) dark++;
    }
  }
  return dark;
}

describe('Karo Electron security integration (0.1.1)', () => {
  beforeAll(() => {
    execFileSync(process.execPath, [path.join(REPO_ROOT, 'node_modules', 'electron-vite', 'bin', 'electron-vite.js'), 'build'], {
      cwd: REPO_ROOT,
      stdio: 'ignore',
    });
  }, 60_000);

  it('exercises pre-request SSRF, main-window navigation isolation, and frozen-page secret masking', async () => {
    if (!fs.existsSync(ELECTRON_EXE)) {
      throw new Error(`Missing Electron executable at ${ELECTRON_EXE}`);
    }

    const deniedRequests: string[] = [];
    const allowedRequests: string[] = [];
    const denied = await startServer('127.0.0.2', (req, res) => {
      deniedRequests.push(req.url ?? '');
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('DENIED_SERVER_REACHED');
    });

    const allowed = await startServer('127.0.0.1', (req, res) => {
      allowedRequests.push(req.url ?? '');
      if (req.url === '/redirect' || req.url === '/live-redirect') {
        res.writeHead(302, { Location: `http://denied.test:${denied.port}/redirected` });
        res.end();
        return;
      }
      if (req.url === '/page') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<!doctype html><html><head><title>allowed-page</title></head><body>
          <h1>allowed</h1>
          <img src="http://denied.test:${denied.port}/img">
          <iframe src="http://denied.test:${denied.port}/frame"></iframe>
          <a id="go" href="http://denied.test:${denied.port}/direct">go</a>
        </body></html>`);
        return;
      }
      if (req.url === '/mask-parent') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<!doctype html><html><head><title>mask-parent</title><style>
          body { margin:0; background:#fff; } iframe { position:absolute; left:300px; top:200px; width:420px; height:220px; border:0; }
        </style></head><body><iframe src="/mask-child"></iframe></body></html>`);
        return;
      }
      if (req.url === '/mask-child') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<!doctype html><html><body style="margin:0;background:#fff">
          <div style="height:30px"></div>
          <input id="secret" type="password" value="TOPSECRET_9912" style="margin-left:20px;width:240px;height:44px;font-size:26px;background:#fff;color:#000;border:1px solid #000">
          <script>
            // Hostile page code: continuously try to force the secret field back into view.
            window.__ticks = 0;
            setInterval(() => {
              window.__ticks++;
              const el = document.querySelector('#secret');
              if (el) el.style.setProperty('visibility', 'visible', 'important');
            }, 5);
          </script>
        </body></html>`);
        return;
      }
      if (req.url === '/evil') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<!doctype html><html><body>evil</body></html>');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('allowed');
    });

    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-e2e-repo-'));
    const tmpUser = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-e2e-ud-'));
    loadOrCreateScope(tmpRepo, {
      allowedTargets: ['allowed.test', 'denied.test'],
      deniedTargets: ['127.0.0.2'],
      allowPrivateNetwork: true,
      browserCapability: 'interactive',
      screenshotEgress: 'deny',
    });

    const child: ChildProcess = spawn(
      ELECTRON_EXE,
      [
        '.',
        '--host-resolver-rules=MAP allowed.test 127.0.0.1, MAP denied.test 127.0.0.2',
        `--remote-debugging-port=${CDP_PORT}`,
        '--headless=new',
        `--user-data-dir=${tmpUser}`,
      ],
      { cwd: REPO_ROOT, env: { ...process.env, KARO_WORKSPACE: tmpRepo }, stdio: 'ignore' }
    );

    let mainCdp: Awaited<ReturnType<typeof connectCdp>> | undefined;
    let targetCdp: Awaited<ReturnType<typeof connectCdp>> | undefined;
    let maskCdp: Awaited<ReturnType<typeof connectCdp>> | undefined;

    try {
      const mainPage = await waitForTarget((target) => target.type === 'page' && target.url.startsWith('file://'), 30_000);
      mainCdp = await connectCdp(mainPage.webSocketDebuggerUrl);
      for (let i = 0; i < 50; i++) {
        if ((await mainCdp.evaluate('typeof window.karoApi')) === 'object') break;
        await sleep(200);
      }

      // 1. Allowed page requests denied-host subresources (img + iframe). They must never reach the socket.
      const pageUrl = `http://allowed.test:${allowed.port}/page`;
      const initialNav = (await mainCdp.evaluate(
        `window.karoApi.navigateBrowser(${JSON.stringify(pageUrl)}).then(JSON.stringify)`
      )) as string;
      expect(JSON.parse(initialNav).allowed).toBe(true);
      const pageTarget = await waitForTarget((target) => target.type === 'page' && target.url === pageUrl, 15_000);
      targetCdp = await connectCdp(pageTarget.webSocketDebuggerUrl);
      await sleep(1800);
      expect(deniedRequests).toEqual([]);

      // 2. Page-initiated fetch that follows a 302 to the denied host must also be blocked.
      await targetCdp.evaluate(
        `fetch('/live-redirect', { cache: 'no-store' }).then(() => 'ok').catch(() => 'blocked')`
      );
      await sleep(1500);
      expect(deniedRequests).toEqual([]);

      // 3. Page-initiated main-frame navigation to the denied host must not leave the renderer.
      await targetCdp.evaluate(`location.href = ${JSON.stringify(`http://denied.test:${denied.port}/direct`)}`);
      await sleep(1500);
      expect(deniedRequests).toEqual([]);

      // 4. A 302 from an allowed page to a denied host must be blocked before the redirect request is sent.
      const redirectNav = (await mainCdp.evaluate(
        `window.karoApi.navigateBrowser(${JSON.stringify(`http://allowed.test:${allowed.port}/redirect`)}).then(JSON.stringify)`
      )) as string;
      expect(JSON.parse(redirectNav).allowed).toBe(true);
      await sleep(1800);
      expect(deniedRequests).toEqual([]);

      const auditAfterSsrf = fs.readFileSync(path.join(tmpRepo, '.karo', 'audit.jsonl'), 'utf8');
      expect(auditAfterSsrf).toContain('"action":"browser.request"');
      expect(auditAfterSsrf).toContain('denied.test');

      // 5. Main window navigation to an arbitrary page must be blocked, preserving the preload API only in Karo.
      const evilUrl = `http://127.0.0.1:${allowed.port}/evil`;
      await mainCdp.evaluate(`location.href = ${JSON.stringify(evilUrl)}`);
      await sleep(1500);
      expect(allowedRequests).not.toContain('/evil');
      const afterMainNav = await listTargets();
      expect(afterMainNav.some((target) => target.url === evilUrl)).toBe(false);
      expect(await mainCdp.evaluate('typeof window.karoApi')).toBe('object');
      expect(await mainCdp.evaluate('window.karoApi.getState().then((s) => s.workspaceRoot)')).toBe(tmpRepo);
      const auditAfterMainNav = fs.readFileSync(path.join(tmpRepo, '.karo', 'audit.jsonl'), 'utf8');
      expect(auditAfterMainNav).toContain('browser.main_frame_navigate');

      // 6. Secret masking must be driven from the main process over CDP (page JS is frozen first),
      //    cover a same-origin iframe, remove the actual secret pixels, and restore exactly.
      const maskUrl = `http://allowed.test:${allowed.port}/mask-parent`;
      const maskNav = (await mainCdp.evaluate(
        `window.karoApi.navigateBrowser(${JSON.stringify(maskUrl)}).then(JSON.stringify)`
      )) as string;
      expect(JSON.parse(maskNav).allowed).toBe(true);
      const maskTarget = await waitForTarget((target) => target.type === 'page' && target.url === maskUrl, 15_000);
      maskCdp = await connectCdp(maskTarget.webSocketDebuggerUrl);
      for (let i = 0; i < 50; i++) {
        if ((await maskCdp.evaluate(`Boolean(document.querySelector('iframe')?.contentDocument?.querySelector('#secret'))`)) === true) {
          break;
        }
        await sleep(200);
      }

      await maskCdp.command('DOM.enable');
      await maskCdp.command('Page.enable');

      const geometry = (await maskCdp.evaluate(`(() => {
        const iframe = document.querySelector('iframe');
        const child = iframe.contentDocument;
        const input = child.querySelector('#secret');
        const ir = iframe.getBoundingClientRect();
        const vr = input.getBoundingClientRect();
        return {
          left: ir.left + vr.left,
          top: ir.top + vr.top,
          width: vr.width,
          height: vr.height,
          originalStyle: input.getAttribute('style')
        };
      })()`)) as Rect & { originalStyle: string | null };

      const beforeShot = await maskCdp.command('Page.captureScreenshot', { format: 'png' });
      const beforeDark = countDarkPixels(beforeShot?.data ?? '', geometry);
      expect(beforeDark).toBeGreaterThan(50);

      // Freeze page scripts, then mask through the DOM domain. No overlay is created by page JS.
      await maskCdp.command('Emulation.setScriptExecutionDisabled', { value: true });
      const tree = await maskCdp.command('DOM.getDocument', { depth: -1, pierce: true });
      const root = tree?.root;
      expect(root).toBeTruthy();
      const targets = collectMaskTargets(root!);
      expect(targets).toHaveLength(1);

      const mask = await hideFieldsForCapture(
        (method, params) => maskCdp!.command(method, params),
        root!
      );
      expect(mask.maskedCount).toBe(1);

      await sleep(300);
      const afterShot = await maskCdp.command('Page.captureScreenshot', { format: 'png' });
      const afterDark = countDarkPixels(afterShot?.data ?? '', geometry);
      expect(afterDark).toBe(0);

      await mask.restore();
      await maskCdp.command('Emulation.setScriptExecutionDisabled', { value: false });
      await sleep(250);

      const restoredShot = await maskCdp.command('Page.captureScreenshot', { format: 'png' });
      expect(countDarkPixels(restoredShot?.data ?? '', geometry)).toBeGreaterThan(50);
      expect(
        await maskCdp.evaluate(`document.querySelector('iframe').contentDocument.querySelector('#secret').getAttribute('style')`)
      ).toBe(geometry.originalStyle);
    } finally {
      try {
        targetCdp?.ws.close();
      } catch {
        // Ignore
      }
      try {
        maskCdp?.ws.close();
      } catch {
        // Ignore
      }
      try {
        mainCdp?.ws.close();
      } catch {
        // Ignore
      }
      const exited = new Promise<void>((resolve) => child.once('exit', () => resolve()));
      if (process.platform === 'win32' && child.pid) {
        try {
          execFileSync('taskkill', ['/pid', String(child.pid), '/t', '/f'], { stdio: 'ignore' });
        } catch {
          child.kill();
        }
      } else {
        child.kill();
      }
      await Promise.race([exited, sleep(3000)]);
      await sleep(300);
      denied.server.close();
      allowed.server.close();
      try {
        fs.rmSync(tmpRepo, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
      } catch {
        // Best-effort temp dir cleanup on Windows file locks
      }
      try {
        fs.rmSync(tmpUser, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
      } catch {
        // Windows Defender / Chromium crashpad can briefly hold a handle in os.tmpdir() after exit
      }
    }
  }, 90_000);
});
