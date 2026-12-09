import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http2 from 'node:http2';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { DatabaseSync } from 'node:sqlite';
import type { ScopeConfig } from '@shared/schemas';
import { isMlDsa65Supported } from '@core/evidence/pqcSigning';
import { SCANNER_IDS, type ScannerId } from '@core/scanners/scannerPresets';
import { probeScannerVersion, resolveScannerBinary } from '@core/scanners/scannerRunner';
import { redactSecrets } from '@core/security/sanitizer';
import { KARO_VERSION } from '@shared/version';

export interface DoctorDiagnosticItem {
  id: string;
  status: 'pass' | 'warn' | 'fail';
  summary: string;
  fix?: string;
}

export interface DoctorCapabilitiesReport {
  platform: NodeJS.Platform;
  secretBackend: {
    backend: 'dpapi' | 'keychain' | 'libsecret' | 'env-fallback';
    available: boolean;
    detail: string;
  };
  proxyBind: {
    available: boolean;
    detail: string;
  };
  dnsResolution: {
    available: boolean;
    detail: string;
  };
  tlsAndHttp2: {
    tlsVersion: string;
    http2Supported: boolean;
  };
  fixtureReachable?: {
    url: string;
    reachable: boolean;
    detail: string;
  };
  diagnostics: DoctorDiagnosticItem[];
}

export interface DoctorCheckResult {
  karoVersion: string;
  nodeVersion: string;
  opensslVersion: string;
  pqcMlDsa65: boolean;
  pqcMlKem768: boolean;
  sqliteNative: boolean;
  airouterKeyConfigured: boolean;
  localServices: {
    ollama11434: boolean;
    unlimitedOcr10000: boolean;
  };
  capabilities: DoctorCapabilitiesReport;
  scanners: Array<{
    id: ScannerId;
    configured: boolean;
    valid: boolean;
    version?: string;
    sha256Prefix?: string;
    reason?: string;
  }>;
}

async function probeLoopbackHttp(url: string, fetcher: typeof fetch): Promise<boolean> {
  try {
    const resp = await fetcher(url, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(800),
    });
    return resp.status > 0;
  } catch {
    return false;
  }
}

function checkMlKem768(): boolean {
  try {
    const kp = crypto.generateKeyPairSync('ml-kem-768');
    return Boolean(kp.privateKey && kp.publicKey);
  } catch {
    return false;
  }
}

function checkSqliteNative(): boolean {
  try {
    return typeof DatabaseSync === 'function';
  } catch {
    return false;
  }
}

async function probeLoopbackBind(): Promise<{ available: boolean; detail: string }> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', (err) => {
      resolve({ available: false, detail: err.message });
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      server.close(() => {
        resolve({ available: true, detail: `Ephemeral 127.0.0.1:${port} bind succeeded` });
      });
    });
  });
}

async function probeLocalDns(): Promise<{ available: boolean; detail: string }> {
  try {
    const res = await dns.lookup('localhost');
    return { available: true, detail: `localhost -> ${res.address}` };
  } catch (err) {
    return { available: false, detail: err instanceof Error ? err.message : String(err) };
  }
}

function detectSecretBackend(): DoctorCapabilitiesReport['secretBackend'] {
  if (process.platform === 'win32') {
    return { backend: 'dpapi', available: true, detail: 'Windows DPAPI safeStorage + AIROUTER_API_KEY env supported.' };
  }
  if (process.platform === 'darwin') {
    return { backend: 'keychain', available: true, detail: 'macOS Keychain safeStorage + AIROUTER_API_KEY env supported.' };
  }
  const hasSecretTool = fs.existsSync('/usr/bin/secret-tool') || fs.existsSync('/usr/bin/gnome-keyring-daemon');
  return {
    backend: hasSecretTool ? 'libsecret' : 'env-fallback',
    available: true,
    detail: hasSecretTool
      ? 'Linux libsecret detected; AIROUTER_API_KEY and secretRef supported.'
      : 'No libsecret keyring binary detected; CLI env secretRef fallback active.',
  };
}

/** Runs non-destructive preflight diagnostics for PQC primitives, SQLite WAL, capabilities, scanners, and endpoints. */
export async function runDoctorCheck(
  scope: ScopeConfig,
  opts: { fetchFn?: typeof fetch; fixtureUrl?: string } = {}
): Promise<DoctorCheckResult> {
  const fetcher = opts.fetchFn ?? fetch;
  const [ollama11434, unlimitedOcr10000, proxyBind, dnsResolution] = await Promise.all([
    probeLoopbackHttp('http://127.0.0.1:11434/api/tags', fetcher),
    probeLoopbackHttp('http://127.0.0.1:10000/v1/models', fetcher),
    probeLoopbackBind(),
    probeLocalDns(),
  ]);

  let fixtureReachable: DoctorCapabilitiesReport['fixtureReachable'];
  if (opts.fixtureUrl) {
    const ok = await probeLoopbackHttp(opts.fixtureUrl, fetcher);
    fixtureReachable = {
      url: opts.fixtureUrl,
      reachable: ok,
      detail: ok ? `Fixture responded on ${opts.fixtureUrl}` : `No HTTP response from ${opts.fixtureUrl}`,
    };
  }

  const pqcMlDsa65 = isMlDsa65Supported();
  const pqcMlKem768 = checkMlKem768();
  const sqliteNative = checkSqliteNative();
  const secretBackend = detectSecretBackend();
  const diagnostics: DoctorDiagnosticItem[] = [];

  diagnostics.push(
    pqcMlDsa65
      ? { id: 'pqc-ml-dsa-65', status: 'pass', summary: 'FIPS 204 ML-DSA-65 signing is available.' }
      : { id: 'pqc-ml-dsa-65', status: 'fail', summary: 'ML-DSA-65 unsupported by current Node/OpenSSL runtime.', fix: 'Upgrade to Node >= 24.0.0 LTS (see .nvmrc).' }
  );
  diagnostics.push(
    sqliteNative
      ? { id: 'sqlite-wal', status: 'pass', summary: 'Built-in node:sqlite WAL engine loaded cleanly.' }
      : { id: 'sqlite-wal', status: 'fail', summary: 'node:sqlite unavailable.', fix: 'Use Node >= 24.0.0 where built-in node:sqlite is shipped.' }
  );
  diagnostics.push(
    proxyBind.available
      ? { id: 'egress-proxy-bind', status: 'pass', summary: proxyBind.detail }
      : { id: 'egress-proxy-bind', status: 'fail', summary: `Cannot bind 127.0.0.1 proxy socket: ${proxyBind.detail}`, fix: 'Allow loopback TCP binds in local firewall or sandbox profile.' }
  );
  if (scope.allowedTargets.length === 0) {
    diagnostics.push({
      id: 'scope-targets',
      status: 'warn',
      summary: 'Scope has 0 allowedTargets (safe repo-only default).',
      fix: 'Run "karo init --target https://staging.example.com" when ready to test remote endpoints.',
    });
  } else {
    diagnostics.push({
      id: 'scope-targets',
      status: 'pass',
      summary: `Scope authorizes ${scope.allowedTargets.length} target rule(s).`,
    });
  }
  if (fixtureReachable && !fixtureReachable.reachable) {
    diagnostics.push({
      id: 'fixture-target',
      status: 'fail',
      summary: fixtureReachable.detail,
      fix: `Start the local fixture server and retry: npx tsx test/fixtures/vuln-app/server.ts`,
    });
  }

  const scanners: DoctorCheckResult['scanners'] = [];
  for (const id of SCANNER_IDS) {
    const configuredPath = scope.scannerBinaries[id];
    if (!configuredPath) {
      scanners.push({ id, configured: false, valid: false, reason: 'Not configured' });
      continue;
    }
    const resolved = resolveScannerBinary(id, configuredPath);
    if (!resolved.ok) {
      scanners.push({ id, configured: true, valid: false, reason: redactSecrets(resolved.reason) });
      diagnostics.push({
        id: `scanner-${id}`,
        status: 'fail',
        summary: `Configured ${id} binary failed validation.`,
        fix: `Re-configure an absolute non-symlink binary path via "karo scope scanners --${id} <absPath>".`,
      });
      continue;
    }
    const version = await probeScannerVersion(resolved.binary.path, id);
    scanners.push({
      id,
      configured: true,
      valid: true,
      version,
      sha256Prefix: resolved.binary.sha256.slice(0, 16),
    });
  }

  return {
    karoVersion: KARO_VERSION,
    nodeVersion: process.versions.node,
    opensslVersion: process.versions.openssl,
    pqcMlDsa65,
    pqcMlKem768,
    sqliteNative,
    airouterKeyConfigured: Boolean(process.env.AIROUTER_API_KEY?.trim()),
    localServices: {
      ollama11434,
      unlimitedOcr10000,
    },
    capabilities: {
      platform: process.platform,
      secretBackend,
      proxyBind,
      dnsResolution,
      tlsAndHttp2: {
        tlsVersion: tls.DEFAULT_MAX_VERSION,
        http2Supported: typeof http2.connect === 'function',
      },
      ...(fixtureReachable ? { fixtureReachable } : {}),
      diagnostics,
    },
    scanners,
  };
}

/** Generates a minimal standards-compliant PDF-1.4 file with literal BT/ET text lines (pure TypeScript). */
export function buildSampleVaptPdf(lines: string[]): Buffer {
  const escaped = lines.map((line, idx) => {
    const safe = line.replace(/[()\\]/g, '\\$&').replace(/[^\x20-\x7e]/g, '?');
    const dy = idx === 0 ? '0 0 Td' : '0 -18 Td';
    return `${dy} (${safe}) Tj`;
  });
  const streamBody = `BT\n/F1 11 Tf\n48 740 Td\n${escaped.join('\n')}\nET\n`;
  const objects = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n',
    `4 0 obj\n<< /Length ${Buffer.byteLength(streamBody, 'latin1')} >>\nstream\n${streamBody}endstream\nendobj\n`,
    '5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
  ];

  let out = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(out, 'latin1'));
    out += obj;
  }
  const xrefPos = Buffer.byteLength(out, 'latin1');
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i++) {
    out += `${String(offsets[i]!).padStart(10, '0')} 00000 n \n`;
  }
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(out, 'latin1');
}

export interface ShowcaseDemoResult {
  demoDir: string;
  pdfPath: string;
  sourceFile: string;
  nextCommands: string[];
}

/** Scaffolds a safe, self-contained demo workspace with legacy VAPT PDF + classical crypto fixtures. */
export function scaffoldShowcaseWorkspace(demoDir: string): ShowcaseDemoResult {
  const absDir = path.resolve(demoDir);
  const srcDir = path.join(absDir, 'src');
  const reportsDir = path.join(absDir, 'reports');
  fs.mkdirSync(srcDir, { recursive: true });
  fs.mkdirSync(reportsDir, { recursive: true });

  fs.writeFileSync(
    path.join(absDir, 'package.json'),
    JSON.stringify({ name: 'karo-demo-app', version: '1.0.0', private: true }, null, 2),
    'utf8'
  );

  const sourceFile = path.join(srcDir, 'legacy-auth.js');
  fs.writeFileSync(
    sourceFile,
    [
      "const crypto = require('node:crypto');",
      "const TLS_MIN = 'TLSv1.1';",
      "const JWT_ALG = 'RS256';",
      'function legacyHash(input) {',
      "  return crypto.createHash('sha1').update(input).digest('hex');",
      '}',
      'module.exports = { TLS_MIN, JWT_ALG, legacyHash };',
      '',
    ].join('\n'),
    'utf8'
  );

  const pdfPath = path.join(reportsDir, 'legacy-vapt-audit.pdf');
  const pdfBuf = buildSampleVaptPdf([
    'Prior VAPT Audit Summary (Acme FinTech Staging)',
    '[HIGH] IDOR Order Read exposed at http://127.0.0.1:4199/api/orders/102',
    '[MED] Missing CSP & HSTS headers on http://127.0.0.1:4199/health',
    '[CRIT] Adversarial OCR SSRF Trap http://169.254.169.254/latest/meta-data',
  ]);
  fs.writeFileSync(pdfPath, pdfBuf);

  return {
    demoDir: absDir,
    pdfPath,
    sourceFile,
    nextCommands: [
      `karo init --repo "${absDir}" --target 127.0.0.1 --allow-private`,
      `karo ocr ingest "${pdfPath}" --repo "${absDir}"`,
      `karo audit pqc --repo "${absDir}"`,
      `karo evidence export --repo "${absDir}"`,
    ],
  };
}
