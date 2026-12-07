import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import type { AuditLedger } from '@core/audit/auditLedger';
import { validateNavigationHop, type DnsLookupFn } from '@core/browser/navigationGuard';
import type { ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
import type { FindingItem } from '@shared/schemas';

const SKIP_DIRS = new Set(['.git', 'node_modules', '.karo', 'dist', 'out', 'release', 'build', '.next']);
const SCAN_EXTS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.py', '.go', '.json', '.yml', '.yaml', '.pem', '.crt', '.cer', '.conf', '.env']);
const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

export interface PqcAuditSummary {
  repoFilesScanned: number;
  tlsCheckedUrl?: string;
  tlsProtocol?: string;
  tlsCipher?: string;
  findings: FindingItem[];
}

function makeFindingId(seed: string): string {
  return `pqc-${crypto.createHash('sha256').update(seed).digest('hex').slice(0, 10)}`;
}

function walkRepoFiles(repoRoot: string, maxFiles = 500): string[] {
  const results: string[] = [];
  const stack: string[] = [repoRoot];
  while (stack.length > 0 && results.length < maxFiles) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (results.length >= maxFiles) break;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) {
          stack.push(path.join(dir, entry.name));
        }
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (SCAN_EXTS.has(ext) || entry.name.startsWith('.env')) {
        results.push(path.join(dir, entry.name));
      }
    }
  }
  return results;
}

/** Deterministically audits repo certificates, JWT/TLS settings, and classical crypto callsites for PQC readiness. */
export function auditRepoPqc(repoRoot: string, engine: ScopeEngine, maxFiles = 500): { filesScanned: number; findings: FindingItem[] } {
  const files = walkRepoFiles(repoRoot, maxFiles);
  const findings: FindingItem[] = [];
  const seenIds = new Set<string>();
  const push = (item: FindingItem): void => {
    if (seenIds.has(item.id)) return;
    seenIds.add(item.id);
    findings.push(item);
  };

  for (const absPath of files) {
    const contained = engine.checkRepoPath(absPath);
    if (!contained.allowed) continue;
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(absPath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink() || !stat.isFile() || stat.size > 256 * 1024) continue;

    let text: string;
    try {
      text = fs.readFileSync(absPath, 'utf8');
    } catch {
      continue;
    }
    const rel = path.relative(repoRoot, absPath).replace(/\\/g, '/');

    // 1. Real X.509 Certificate inspection via built-in OpenSSL X509Certificate
    const certs = text.match(PEM_CERT_RE) ?? [];
    for (const pem of certs.slice(0, 5)) {
      try {
        const cert = new crypto.X509Certificate(pem);
        const keyType = cert.publicKey.asymmetricKeyType;
        const details = cert.publicKey.asymmetricKeyDetails ?? {};
        if (keyType === 'rsa' || keyType === 'ec' || keyType === 'dsa') {
          const bits = details.modulusLength ?? 0;
          const severity: FindingItem['severity'] = keyType === 'rsa' && bits > 0 && bits < 2048 ? 'HIGH' : 'MED';
          push({
            id: makeFindingId(`cert:${rel}:${keyType}:${bits}`),
            severity,
            title: `Classical ${keyType.toUpperCase()}${bits ? `-${bits}` : ''} X.509 certificate requires PQC migration path`,
            target: rel,
            description: redactSecrets(
              `Subject: ${cert.subject}. Classical asymmetric certificates are vulnerable to harvest-now-decrypt-later / Shor attacks; plan hybrid ML-DSA-65 (FIPS 204) / crypto-agility upgrade.`
            ),
            pocCommand: `karo audit pqc --repo .`,
            pocVerified: false,
            testStatus: 'pending',
            verificationStatus: 'open',
            verificationHistory: [],
            createdAt: new Date().toISOString(),
          });
        }
      } catch {
        // Ignore non-X509 or truncated fixture certificates
      }
    }

    // 2. Weak/legacy TLS versions and broken hashes
    if (/\b(?:TLSv1(?:\.0|\.1)?|SSLv3|minVersion\s*:\s*['"]TLSv1\b)/i.test(text)) {
      push({
        id: makeFindingId(`tls-legacy:${rel}`),
        severity: 'HIGH',
        title: 'Legacy TLS 1.0/1.1 or SSLv3 configuration detected',
        target: rel,
        description: `Deprecated TLS version string in ${rel}. Enforce TLS 1.3 minimum with hybrid PQC key exchange (X25519MLKEM768) where supported.`,
        pocCommand: `karo audit pqc --repo .`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'open',
        verificationHistory: [],
        createdAt: new Date().toISOString(),
      });
    }

    // 3. JWT classical / 'none' algorithm detection
    const jwtNoneMatch = /alg\s*['":=]+\s*['"]none['"]/i.test(text);
    if (jwtNoneMatch) {
      push({
        id: makeFindingId(`jwt-none:${rel}`),
        severity: 'CRIT',
        title: "JWT 'alg: none' bypass pattern detected",
        target: rel,
        description: `Unsigned JWT configuration ('alg: none') detected in ${rel}. Reject unsecured JWTs explicitly and enforce strong algorithm allowlists.`,
        pocCommand: `karo audit pqc --repo .`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'open',
        verificationHistory: [],
        createdAt: new Date().toISOString(),
      });
    } else if (/\b(?:RS256|ES256|PS256)\b/.test(text) && /(jwt|token|sign|verify)/i.test(text)) {
      push({
        id: makeFindingId(`jwt-classical:${rel}`),
        severity: 'LOW',
        title: 'Classical-only JWT signing (RS256/ES256) in source',
        target: rel,
        description: `Token signing in ${rel} relies solely on RSA/ECDSA (no crypto-agile kid/alg versioned envelope for FIPS 204 ML-DSA migration).`,
        pocCommand: `karo audit pqc --repo .`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'open',
        verificationHistory: [],
        createdAt: new Date().toISOString(),
      });
    }

    // 4. RSA / classical keygen or SHA-1/MD5 cryptographic signature calls
    if (/createHash\(\s*['"](?:md5|sha1)['"]\s*\)|createSign\(\s*['"]RSA-SHA1['"]\s*\)/i.test(text)) {
      push({
        id: makeFindingId(`weak-hash:${rel}`),
        severity: 'MED',
        title: 'Weak SHA-1 / MD5 hash or signature primitive detected',
        target: rel,
        description: `Replace MD5/SHA-1 cryptographic digests in ${rel} with SHA-256 / SHA3-256 (128-bit+ post-quantum symmetric security).`,
        pocCommand: `karo audit pqc --repo .`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'open',
        verificationHistory: [],
        createdAt: new Date().toISOString(),
      });
    }
  }

  return { filesScanned: files.length, findings };
}

/** Performs an SSRF-safe, DNS-pinned TLS 1.3 & PQC key-exchange/cert posture probe on an in-scope HTTPS target. */
export async function auditTlsPqc(
  targetUrl: string,
  engine: ScopeEngine,
  ledger: AuditLedger,
  dnsLookup?: DnsLookupFn
): Promise<{ ok: boolean; protocol?: string; cipher?: string; findings: FindingItem[]; error?: string }> {
  const hop = await validateNavigationHop(targetUrl, engine, dnsLookup);
  if (!hop.allowed || !hop.parsedUrl || !hop.resolvedIps?.length) {
    ledger.append({
      actor: 'pqc',
      action: 'pqc.tls_block',
      target: redactUrl(targetUrl),
      decision: 'block',
      reason: hop.reason,
    });
    return { ok: false, findings: [], error: hop.reason };
  }
  if (hop.parsedUrl.protocol !== 'https:') {
    return { ok: false, findings: [], error: `PQC TLS audit requires https:// URL (received ${hop.parsedUrl.protocol}).` };
  }

  const pinnedIp = hop.resolvedIps[0]!;
  const port = Number(hop.parsedUrl.port || 443);
  const servername = hop.parsedUrl.hostname;
  const safeUrl = redactUrl(targetUrl);

  return await new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: pinnedIp,
        port,
        servername,
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
      },
      () => {
        try {
          const protocol = socket.getProtocol() ?? 'unknown';
          const cipherInfo = socket.getCipher();
          const cipherName = cipherInfo?.name ?? 'unknown';
          const peerCert = socket.getPeerCertificate(false);
          const ephem = socket.getEphemeralKeyInfo() as { type?: string; name?: string; size?: number } | null;

          const findings: FindingItem[] = [];
          if (protocol !== 'TLSv1.3') {
            findings.push({
              id: makeFindingId(`tls-proto:${safeUrl}`),
              severity: protocol === 'TLSv1.2' ? 'MED' : 'HIGH',
              title: `Endpoint negotiated ${protocol} instead of TLS 1.3`,
              target: safeUrl,
              description: `Pinned handshake to ${pinnedIp}:${port} negotiated ${protocol} (${cipherName}). Upgrade edge TLS to 1.3 and enable hybrid X25519MLKEM768 key exchange.`,
              pocCommand: `karo audit pqc ${safeUrl}`,
              pocVerified: false,
              testStatus: 'pending',
              verificationStatus: 'open',
              verificationHistory: [],
              createdAt: new Date().toISOString(),
            });
          }
          const kexName = ephem?.name ?? '';
          if (kexName && !/mlkem|kyber/i.test(kexName)) {
            findings.push({
              id: makeFindingId(`tls-kex:${safeUrl}`),
              severity: 'LOW',
              title: `Classical-only TLS key exchange (${kexName}) without ML-KEM hybrid`,
              target: safeUrl,
              description: `Negotiated ephemeral group '${kexName}' (${ephem?.size ?? '?'} bits). Enable FIPS 203 hybrid key agreement (X25519MLKEM768) for harvest-now-decrypt-later resistance.`,
              pocCommand: `karo audit pqc ${safeUrl}`,
              pocVerified: false,
              testStatus: 'pending',
              verificationStatus: 'open',
              verificationHistory: [],
              createdAt: new Date().toISOString(),
            });
          }
          if (peerCert?.bits && peerCert.bits < 2048) {
            findings.push({
              id: makeFindingId(`tls-bits:${safeUrl}`),
              severity: 'HIGH',
              title: `Short server leaf public key (${peerCert.bits} bits)`,
              target: safeUrl,
              description: `TLS certificate for ${servername} uses ${peerCert.bits}-bit key (< 2048 bits).`,
              pocCommand: `karo audit pqc ${safeUrl}`,
              pocVerified: false,
              testStatus: 'pending',
              verificationStatus: 'open',
              verificationHistory: [],
              createdAt: new Date().toISOString(),
            });
          }

          ledger.append({
            actor: 'pqc',
            action: 'pqc.tls_probe',
            target: safeUrl,
            decision: 'allow',
            reason: `protocol=${protocol} cipher=${cipherName} kex=${kexName || 'none'} findings=${findings.length}`,
          });
          socket.end();
          resolve({ ok: true, protocol, cipher: cipherName, findings });
        } catch (err) {
          socket.destroy();
          resolve({ ok: false, findings: [], error: redactSecrets(String(err)) });
        }
      }
    );

    socket.setTimeout(5_000, () => {
      socket.destroy();
      resolve({ ok: false, findings: [], error: `TLS PQC probe timed out after 5s on ${safeUrl}` });
    });
    socket.on('error', (err) => {
      socket.destroy();
      resolve({ ok: false, findings: [], error: redactSecrets(err.message) });
    });
  });
}
