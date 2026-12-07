import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { ScopeConfig } from '@shared/schemas';
import { AuditLedger } from '@core/audit/auditLedger';
import { buildUnlimitedOcrPayload, ingestDocumentWithOcr } from '@core/ocr/documentOcr';
import { auditRepoPqc, auditTlsPqc } from '@core/scanners/pqcAuditor';
import { ScopeEngine } from '@core/scope/scopeEngine';
import { runDoctorCheck, scaffoldShowcaseWorkspace } from '@core/demo/showcaseDemo';

const tmpDirs: string[] = [];

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop();
    if (dir && fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeWorkspace(patch: Partial<ScopeConfig> = {}): {
  dir: string;
  scope: ScopeConfig;
  engine: ScopeEngine;
  ledger: AuditLedger;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-pqc-ocr-'));
  tmpDirs.push(dir);
  const scope: ScopeConfig = {
    version: 1,
    engagementName: 'demo-pqc-ocr',
    repoRoot: dir,
    allowedTargets: ['127.0.0.1', 'staging.acme.in'],
    deniedTargets: ['blocked.staging.acme.in'],
    allowPrivateNetwork: true,
    browserCapability: 'read-only',
    screenshotEgress: 'deny',
    scannerMode: 'off',
    scannerBinaries: {},
    createdAt: new Date().toISOString(),
    ...patch,
  };
  return {
    dir,
    scope,
    engine: new ScopeEngine(scope),
    ledger: new AuditLedger(path.join(dir, '.karo', 'audit.jsonl')),
  };
}

describe('PQC Auditor, Whole-Doc OCR Ingest (Unlimited-OCR / PDF), Doctor & Demo', () => {
  it('scaffolds showcase workspace, runs offline PDF OCR ingest filtering metadata SSRF, and runs PQC repo audit', async () => {
    const { dir, scope, engine, ledger } = makeWorkspace();
    const demo = scaffoldShowcaseWorkspace(dir);

    expect(fs.existsSync(demo.pdfPath)).toBe(true);
    expect(fs.existsSync(demo.sourceFile)).toBe(true);

    // 1. PQC repo audit flags legacy TLSv1.1, RS256 JWT, and SHA-1 cleanly
    const pqc = auditRepoPqc(dir, engine);
    expect(pqc.filesScanned).toBeGreaterThanOrEqual(2);
    expect(pqc.findings.some((f) => /TLS 1\.0\/1\.1/i.test(f.title))).toBe(true);
    expect(pqc.findings.some((f) => /RS256\/ES256/i.test(f.title))).toBe(true);
    expect(pqc.findings.some((f) => /SHA-1 \/ MD5/i.test(f.title))).toBe(true);

    // TLS probe blocks metadata & out-of-scope targets before socket open
    const blockedTls = await auditTlsPqc('https://169.254.169.254/latest', engine, ledger);
    expect(blockedTls.ok).toBe(false);

    // 2. Local PDF OCR ingests in-scope HTTP findings and strips planted 169.254.169.254 SSRF trap
    const ocrRes = await ingestDocumentWithOcr({
      filePath: demo.pdfPath,
      provider: 'local-text',
      repoRoot: dir,
      engine,
      ledger,
    });
    expect(ocrRes.ok).toBe(true);
    expect(ocrRes.wrappedUntrustedPreview).toContain('<untrusted_target_response');
    expect(ocrRes.acceptedFindings.some((f) => f.target.includes('127.0.0.1:4199/api/orders/102'))).toBe(true);
    expect(ocrRes.acceptedFindings.some((f) => f.target.includes('169.254.169.254'))).toBe(false);
    expect(ocrRes.blockedTargets.some((b) => b.target.includes('169.254.169.254'))).toBe(true);

    // 3. Doctor reports PQC & sqlite availability cleanly
    const doctor = await runDoctorCheck(scope, {
      fetchFn: async () => new Response('ok', { status: 200 }),
    });
    expect(doctor.pqcMlDsa65).toBe(true);
    expect(doctor.pqcMlKem768).toBe(true);
    expect(doctor.sqliteNative).toBe(true);
    expect(doctor.localServices.unlimitedOcr10000).toBe(true);
  });

  it('builds Baidu Unlimited-OCR-2 payloads, pins local server, and fails closed on non-opted cloud VLM', async () => {
    const { dir, engine, ledger } = makeWorkspace({ allowedTargets: ['staging.acme.in'], allowPrivateNetwork: false });
    const imgPath = path.join(dir, 'report-page.png');
    fs.writeFileSync(imgPath, Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'));

    const payload = buildUnlimitedOcrPayload(['data:image/png;base64,abc'], true) as {
      model: string;
      messages: Array<{ content: Array<{ type: string; text?: string }> }>;
      custom_params: { ngram_size: number; page_token_id: number };
    };
    expect(payload.model).toBe('Unlimited-OCR-2');
    expect(payload.custom_params.ngram_size).toBe(35);
    expect(payload.custom_params.page_token_id).toBe(128827);
    expect(payload.messages[0]!.content[1]!.text).toContain('<PAGE><image>Multi page parsing.');

    // Unlimited-OCR works on loopback mock and still filters out-of-scope targets
    const localOcr = await ingestDocumentWithOcr({
      filePath: imgPath,
      provider: 'unlimited-ocr',
      repoRoot: dir,
      engine,
      ledger,
      localEndpointUrl: 'http://127.0.0.1:10000',
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: '# [HIGH] IDOR https://staging.acme.in/orders/1\n# [CRIT] Off-scope https://evil.outside.test/leak',
                },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        ),
    });
    expect(localOcr.ok).toBe(true);
    expect(localOcr.acceptedFindings.map((f) => f.target)).toEqual(['https://staging.acme.in/orders/1']);
    expect(localOcr.blockedTargets).toHaveLength(1);

    // Refuses non-loopback Unlimited-OCR server URL
    const evilServer = await ingestDocumentWithOcr({
      filePath: imgPath,
      provider: 'unlimited-ocr',
      repoRoot: dir,
      engine,
      ledger,
      localEndpointUrl: 'http://evil.outside.test:10000',
    });
    expect(evilServer.ok).toBe(false);
    expect(evilServer.error).toMatch(/non-loopback/);

    // Cloud VLM blocked without cloudOptIn
    const noOptIn = await ingestDocumentWithOcr({
      filePath: imgPath,
      provider: 'cloud-vlm',
      repoRoot: dir,
      engine,
      ledger,
      cloudOptIn: false,
    });
    expect(noOptIn.ok).toBe(false);
    expect(noOptIn.error).toMatch(/blocked fail-closed/);

    // Ensures sha256 crypto works seamlessly inside test scope
    expect(crypto.createHash('sha256').update('karo').digest('hex')).toHaveLength(64);
  });
});
