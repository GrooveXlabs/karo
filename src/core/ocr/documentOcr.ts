import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import type { AuditLedger } from '@core/audit/auditLedger';
import { RouterClient } from '@core/ai/routerClient';
import { checkDirectoryContainment, type ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets, redactUrl, wrapUntrustedPayload } from '@core/security/sanitizer';
import type { FindingItem } from '@shared/schemas';

const MAX_OCR_FILE_BYTES = 20 * 1024 * 1024;
const ALLOWED_LOCAL_OCR_HOSTS = new Set(['127.0.0.1', 'localhost']);

export type OcrProviderMode = 'local-text' | 'unlimited-ocr' | 'ollama-glm-ocr' | 'cloud-vlm';

export const OcrCandidateSchema = z.object({
  title: z.string().min(3).max(200),
  severity: z.enum(['CRIT', 'HIGH', 'MED', 'LOW', 'INFO']).default('MED'),
  target: z.string().min(1).max(1000),
  description: z.string().max(2000).default(''),
  cwe: z.string().max(40).optional(),
  suggestedHttpMethod: z.enum(['GET', 'HEAD', 'POST']).optional(),
  scopeStatus: z.enum(['in_scope', 'blocked', 'repo_relative']),
  scopeReason: z.string().max(400),
});
export type OcrFindingCandidate = z.infer<typeof OcrCandidateSchema>;

export interface OcrIngestResult {
  ok: boolean;
  provider: OcrProviderMode;
  filePath: string;
  wrappedUntrustedPreview: string;
  candidates: OcrFindingCandidate[];
  acceptedFindings: FindingItem[];
  blockedTargets: Array<{ target: string; reason: string }>;
  error?: string;
}

function assertSafeLocalEndpoint(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' || !ALLOWED_LOCAL_OCR_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error(`Refusing non-loopback local OCR server URL: ${redactUrl(rawUrl)}`);
  }
  return parsed;
}

function stripControlChars(value: string): string {
  // Keep tabs/newlines for markdown tables while stripping null/BEL/ESC/Bidi controls.
  return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u202a-\u202e]/g, ' ');
}

/** Pure-JS bounded literal text extractor for uncompressed/stream PDFs + UTF-8 text/Markdown audit docs. */
export function extractLocalDocumentText(buf: Buffer, ext: string): string {
  if (ext === '.md' || ext === '.txt' || ext === '.json' || ext === '.sarif' || ext === '.csv') {
    return stripControlChars(buf.toString('utf8')).slice(0, 200_000);
  }
  if (ext !== '.pdf') {
    throw new Error(`Local text extraction supports .pdf, .md, .txt, .json; use unlimited-ocr/ollama-glm-ocr/cloud-vlm for images (${ext}).`);
  }
  if (!buf.subarray(0, 8).toString('latin1').startsWith('%PDF-')) {
    throw new Error('File magic header is not a valid PDF (%PDF- required).');
  }

  const raw = buf.toString('latin1');
  const chunks: string[] = [];
  // Extract PDF text literals inside BT ... ET text operators (pure JS, capped iterations).
  const litRe = /\(([^()\\]{3,600}|(?:\\.|[^()\\]){3,600})\)\s*(?:Tj|TJ)/g;
  let match: RegExpExecArray | null;
  while ((match = litRe.exec(raw)) !== null && chunks.length < 2_500) {
    const decoded = match[1]!
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '')
      .replace(/\\([()\\])/g, '$1');
    chunks.push(decoded);
  }

  // Also grab readable ASCII lines containing URLs/findings in case text is inside uncompressed object dictionaries.
  if (chunks.length === 0) {
    const asciiLines = raw
      .split(/[\r\n]+/)
      .filter((line) => /[a-zA-Z]{4,}/.test(line) && !/^\/[A-Z]/.test(line.trim()))
      .slice(0, 1_000);
    chunks.push(...asciiLines);
  }

  return stripControlChars(chunks.join('\n')).slice(0, 200_000);
}

/** Builds Baidu Unlimited-OCR-2 payload strictly aligned with baidu/Unlimited-OCR README.md. */
export function buildUnlimitedOcrPayload(imageDataUrls: string[], cropMode = true): Record<string, unknown> {
  const prompt = `${'<PAGE><image>'.repeat(imageDataUrls.length)}Multi page parsing.`;
  return {
    model: 'Unlimited-OCR-2',
    messages: [
      {
        role: 'user',
        content: [
          ...imageDataUrls.map((url) => ({ type: 'image_url', image_url: { url } })),
          { type: 'text', text: prompt },
        ],
      },
    ],
    max_tokens: Math.max(2048, imageDataUrls.length * 4096),
    temperature: 0,
    skip_special_tokens: false,
    images_config: { crop_mode: cropMode },
    custom_params: {
      ngram_size: 35,
      window_size: imageDataUrls.length > 1 ? 1024 : 128,
      page_token_id: 128827,
      eos_token_id: 1,
      max_page_tokens: 20000,
    },
    stream: false,
  };
}

function inferSeverityFromLine(line: string): FindingItem['severity'] {
  if (/\b(critical|crit|p0|cvss\s*9\.\d|10\.0)\b/i.test(line)) return 'CRIT';
  if (/\b(high|p1|idor|bola|ssrf|sqli|rce|auth bypass)\b/i.test(line)) return 'HIGH';
  if (/\b(medium|med|p2|xss|csrf|cors|missing csp|rsa-2048)\b/i.test(line)) return 'MED';
  if (/\b(low|p3|header|cookie)\b/i.test(line)) return 'LOW';
  return 'INFO';
}

/** Deterministically parses OCR markdown/text lines into strictly typed candidate findings with ScopeEngine validation. */
export function parseOcrReportCandidates(
  ocrText: string,
  engine: ScopeEngine
): { candidates: OcrFindingCandidate[]; blockedTargets: Array<{ target: string; reason: string }> } {
  const clean = stripControlChars(redactSecrets(ocrText));
  const lines = clean.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const candidates: OcrFindingCandidate[] = [];
  const blockedTargets: Array<{ target: string; reason: string }> = [];
  const seen = new Set<string>();

  const urlRe = /https?:\/\/[^\s"'<>|)]+/gi;

  for (let i = 0; i < lines.length && candidates.length < 50; i++) {
    const line = lines[i]!;
    const urls = line.match(urlRe) ?? [];
    const looksLikeFinding =
      /^\s*(?:#{1,4}|[-*]|\d+\.|\[(?:CRIT|HIGH|MED|LOW|INFO)\]|FINDING\b|VULN\b|CVE-\d{4}-\d+)/i.test(line) ||
      /\b(?:IDOR|SSRF|XSS|SQLi|BOLA|CSRF|CORS|RCE|CVE-\d{4}-\d+|Missing\s+CSP|Missing\s+HSTS)\b/i.test(line);

    if (!looksLikeFinding && urls.length === 0) continue;

    // Look ahead one line if finding header doesn't contain target URL inline.
    const nextLine = lines[i + 1] ?? '';
    const candidateUrls = urls.length > 0 ? urls : (nextLine.match(urlRe) ?? []);
    const cveMatch = /\b(CVE-\d{4}-\d{4,7}|CWE-\d{1,5})\b/i.exec(`${line} ${nextLine}`);

    const targets = candidateUrls.length > 0 ? candidateUrls : [line.replace(/^#{1,4}\s*/, '').slice(0, 80)];
    for (const rawTarget of targets) {
      const target = rawTarget.replace(/[.,;]+$/, '');
      const dedupeKey = `${target}::${line.slice(0, 60)}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      const hasUrl = /^https?:\/\//i.test(target);
      let scopeStatus: OcrFindingCandidate['scopeStatus'] = 'repo_relative';
      let scopeReason = 'Repository/textual target; verify manually before creating network PoC.';

      if (hasUrl) {
        const dec = engine.isTargetAllowed(target);
        if (dec.allowed) {
          scopeStatus = 'in_scope';
          scopeReason = dec.reason;
        } else {
          scopeStatus = 'blocked';
          scopeReason = dec.reason;
          blockedTargets.push({ target: redactUrl(target), reason: dec.reason });
        }
      }

      const lineSev = inferSeverityFromLine(line);
      const effectiveSev = lineSev !== 'INFO' ? lineSev : inferSeverityFromLine(nextLine);
      const rawTitle = line.replace(/^#{1,4}\s*|^[-*]\s*/, '').slice(0, 140);
      candidates.push(
        OcrCandidateSchema.parse({
          title: rawTitle.length >= 3 ? rawTitle : `OCR finding on ${redactUrl(target)}`,
          severity: effectiveSev,
          target: redactUrl(target),
          description: redactSecrets(`${line}\n${nextLine}`.trim()).slice(0, 600),
          cwe: cveMatch?.[1],
          suggestedHttpMethod: hasUrl ? 'GET' : undefined,
          scopeStatus,
          scopeReason,
        })
      );
    }
  }

  return { candidates, blockedTargets };
}

export async function ingestDocumentWithOcr(opts: {
  filePath: string;
  provider: OcrProviderMode;
  repoRoot: string;
  engine: ScopeEngine;
  ledger: AuditLedger;
  cloudOptIn?: boolean;
  localEndpointUrl?: string;
  modelSlug?: string;
  apiKey?: string;
  fetchFn?: typeof fetch;
}): Promise<OcrIngestResult> {
  const absPath = path.isAbsolute(opts.filePath) ? path.resolve(opts.filePath) : path.resolve(opts.repoRoot, opts.filePath);
  if (absPath.includes('\0')) {
    return {
      ok: false,
      provider: opts.provider,
      filePath: opts.filePath,
      wrappedUntrustedPreview: '',
      candidates: [],
      acceptedFindings: [],
      blockedTargets: [],
      error: 'Null byte in document path rejected.',
    };
  }
  if (!path.isAbsolute(opts.filePath)) {
    const check = checkDirectoryContainment(opts.repoRoot, absPath);
    if (!check.allowed) {
      return {
        ok: false,
        provider: opts.provider,
        filePath: opts.filePath,
        wrappedUntrustedPreview: '',
        candidates: [],
        acceptedFindings: [],
        blockedTargets: [],
        error: check.reason,
      };
    }
  }

  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(absPath);
  } catch {
    return {
      ok: false,
      provider: opts.provider,
      filePath: absPath,
      wrappedUntrustedPreview: '',
      candidates: [],
      acceptedFindings: [],
      blockedTargets: [],
      error: `Document not found: ${absPath}`,
    };
  }
  if (stat.isSymbolicLink() || !stat.isFile() || stat.size > MAX_OCR_FILE_BYTES) {
    return {
      ok: false,
      provider: opts.provider,
      filePath: absPath,
      wrappedUntrustedPreview: '',
      candidates: [],
      acceptedFindings: [],
      blockedTargets: [],
      error: 'Document must be a regular non-symlink file <= 20 MiB.',
    };
  }

  const ext = path.extname(absPath).toLowerCase();
  const buf = fs.readFileSync(absPath);
  const fetcher = opts.fetchFn ?? fetch;

  let extractedText = '';
  try {
    if (opts.provider === 'local-text') {
      extractedText = extractLocalDocumentText(buf, ext);
    } else if (opts.provider === 'unlimited-ocr') {
      const serverUrl = assertSafeLocalEndpoint(opts.localEndpointUrl ?? 'http://127.0.0.1:10000');
      if (ext === '.png' || ext === '.jpg' || ext === '.jpeg') {
        const mime = ext === '.png' ? 'image/png' : 'image/jpeg';
        const dataUrl = `data:${mime};base64,${buf.toString('base64')}`;
        const payload = buildUnlimitedOcrPayload([dataUrl], true);
        const resp = await fetcher(`${serverUrl.origin}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
          redirect: 'error',
          signal: AbortSignal.timeout(30_000),
        });
        if (!resp.ok) throw new Error(`Unlimited-OCR HTTP ${resp.status}`);
        const json = (await resp.json()) as { choices?: Array<{ message?: { content?: string } }> };
        extractedText = stripControlChars(json.choices?.[0]?.message?.content ?? '');
      } else {
        extractedText = extractLocalDocumentText(buf, ext);
      }
    } else if (opts.provider === 'ollama-glm-ocr') {
      const serverUrl = assertSafeLocalEndpoint(opts.localEndpointUrl ?? 'http://127.0.0.1:11434');
      const localText = ext === '.png' || ext === '.jpg' || ext === '.jpeg' ? '' : extractLocalDocumentText(buf, ext);
      if (localText && ext !== '.png' && ext !== '.jpg' && ext !== '.jpeg') {
        extractedText = localText;
      } else {
        const mime = ext === '.png' ? 'image/png' : 'image/jpeg';
        const payload = {
          model: opts.modelSlug ?? 'glm-ocr',
          messages: [
            {
              role: 'user',
              content: [
                { type: 'image_url', image_url: { url: `data:${mime};base64,${buf.toString('base64')}` } },
                { type: 'text', text: 'Extract all endpoints, vulnerabilities, severities, and reproduction details in Markdown.' },
              ],
            },
          ],
          temperature: 0,
        };
        const resp = await fetcher(`${serverUrl.origin}/v1/chat/completions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
          redirect: 'error',
          signal: AbortSignal.timeout(30_000),
        });
        if (!resp.ok) throw new Error(`Ollama GLM-OCR HTTP ${resp.status}`);
        const json = (await resp.json()) as { choices?: Array<{ message?: { content?: string } }> };
        extractedText = stripControlChars(json.choices?.[0]?.message?.content ?? '');
      }
    } else if (opts.provider === 'cloud-vlm') {
      if (!opts.cloudOptIn) {
        opts.ledger.append({
          actor: 'ocr',
          action: 'ocr.cloud_block',
          target: absPath,
          decision: 'block',
          reason: 'Fail-closed: cloud-vlm OCR requires explicit --cloud-opt-in confirmation.',
        });
        return {
          ok: false,
          provider: opts.provider,
          filePath: absPath,
          wrappedUntrustedPreview: '',
          candidates: [],
          acceptedFindings: [],
          blockedTargets: [],
          error: 'Cloud VLM OCR blocked fail-closed: pass --cloud-opt-in (or enable Cloud Egress Opt-In) before sending documents off-host.',
        };
      }

      const router = new RouterClient();
      if (ext === '.png' || ext === '.jpg' || ext === '.jpeg') {
        const mime = ext === '.png' ? 'image/png' : 'image/jpeg';
        const res = await router.completeMessages({
          model: opts.modelSlug ?? 'zai/glm-4.5v',
          effort: 'medium',
          apiKey: opts.apiKey,
          messages: [
            {
              role: 'system',
              content: 'Extract AppSec findings, target URLs, severities, and CVEs from this document image into clean Markdown bullets.',
            },
            {
              role: 'user',
              content: [
                { type: 'image_url', image_url: { url: `data:${mime};base64,${buf.toString('base64')}` } },
                { type: 'text', text: 'Parse this security document carefully.' },
              ],
            },
          ],
        });
        extractedText = stripControlChars(res.content);
      } else {
        const redactedLocalText = redactSecrets(extractLocalDocumentText(buf, ext)).slice(0, 16_000);
        const res = await router.completeMessages({
          model: opts.modelSlug ?? 'deepseek/deepseek-v4-flash-0731',
          effort: 'medium',
          apiKey: opts.apiKey,
          messages: [
            {
              role: 'system',
              content: 'Normalize extracted AppSec report text into Markdown bullet findings (`- [HIGH] Title -> https://...`). Never invent URLs.',
            },
            {
              role: 'user',
              content: wrapUntrustedPayload('ocr-document-text', redactedLocalText, 16_000),
            },
          ],
        });
        extractedText = `${redactedLocalText}\n${stripControlChars(res.content)}`;
      }
    }
  } catch (err) {
    return {
      ok: false,
      provider: opts.provider,
      filePath: absPath,
      wrappedUntrustedPreview: '',
      candidates: [],
      acceptedFindings: [],
      blockedTargets: [],
      error: redactSecrets(String(err)),
    };
  }

  const wrapped = wrapUntrustedPayload(`ocr:${opts.provider}`, extractedText, 24_000);
  const { candidates, blockedTargets } = parseOcrReportCandidates(extractedText, opts.engine);

  for (const b of blockedTargets) {
    opts.ledger.append({
      actor: 'ocr',
      action: 'ocr.target_block',
      target: b.target,
      decision: 'block',
      reason: `OCR candidate target rejected by ScopeEngine: ${b.reason}`,
    });
  }

  const acceptedFindings: FindingItem[] = candidates
    .filter((c) => c.scopeStatus !== 'blocked')
    .map((c) => ({
      id: `ocr-${crypto.createHash('sha256').update(`${c.target}:${c.title}`).digest('hex').slice(0, 10)}`,
      severity: c.severity,
      title: c.title,
      target: c.target,
      description: c.description || 'Imported via Karo OCR ingestion; requires deterministic verification.',
      pocCommand:
        c.scopeStatus === 'in_scope'
          ? `karo headers ${c.target}`
          : `karo audit pqc --repo .`,
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      pocSpec:
        c.scopeStatus === 'in_scope'
          ? {
              kind: 'http_poc',
              method: c.suggestedHttpMethod ?? 'GET',
              url: c.target,
              expectVulnerable: { status: [200, 401, 403, 500] },
              expectPatched: { status: 200 },
            }
          : undefined,
      verificationHistory: [],
      createdAt: new Date().toISOString(),
    }));

  opts.ledger.append({
    actor: 'ocr',
    action: 'ocr.ingest',
    target: path.basename(absPath),
    decision: 'allow',
    reason: `provider=${opts.provider} accepted=${acceptedFindings.length} blocked=${blockedTargets.length}`,
  });

  return {
    ok: true,
    provider: opts.provider,
    filePath: absPath,
    wrappedUntrustedPreview: wrapped,
    candidates,
    acceptedFindings,
    blockedTargets,
  };
}
