import crypto from 'node:crypto';
import type { BypassTransformName } from '@shared/schemas';

const VARIANT_ID_HEX_LEN = 16;
const HEX_RADIX = 16;
const SECOND_CHAR_INDEX = 1;
const MIN_PATH_CHARS_FOR_CASE = 2;

export const BYPASS_TRANSFORM_ORDER: readonly BypassTransformName[] = [
  'version_swap',
  'trailing_slash',
  'case_toggle',
  'matrix_param',
  'path_encoding',
  'duplicate_key',
  'alternate_content_type',
  'safe_method_swap',
  'graphql_transform',
  'bulk_sibling',
] as const;

export interface BypassBaseRequest {
  findingId: string;
  method: 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  url: string;
  headers?: Record<string, string>;
  body?: string;
  allowNonIdempotentMethodSwap?: boolean;
}

export interface BypassVariant {
  id: string;
  requestHash: string;
  transformChain: BypassTransformName[];
  priorityIndex: number;
  method: 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  url: string;
  rawPath: string;
  headers: Record<string, string>;
  body?: string;
  skippedReason?: string;
}

export interface BypassGenerationResult {
  variants: BypassVariant[];
  truncated: boolean;
  totalGenerated: number;
  skipped: Array<{ transform: BypassTransformName; reason: string }>;
}

function sha256(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function canonicalHeaders(headers: Record<string, string> | undefined): Record<string, string> {
  const normalized: Record<string, string> = {};
  if (!headers) {
    return normalized;
  }
  const keys = Object.keys(headers).sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
  for (const key of keys) {
    const val = headers[key];
    if (val !== undefined) {
      normalized[key.toLowerCase()] = val;
    }
  }
  return normalized;
}

export function extractRawTargetPath(rawUrl: string): string {
  const schemeIdx = rawUrl.indexOf('://');
  if (schemeIdx < 0) {
    return rawUrl.startsWith('/') ? rawUrl : `/${rawUrl}`;
  }
  const afterScheme = rawUrl.slice(schemeIdx + '://'.length);
  const slashIdx = afterScheme.indexOf('/');
  return slashIdx < 0 ? '/' : afterScheme.slice(slashIdx);
}

function replaceRawPath(rawUrl: string, nextPath: string): string {
  const schemeIdx = rawUrl.indexOf('://');
  if (schemeIdx < 0) {
    return nextPath;
  }
  const afterScheme = rawUrl.slice(schemeIdx + '://'.length);
  const slashIdx = afterScheme.indexOf('/');
  const originPart = slashIdx < 0 ? rawUrl : rawUrl.slice(0, schemeIdx + '://'.length + slashIdx);
  const normalizedNext = nextPath.startsWith('/') ? nextPath : `/${nextPath}`;
  return `${originPart}${normalizedNext}`;
}

function computeVariantIds(
  transformChain: BypassTransformName[],
  method: string,
  rawPath: string,
  body: string | undefined,
  headers: Record<string, string>
): { id: string; requestHash: string } {
  const bodyHash = sha256(body ?? '');
  const headersJson = JSON.stringify(canonicalHeaders(headers));
  const variantInput = `${transformChain.join('>')}|${method}|${rawPath}|${bodyHash}|${headersJson}`;
  const requestInput = `${method}|${rawPath}|${bodyHash}|${headersJson}`;
  return {
    id: sha256(variantInput).slice(0, VARIANT_ID_HEX_LEN),
    requestHash: sha256(requestInput),
  };
}

function buildVariant(
  transform: BypassTransformName,
  priorityIndex: number,
  method: BypassBaseRequest['method'],
  url: string,
  headers: Record<string, string>,
  body?: string
): BypassVariant {
  const rawPath = extractRawTargetPath(url);
  const sortedHeaders = canonicalHeaders(headers);
  const ids = computeVariantIds([transform], method, rawPath, body, sortedHeaders);
  return {
    id: ids.id,
    requestHash: ids.requestHash,
    transformChain: [transform],
    priorityIndex,
    method,
    url,
    rawPath,
    headers: sortedHeaders,
    body,
  };
}

function splitPathAndQuery(rawPath: string): { pathOnly: string; query: string } {
  const qIdx = rawPath.indexOf('?');
  if (qIdx < 0) {
    return { pathOnly: rawPath, query: '' };
  }
  return { pathOnly: rawPath.slice(0, qIdx), query: rawPath.slice(qIdx) };
}

function applyVersionSwap(base: BypassBaseRequest, priority: number): BypassVariant[] {
  const { pathOnly, query } = splitPathAndQuery(extractRawTargetPath(base.url));
  const out: BypassVariant[] = [];
  const versionMatch = pathOnly.match(/\/v(\d+)(\/|$)/i);
  if (versionMatch) {
    const currentNum = Number(versionMatch[1]);
    const nextNum = currentNum === 1 ? 2 : 1;
    const swappedPath = pathOnly.replace(/\/v\d+(\/|$)/i, `/v${nextNum}$1`);
    out.push(buildVariant('version_swap', priority, base.method, replaceRawPath(base.url, `${swappedPath}${query}`), base.headers ?? {}, base.body));
    const droppedPath = pathOnly.replace(/\/v\d+(\/|$)/i, '$1') || '/';
    out.push(buildVariant('version_swap', priority, base.method, replaceRawPath(base.url, `${droppedPath}${query}`), base.headers ?? {}, base.body));
  } else if (pathOnly.startsWith('/api/')) {
    const withV2 = `/api/v2${pathOnly.slice('/api'.length)}`;
    out.push(buildVariant('version_swap', priority, base.method, replaceRawPath(base.url, `${withV2}${query}`), base.headers ?? {}, base.body));
  }
  return out;
}

function applyTrailingSlash(base: BypassBaseRequest, priority: number): BypassVariant[] {
  const { pathOnly, query } = splitPathAndQuery(extractRawTargetPath(base.url));
  const toggled = pathOnly.endsWith('/') && pathOnly.length > 1 ? pathOnly.slice(0, -1) : `${pathOnly}/`;
  return [
    buildVariant('trailing_slash', priority, base.method, replaceRawPath(base.url, `${toggled}${query}`), base.headers ?? {}, base.body),
  ];
}

function toggleSegmentCase(segment: string): string {
  if (segment.length < MIN_PATH_CHARS_FOR_CASE) {
    return segment.toUpperCase();
  }
  const first = segment.slice(0, SECOND_CHAR_INDEX).toUpperCase();
  const rest = segment.slice(SECOND_CHAR_INDEX).toLowerCase();
  return `${first}${rest}`;
}

function applyCaseToggle(base: BypassBaseRequest, priority: number): BypassVariant[] {
  const { pathOnly, query } = splitPathAndQuery(extractRawTargetPath(base.url));
  const parts = pathOnly.split('/');
  const lastIdx = parts.length - 1;
  const last = parts[lastIdx];
  if (!last) {
    return [];
  }
  const toggled = toggleSegmentCase(last);
  if (toggled === last) {
    parts[lastIdx] = last.toUpperCase();
  } else {
    parts[lastIdx] = toggled;
  }
  const nextPath = parts.join('/');
  if (nextPath === pathOnly) {
    return [];
  }
  return [
    buildVariant('case_toggle', priority, base.method, replaceRawPath(base.url, `${nextPath}${query}`), base.headers ?? {}, base.body),
  ];
}

function applyMatrixParam(base: BypassBaseRequest, priority: number): BypassVariant[] {
  const { pathOnly, query } = splitPathAndQuery(extractRawTargetPath(base.url));
  const matrixPath = `${pathOnly};karo=1`;
  return [
    buildVariant('matrix_param', priority, base.method, replaceRawPath(base.url, `${matrixPath}${query}`), base.headers ?? {}, base.body),
  ];
}

function applyPathEncoding(base: BypassBaseRequest, priority: number): BypassVariant[] {
  const { pathOnly, query } = splitPathAndQuery(extractRawTargetPath(base.url));
  const doubled = pathOnly.startsWith('/') ? `/${pathOnly}` : `//${pathOnly}`;
  const dotSegment = pathOnly.startsWith('/') ? `/./${pathOnly.slice(1)}` : `/./${pathOnly}`;
  const hexEncoded = encodeLeadingSegmentChar(pathOnly);
  const out: BypassVariant[] = [
    buildVariant('path_encoding', priority, base.method, replaceRawPath(base.url, `${doubled}${query}`), base.headers ?? {}, base.body),
    buildVariant('path_encoding', priority, base.method, replaceRawPath(base.url, `${dotSegment}${query}`), base.headers ?? {}, base.body),
  ];
  if (hexEncoded && hexEncoded !== pathOnly) {
    out.push(buildVariant('path_encoding', priority, base.method, replaceRawPath(base.url, `${hexEncoded}${query}`), base.headers ?? {}, base.body));
  }
  return out;
}

function encodeLeadingSegmentChar(pathOnly: string): string | null {
  const parts = pathOnly.split('/').filter(Boolean);
  const firstSeg = parts[0];
  if (!firstSeg) {
    return null;
  }
  const codeHex = firstSeg.charCodeAt(0).toString(HEX_RADIX).toUpperCase().padStart(2, '0');
  const mutatedSeg = `%${codeHex}${firstSeg.slice(1)}`;
  return `/${[mutatedSeg, ...parts.slice(1)].join('/')}`;
}

function applyDuplicateKey(base: BypassBaseRequest, priority: number): BypassVariant[] {
  const { pathOnly, query } = splitPathAndQuery(extractRawTargetPath(base.url));
  if (!query || query.length <= 1) {
    return [
      buildVariant('duplicate_key', priority, base.method, replaceRawPath(base.url, `${pathOnly}?id=1&id=2`), base.headers ?? {}, base.body),
      buildVariant('duplicate_key', priority, base.method, replaceRawPath(base.url, `${pathOnly}?id=2&id=1`), base.headers ?? {}, base.body),
      buildVariant('duplicate_key', priority, base.method, replaceRawPath(base.url, `${pathOnly}?id[]=1&id[]=2`), base.headers ?? {}, base.body),
    ];
  }
  const pairs = query.slice(1).split('&').filter(Boolean);
  const firstPair = pairs[0] ?? 'id=1';
  const eqIdx = firstPair.indexOf('=');
  const key = eqIdx >= 0 ? firstPair.slice(0, eqIdx) : firstPair;
  const val = eqIdx >= 0 ? firstPair.slice(eqIdx + 1) : '1';
  const orderA = `${query}&${key}=${val}_dup`;
  const orderB = `?${key}=${val}_dup&${pairs.join('&')}`;
  const arrayForm = `?${key}[]=${val}&${key}[]=dup`;
  return [
    buildVariant('duplicate_key', priority, base.method, replaceRawPath(base.url, `${pathOnly}${orderA}`), base.headers ?? {}, base.body),
    buildVariant('duplicate_key', priority, base.method, replaceRawPath(base.url, `${pathOnly}${orderB}`), base.headers ?? {}, base.body),
    buildVariant('duplicate_key', priority, base.method, replaceRawPath(base.url, `${pathOnly}${arrayForm}`), base.headers ?? {}, base.body),
  ];
}

function applyAlternateContentType(base: BypassBaseRequest, priority: number): BypassVariant[] {
  const baseHeaders = base.headers ?? {};
  const formHeaders = { ...baseHeaders, 'content-type': 'application/x-www-form-urlencoded' };
  const textHeaders = { ...baseHeaders, 'content-type': 'text/plain' };
  const bodyForm = toFormEncodedBody(base.body);
  return [
    buildVariant('alternate_content_type', priority, base.method, base.url, formHeaders, bodyForm),
    buildVariant('alternate_content_type', priority, base.method, base.url, textHeaders, base.body),
  ];
}

function toFormEncodedBody(body: string | undefined): string | undefined {
  if (!body) {
    return body;
  }
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return body;
    }
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(parsed)) {
      params.set(k, typeof v === 'string' ? v : JSON.stringify(v));
    }
    return params.toString();
  } catch {
    return body;
  }
}

function applySafeMethodAndHeaderOverrides(
  base: BypassBaseRequest,
  priority: number,
  skipped: Array<{ transform: BypassTransformName; reason: string }>
): BypassVariant[] {
  const out: BypassVariant[] = [];
  const baseHeaders = base.headers ?? {};

  if (base.method === 'POST' && !base.allowNonIdempotentMethodSwap && !base.body) {
    skipped.push({
      transform: 'safe_method_swap',
      reason: 'Skipped GET/HEAD swap for non-idempotent POST without body vector.',
    });
  } else {
    const swappedMethod = base.method === 'GET' ? 'HEAD' : 'GET';
    out.push(buildVariant('safe_method_swap', priority, swappedMethod, base.url, baseHeaders, base.body));
  }

  out.push(
    buildVariant('safe_method_swap', priority, base.method, base.url, { ...baseHeaders, 'x-http-method-override': 'GET' }, base.body),
    buildVariant('safe_method_swap', priority, base.method, base.url, { ...baseHeaders, 'x-original-url': '/admin' }, base.body),
    buildVariant('safe_method_swap', priority, base.method, base.url, { ...baseHeaders, 'x-forwarded-for': '127.0.0.1' }, base.body)
  );
  return out;
}

function applyGraphqlTransform(base: BypassBaseRequest, priority: number): BypassVariant[] {
  const { pathOnly, query } = splitPathAndQuery(extractRawTargetPath(base.url));
  if (!pathOnly.toLowerCase().includes('graphql')) {
    return [];
  }
  const baseHeaders = canonicalHeaders(base.headers);
  const { authorization: _auth, ...strippedAuth } = baseHeaders;
  const out: BypassVariant[] = [];

  if (base.method === 'POST') {
    const qText = extractGraphqlQueryFromBody(base.body) ?? '{__typename}';
    const getPath = `${pathOnly}?query=${encodeURIComponent(qText)}`;
    out.push(buildVariant('graphql_transform', priority, 'GET', replaceRawPath(base.url, getPath), strippedAuth));
  } else {
    const qParam = new URLSearchParams(query.startsWith('?') ? query.slice(1) : '').get('query') ?? '{__typename}';
    const jsonBody = JSON.stringify({ query: qParam });
    out.push(
      buildVariant(
        'graphql_transform',
        priority,
        'POST',
        replaceRawPath(base.url, pathOnly),
        { ...strippedAuth, 'content-type': 'application/json' },
        jsonBody
      )
    );
  }
  return out;
}

function extractGraphqlQueryFromBody(body: string | undefined): string | null {
  if (!body) {
    return null;
  }
  try {
    const parsed = JSON.parse(body) as { query?: unknown };
    return typeof parsed.query === 'string' ? parsed.query : null;
  } catch {
    return null;
  }
}

function applyBulkSibling(base: BypassBaseRequest, priority: number): BypassVariant[] {
  const { pathOnly, query } = splitPathAndQuery(extractRawTargetPath(base.url));
  const parts = pathOnly.split('/').filter(Boolean);
  if (parts.length < MIN_PATH_CHARS_FOR_CASE) {
    return [];
  }
  const parentPath = `/${parts.slice(0, -1).join('/')}`;
  const bulkPath = `${parentPath}/bulk`;
  return [
    buildVariant('bulk_sibling', priority, base.method, replaceRawPath(base.url, `${parentPath}${query}`), base.headers ?? {}, base.body),
    buildVariant('bulk_sibling', priority, base.method, replaceRawPath(base.url, `${bulkPath}${query}`), base.headers ?? {}, base.body),
  ];
}

export function generateBypassVariants(
  base: BypassBaseRequest,
  maxVariants: number
): BypassGenerationResult {
  const skipped: Array<{ transform: BypassTransformName; reason: string }> = [];
  const rawList: BypassVariant[] = [];

  for (let idx = 0; idx < BYPASS_TRANSFORM_ORDER.length; idx += 1) {
    const transform = BYPASS_TRANSFORM_ORDER[idx]!;
    if (transform === 'version_swap') rawList.push(...applyVersionSwap(base, idx));
    else if (transform === 'trailing_slash') rawList.push(...applyTrailingSlash(base, idx));
    else if (transform === 'case_toggle') rawList.push(...applyCaseToggle(base, idx));
    else if (transform === 'matrix_param') rawList.push(...applyMatrixParam(base, idx));
    else if (transform === 'path_encoding') rawList.push(...applyPathEncoding(base, idx));
    else if (transform === 'duplicate_key') rawList.push(...applyDuplicateKey(base, idx));
    else if (transform === 'alternate_content_type') rawList.push(...applyAlternateContentType(base, idx));
    else if (transform === 'safe_method_swap') rawList.push(...applySafeMethodAndHeaderOverrides(base, idx, skipped));
    else if (transform === 'graphql_transform') rawList.push(...applyGraphqlTransform(base, idx));
    else if (transform === 'bulk_sibling') rawList.push(...applyBulkSibling(base, idx));
  }

  const seenHashes = new Set<string>();
  const deduped: BypassVariant[] = [];
  const baseHash = computeVariantIds(
    ['version_swap'],
    base.method,
    extractRawTargetPath(base.url),
    base.body,
    canonicalHeaders(base.headers)
  ).requestHash;
  seenHashes.add(baseHash);

  for (const variant of rawList) {
    if (seenHashes.has(variant.requestHash)) {
      continue;
    }
    seenHashes.add(variant.requestHash);
    deduped.push(variant);
  }

  const safeCap = Math.max(1, maxVariants);
  const truncated = deduped.length > safeCap;
  return {
    variants: deduped.slice(0, safeCap),
    truncated,
    totalGenerated: deduped.length,
    skipped,
  };
}
