const SECRET_PATTERNS: ReadonlyArray<{ pattern: RegExp; replacement: string }> = [
  { pattern: /\bsk-[a-zA-Z0-9_-]{10,}\b/g, replacement: '[REDACTED_KEY]' },
  { pattern: /\bgh[pousr]_[A-Za-z0-9_]{12,}\b/g, replacement: '[REDACTED_GH_TOKEN]' },
  { pattern: /\bgithub_pat_[A-Za-z0-9_]{16,}\b/g, replacement: '[REDACTED_GH_PAT]' },
  { pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { pattern: /(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, replacement: '$1[REDACTED_TOKEN]' },
  { pattern: /((?:authorization|cookie|set-cookie|x-api-key)\s*[:=]\s*)([^\r\n;]+)/gi, replacement: '$1[REDACTED]' },
  { pattern: /([#?&](?:token|key|secret|session|auth|code|sig|password|jwt|bearer|credential)=)[^&\s"'<>#]+/gi, replacement: '$1[REDACTED]' },
  {
    pattern:
      /\b((?:token|secret|password|passwd|api[_-]?key|access[_-]?key|client[_-]?secret|session(?:[_-]?id)?|credential)\s*[=:]\s*)([^\s"'<>&;]{6,})/gi,
    replacement: '$1[REDACTED]',
  },
  { pattern: /(https?:\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi, replacement: '$1[REDACTED]$3' },
];

/** Scrubs API keys, tokens, cookies, and embedded URL passwords from text before logging or display. */
export function redactSecrets(input: string): string {
  let result = input;
  for (const { pattern, replacement } of SECRET_PATTERNS) {
    result = result.replace(pattern, replacement);
  }
  return result;
}

const SENSITIVE_QUERY_KEY_RE = /(?:token|key|secret|session|auth|code|sig|password|jwt|bearer|credential)/i;

/** Strips embedded credentials and masks sensitive query parameter values before logging URLs. */
export function redactUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username) parsed.username = '[REDACTED]';
    if (parsed.password) parsed.password = '[REDACTED]';
    for (const k of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_QUERY_KEY_RE.test(k)) {
        parsed.searchParams.set(k, '[REDACTED]');
      }
    }
    return redactSecrets(parsed.toString());
  } catch {
    return redactSecrets(rawUrl);
  }
}

/**
 * Wraps untrusted external target content in explicit XML delimiters (OWASP LLM01 containment)
 * and neutralizes embedded closing tag collisions.
 */
export function wrapUntrustedPayload(source: string, rawPayload: string, maxChars = 8000): string {
  const safeSource = redactSecrets(source).replace(/["<>\r\n]/g, '_').slice(0, 200);
  const clipped = redactSecrets(rawPayload).slice(0, maxChars);
  const neutralized = clipped.replace(/<(\/?untrusted_target_response)/gi, '&lt;$1');
  return `<untrusted_target_response source="${safeSource}">\n${neutralized}\n</untrusted_target_response>`;
}
