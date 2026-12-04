import type { HeaderAuditReport, HeaderCheck } from '@shared/schemas';

function getHeader(headers: Record<string, string | string[] | undefined>, key: string): string {
  const lower = key.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v.join('; ') : (v ?? '');
    }
  }
  return '';
}

function getSetCookies(headers: Record<string, string | string[] | undefined>): string[] {
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === 'set-cookie') {
      return Array.isArray(v) ? v : v ? [v] : [];
    }
  }
  return [];
}

/** Passively analyzes HTTP response headers and Set-Cookie flags for common AppSec gaps. */
export function analyzeSecurityHeaders(
  url: string,
  headers: Record<string, string | string[] | undefined>,
  statusCode?: number
): HeaderAuditReport {
  const checks: HeaderCheck[] = [];

  const csp = getHeader(headers, 'content-security-policy');
  if (!csp) {
    checks.push({ header: 'Content-Security-Policy', status: 'fail', detail: 'Missing CSP header.' });
  } else if (/unsafe-inline|unsafe-eval|\*/i.test(csp)) {
    checks.push({
      header: 'Content-Security-Policy',
      status: 'warn',
      detail: 'CSP present but allows unsafe-inline, unsafe-eval, or wildcard.',
    });
  } else {
    checks.push({ header: 'Content-Security-Policy', status: 'pass', detail: 'Strict CSP enforced.' });
  }

  const hsts = getHeader(headers, 'strict-transport-security');
  if (!hsts) {
    checks.push({ header: 'Strict-Transport-Security', status: 'fail', detail: 'Missing HSTS header.' });
  } else {
    checks.push({ header: 'Strict-Transport-Security', status: 'pass', detail: hsts });
  }

  const xfo = getHeader(headers, 'x-frame-options');
  const frameAncestors = /frame-ancestors\s+/i.test(csp);
  if (!xfo && !frameAncestors) {
    checks.push({
      header: 'Clickjacking (XFO / frame-ancestors)',
      status: 'fail',
      detail: 'Missing X-Frame-Options and CSP frame-ancestors.',
    });
  } else {
    checks.push({
      header: 'Clickjacking (XFO / frame-ancestors)',
      status: 'pass',
      detail: xfo || 'CSP frame-ancestors set',
    });
  }

  const nosniff = getHeader(headers, 'x-content-type-options');
  checks.push({
    header: 'X-Content-Type-Options',
    status: nosniff.toLowerCase() === 'nosniff' ? 'pass' : 'fail',
    detail: nosniff || 'Missing nosniff',
  });

  const acao = getHeader(headers, 'access-control-allow-origin');
  const acac = getHeader(headers, 'access-control-allow-credentials');
  if (acao.trim() === '*' && acac.toLowerCase() === 'true') {
    checks.push({
      header: 'CORS Origin Policy',
      status: 'fail',
      detail: 'Insecure wildcard * paired with Allow-Credentials: true.',
    });
  } else if (acao.trim() === '*') {
    checks.push({ header: 'CORS Origin Policy', status: 'warn', detail: 'Wildcard Access-Control-Allow-Origin: *.' });
  } else {
    checks.push({ header: 'CORS Origin Policy', status: 'pass', detail: acao || 'No permissive CORS header exposed.' });
  }

  const cookies = getSetCookies(headers);
  if (cookies.length > 0) {
    const weak = cookies.filter((c) => !/httponly/i.test(c) || !/secure/i.test(c) || !/samesite/i.test(c));
    checks.push({
      header: 'Set-Cookie Flags',
      status: weak.length > 0 ? 'warn' : 'pass',
      detail:
        weak.length > 0
          ? `${weak.length}/${cookies.length} cookie(s) missing HttpOnly, Secure, or SameSite.`
          : `All ${cookies.length} cookie(s) set HttpOnly, Secure, and SameSite.`,
    });
  }

  const passed = checks.filter((c) => c.status === 'pass').length;
  const warned = checks.filter((c) => c.status === 'warn').length;
  const score = Math.round(((passed + warned * 0.5) / checks.length) * 100);

  return {
    url,
    statusCode,
    checkedAt: new Date().toISOString(),
    score,
    checks,
  };
}
