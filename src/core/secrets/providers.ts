import crypto from 'node:crypto';
import { throwIfAborted } from '@core/execution/budgets';
import type { KaroErrorClass } from '@errors/codes';
import { KaroError } from '@errors/codes';
import type { SecretValidatorPlugin, SecretValidatorPluginInput, SecretValidatorPluginOutput } from '@core/plugins/pluginContract';
import type { ScopeDecision, ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets } from '@core/security/sanitizer';
import { CURRENT_SCHEMA_VERSION, type SecretValidationStatus } from '@shared/schemas';

const VISIBLE_SUFFIX_LEN = 4;
const HTTP_OK = 200;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;
const HTTP_TOO_MANY_REQUESTS = 429;
const MIN_SECRET_PROBE_LEN = 8;

export interface SecretProviderSpec {
  id: string;
  displayName: string;
  pattern: RegExp;
  blastRadius: string;
  verifyUrl?: string;
  verifyMethod?: 'GET' | 'POST';
  allowedVerifyHosts: readonly string[];
  buildHeaders?: (secret: string) => Record<string, string>;
  buildBody?: (secret: string) => string;
  supportsNetworkCheck: boolean;
}

export interface SecretTransportResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export type SecretTransportFn = (req: {
  url: string;
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  body?: string;
  signal: AbortSignal;
}) => Promise<SecretTransportResponse>;

export interface DetectedSecretCandidate {
  provider: string;
  rawValue: string;
  valueHash: string;
  last4: string;
  location: string;
  blastRadius: string;
}

export const SUPPORTED_SECRET_PROVIDERS: readonly SecretProviderSpec[] = [
  {
    id: 'aws_access_key',
    displayName: 'AWS IAM Access Key ID',
    pattern: /\b(AKIA[0-9A-Z]{16})\b/g,
    blastRadius: 'IAM caller identity check (requires paired SecretAccessKey for SigV4 signing; high blast radius across AWS services).',
    verifyUrl: 'https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15',
    verifyMethod: 'POST',
    allowedVerifyHosts: ['sts.amazonaws.com'],
    supportsNetworkCheck: false, // AKIA alone without secret key requires full SigV4 pair -> fail-safe unverifiable unless custom transport provided
  },
  {
    id: 'stripe_key',
    displayName: 'Stripe API Key',
    pattern: /\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,})\b/g,
    blastRadius: 'Read/write access to Stripe billing, customer PII, and payout endpoints.',
    verifyUrl: 'https://api.stripe.com/v1/account',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['api.stripe.com'],
    buildHeaders: (secret) => ({ authorization: `Bearer ${secret}` }),
    supportsNetworkCheck: true,
  },
  {
    id: 'github_token',
    displayName: 'GitHub Personal Access Token',
    pattern: /\b(gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{16,})\b/g,
    blastRadius: 'Repository source read/write, Actions secrets, and package registry access.',
    verifyUrl: 'https://api.github.com/user',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['api.github.com'],
    buildHeaders: (secret) => ({ authorization: `Bearer ${secret}`, 'user-agent': 'karo-secret-validator' }),
    supportsNetworkCheck: true,
  },
  {
    id: 'gitlab_token',
    displayName: 'GitLab Personal Access Token',
    pattern: /\b(glpat-[A-Za-z0-9_-]{12,})\b/g,
    blastRadius: 'GitLab repositories, CI variables, and container registries.',
    verifyUrl: 'https://gitlab.com/api/v4/user',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['gitlab.com'],
    buildHeaders: (secret) => ({ 'private-token': secret }),
    supportsNetworkCheck: true,
  },
  {
    id: 'slack_token',
    displayName: 'Slack Bot / User OAuth Token',
    pattern: /\b(xox[bpa]-[A-Za-z0-9-]{10,})\b/g,
    blastRadius: 'Workspace channels, private DMs, file shares, and user directories.',
    verifyUrl: 'https://slack.com/api/auth.test',
    verifyMethod: 'POST',
    allowedVerifyHosts: ['slack.com'],
    buildHeaders: (secret) => ({ authorization: `Bearer ${secret}` }),
    supportsNetworkCheck: true,
  },
  {
    id: 'sendgrid_key',
    displayName: 'SendGrid API Key',
    pattern: /\b(SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b/g,
    blastRadius: 'Outbound domain email spoofing and contact list exfiltration.',
    verifyUrl: 'https://api.sendgrid.com/v3/user/account',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['api.sendgrid.com'],
    buildHeaders: (secret) => ({ authorization: `Bearer ${secret}` }),
    supportsNetworkCheck: true,
  },
  {
    id: 'gcp_api_key',
    displayName: 'Google Cloud API Key',
    pattern: /\b(AIza[0-9A-Za-z_-]{20,})\b/g,
    blastRadius: 'Quota abuse and unrestricted GCP API service access.',
    verifyUrl: 'https://www.googleapis.com/discovery/v1/apis',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['www.googleapis.com'],
    buildHeaders: (secret) => ({ 'x-goog-api-key': secret }),
    supportsNetworkCheck: true,
  },
  {
    id: 'azure_sas',
    displayName: 'Azure Storage SAS URL',
    pattern: /(https:\/\/[a-z0-9-]+\.(?:blob|queue|table|file)\.core\.windows\.net\/[^\s"'`]*[?&]sig=[A-Za-z0-9%+/=]{10,})/g,
    blastRadius: 'Direct Azure Storage blob/container read, list, or overwrite.',
    allowedVerifyHosts: ['blob.core.windows.net', 'queue.core.windows.net'],
    supportsNetworkCheck: true,
  },
  {
    id: 'twilio_key',
    displayName: 'Twilio API Key SID',
    pattern: /\b(SK[0-9a-fA-F]{32})\b/g,
    blastRadius: 'Twilio SMS/Voice dispatch and call log inspection.',
    verifyUrl: 'https://api.twilio.com/2010-04-01/Accounts.json',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['api.twilio.com'],
    buildHeaders: (secret) => ({ authorization: `Bearer ${secret}` }),
    supportsNetworkCheck: true,
  },
  {
    id: 'anthropic_key',
    displayName: 'Anthropic API Key',
    pattern: /\b(sk-ant-(?:api03-)?[A-Za-z0-9_-]{16,})\b/g,
    blastRadius: 'Anthropic model inference quota and workspace billing.',
    verifyUrl: 'https://api.anthropic.com/v1/models',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['api.anthropic.com'],
    buildHeaders: (secret) => ({ 'x-api-key': secret, 'anthropic-version': '2023-06-01' }),
    supportsNetworkCheck: true,
  },
  {
    id: 'openai_key',
    displayName: 'OpenAI API Key',
    pattern: /\b(sk-(?!ant-)[A-Za-z0-9_-]{16,})\b/g,
    blastRadius: 'OpenAI model API quota, fine-tuned files, and organization billing.',
    verifyUrl: 'https://api.openai.com/v1/models',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['api.openai.com'],
    buildHeaders: (secret) => ({ authorization: `Bearer ${secret}` }),
    supportsNetworkCheck: true,
  },
  {
    id: 'npm_token',
    displayName: 'npm Automation/Publish Token',
    pattern: /\b(npm_[A-Za-z0-9]{16,})\b/g,
    blastRadius: 'Supply-chain package publish compromise on npm registry.',
    verifyUrl: 'https://registry.npmjs.org/-/whoami',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['registry.npmjs.org'],
    buildHeaders: (secret) => ({ authorization: `Bearer ${secret}` }),
    supportsNetworkCheck: true,
  },
  {
    id: 'pypi_token',
    displayName: 'PyPI API Token',
    pattern: /\b(pypi-[A-Za-z0-9_-]{16,})\b/g,
    blastRadius: 'Python package release poisoning on PyPI.',
    verifyUrl: 'https://pypi.org/pypi/',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['pypi.org'],
    buildHeaders: (secret) => ({ authorization: `Bearer ${secret}` }),
    supportsNetworkCheck: true,
  },
  {
    id: 'dockerhub_pat',
    displayName: 'Docker Hub Personal Access Token',
    pattern: /\b(dckr_pat_[A-Za-z0-9_-]{12,})\b/g,
    blastRadius: 'Container image pull/push tampering in Docker Hub repositories.',
    verifyUrl: 'https://hub.docker.com/v2/users/',
    verifyMethod: 'GET',
    allowedVerifyHosts: ['hub.docker.com'],
    buildHeaders: (secret) => ({ authorization: `Bearer ${secret}` }),
    supportsNetworkCheck: true,
  },
  {
    id: 'postgres_uri',
    displayName: 'PostgreSQL Connection URI with Credentials',
    pattern: /\b(postgres(?:ql)?:\/\/[^:\s/@]+:[^@\s/]+@[a-zA-Z0-9.-]+(?::\d+)?\/[a-zA-Z0-9_-]+)\b/g,
    blastRadius: 'Full SQL read/write/schema access to PostgreSQL database.',
    allowedVerifyHosts: [],
    supportsNetworkCheck: false,
  },
  {
    id: 'redis_uri',
    displayName: 'Redis Connection URI with Password',
    pattern: /\b(rediss?:\/\/(?:[^:@\s/]*:)?[^@\s/]+@[a-zA-Z0-9.-]+(?::\d+)?)\b/g,
    blastRadius: 'Cache/session store inspection and key injection in Redis.',
    allowedVerifyHosts: [],
    supportsNetworkCheck: false,
  },
];

export function hashSecretSha256(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function formatSecretLast4(value: string): string {
  if (value.length <= VISIBLE_SUFFIX_LEN) {
    return '****';
  }
  return `...${value.slice(-VISIBLE_SUFFIX_LEN)}`;
}

export function getProviderSpec(providerId: string): SecretProviderSpec | undefined {
  return SUPPORTED_SECRET_PROVIDERS.find((spec) => spec.id === providerId);
}

export function detectSecretCandidates(text: string, location: string): DetectedSecretCandidate[] {
  const results: DetectedSecretCandidate[] = [];
  const matchedSpans = new Set<string>();

  for (const spec of SUPPORTED_SECRET_PROVIDERS) {
    const regex = new RegExp(spec.pattern.source, 'g');
    let match = regex.exec(text);
    while (match !== null) {
      const value = match[1] ?? match[0];
      const spanKey = `${match.index}:${value}`;
      if (value.length >= MIN_SECRET_PROBE_LEN && !matchedSpans.has(spanKey)) {
        matchedSpans.add(spanKey);
        results.push({
          provider: spec.id,
          rawValue: value,
          valueHash: hashSecretSha256(value),
          last4: formatSecretLast4(value),
          location,
          blastRadius: spec.blastRadius,
        });
      }
      match = regex.exec(text);
    }
  }
  return results;
}

export function isHostAllowlistedForProvider(urlStr: string, spec: SecretProviderSpec): boolean {
  let host: string;
  try {
    host = new URL(urlStr).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (spec.allowedVerifyHosts.length === 0) {
    return false;
  }
  return spec.allowedVerifyHosts.some(
    (allowed) => host === allowed.toLowerCase() || host.endsWith(`.${allowed.toLowerCase()}`)
  );
}

export function mapHttpStatusToValidation(
  status: number,
  provider: string,
  body = ''
): SecretValidationStatus {
  if (status === HTTP_TOO_MANY_REQUESTS) {
    return 'rate_limited';
  }
  if (status === HTTP_UNAUTHORIZED || status === HTTP_FORBIDDEN) {
    return 'dead';
  }
  if (status === HTTP_OK) {
    if (provider === 'slack_token' && body.includes('"ok":false')) {
      return 'dead';
    }
    return 'live';
  }
  return 'unverifiable';
}

function makeKaroError(code: string, errorClass: KaroErrorClass, what: string, why: string, fix: string): KaroError {
  return new KaroError({ code, errorClass, what, why, fix });
}

export function createBuiltinSecretValidatorPlugin(
  providerId: string,
  transport: SecretTransportFn
): SecretValidatorPlugin {
  const spec = getProviderSpec(providerId);
  if (!spec) {
    throw makeKaroError(
      'KARO_CONFIG_UNKNOWN_PROVIDER',
      'config',
      `Unknown secret provider '${providerId}'.`,
      'Provider ID is not registered in SUPPORTED_SECRET_PROVIDERS.',
      'Use one of the documented providers from SUPPORTED_SECRET_PROVIDERS.'
    );
  }

  return {
    id: `secret.${spec.id}`,
    kind: 'secret-validator',
    schemaVersion: CURRENT_SCHEMA_VERSION,
    displayName: spec.displayName,
    validateTarget(engine: ScopeEngine, target: string): ScopeDecision {
      return engine.isTargetAllowed(target);
    },
    async execute(ctx, input: SecretValidatorPluginInput): Promise<SecretValidatorPluginOutput> {
      throwIfAborted(ctx.signal, 'secret-validator-plugin');
      const targetUrl = input.target || spec.verifyUrl || 'https://invalid.local';
      const decision = ctx.engine.isTargetAllowed(targetUrl);
      if (!decision.allowed) {
        throw makeKaroError(
          'KARO_SCOPE_SECRET_BLOCKED',
          'scope',
          `Secret validation target blocked by scope (${targetUrl}).`,
          decision.reason,
          'Allowlist the verification endpoint or run offline secret validation.'
        );
      }
      const res = await transport({
        url: targetUrl,
        method: spec.verifyMethod ?? 'GET',
        headers: spec.buildHeaders ? spec.buildHeaders(input.secretValue) : {},
        body: spec.buildBody ? spec.buildBody(input.secretValue) : undefined,
        signal: ctx.signal,
      });
      const status = mapHttpStatusToValidation(res.status, spec.id, res.body);
      return {
        provider: spec.id,
        status,
        secretSha256: hashSecretSha256(input.secretValue),
        last4: formatSecretLast4(input.secretValue),
        detail: redactSecrets(`Provider HTTP ${res.status} (${status})`),
      };
    },
  };
}
