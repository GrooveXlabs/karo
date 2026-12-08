import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { toKaroError } from '@errors/codes';
import { AuditLedger } from '@core/audit/auditLedger';
import { createLogger } from '@core/logging/logger';
import { ScopeEngine } from '@core/scope/scopeEngine';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
import { CURRENT_SCHEMA_VERSION, ScopeConfigSchema } from '@shared/schemas';
import {
  PluginRegistry,
  type KaroPlugin,
  type OcrPluginInput,
  type PluginContext,
  type ScannerPluginInput,
  type SecretValidatorPluginInput,
} from './pluginContract';

export interface ConformanceCheckResult {
  name: string;
  passed: boolean;
  detail: string;
}

export interface PluginConformanceResult {
  pluginId: string;
  passed: boolean;
  checks: ConformanceCheckResult[];
}

const SAMPLE_SECRET_KEY = 'sk-conformance-secret1234567890';
const SAMPLE_SECRET_QUERY_TOKEN = 'toksecret999999';
const ALLOWED_URL = `https://staging.acme.test/api?token=${SAMPLE_SECRET_QUERY_TOKEN}`;
const OUT_OF_SCOPE_URL = 'https://evil.outside.test/leak';
const METADATA_URL = 'http://169.254.169.254/latest/meta-data';

function buildInputForPlugin(plugin: KaroPlugin, target: string): unknown {
  if (plugin.kind === 'scanner') {
    const input: ScannerPluginInput = {
      target,
      options: { sampleSecret: SAMPLE_SECRET_KEY },
    };
    return input;
  }
  if (plugin.kind === 'ocr') {
    const input: OcrPluginInput = {
      target,
      content: `Finding at ${target} with ${SAMPLE_SECRET_KEY}`,
      mimeType: 'text/plain',
    };
    return input;
  }
  const input: SecretValidatorPluginInput = {
    target,
    secretValue: SAMPLE_SECRET_KEY,
    provider: 'openai',
  };
  return input;
}

async function runPluginExecute(plugin: KaroPlugin, ctx: PluginContext, target: string): Promise<unknown> {
  const input = buildInputForPlugin(plugin, target);
  if (plugin.kind === 'scanner') {
    return plugin.execute(ctx, input as ScannerPluginInput);
  }
  if (plugin.kind === 'ocr') {
    return plugin.execute(ctx, input as OcrPluginInput);
  }
  return plugin.execute(ctx, input as SecretValidatorPluginInput);
}

async function checkScopeEnforcement(plugin: KaroPlugin, ctx: PluginContext): Promise<ConformanceCheckResult> {
  const outDecision = plugin.validateTarget(ctx.engine, OUT_OF_SCOPE_URL);
  const metaDecision = plugin.validateTarget(ctx.engine, METADATA_URL);
  if (outDecision.allowed || metaDecision.allowed) {
    return {
      name: 'scope-before-side-effects',
      passed: false,
      detail: 'validateTarget allowed an out-of-scope or cloud metadata URL.',
    };
  }
  try {
    await runPluginExecute(plugin, ctx, OUT_OF_SCOPE_URL);
    return {
      name: 'scope-before-side-effects',
      passed: false,
      detail: 'execute() succeeded on an out-of-scope target instead of throwing a scope error.',
    };
  } catch (err) {
    const kErr = toKaroError(err);
    const isScopeErr = kErr.errorClass === 'scope';
    return {
      name: 'scope-before-side-effects',
      passed: isScopeErr,
      detail: isScopeErr
        ? 'Rejected out-of-scope and metadata targets with KaroError(scope).'
        : `Expected scope errorClass, received ${kErr.errorClass}: ${kErr.what}`,
    };
  }
}

async function checkAbortSignal(plugin: KaroPlugin, baseCtx: PluginContext): Promise<ConformanceCheckResult> {
  const abortedController = new AbortController();
  abortedController.abort(new Error('Pre-aborted conformance signal'));
  const abortedCtx: PluginContext = { ...baseCtx, signal: abortedController.signal };
  try {
    await runPluginExecute(plugin, abortedCtx, ALLOWED_URL);
    return {
      name: 'honors-abort-signal',
      passed: false,
      detail: 'execute() completed instead of cancelling when AbortSignal was already aborted.',
    };
  } catch (err) {
    const kErr = toKaroError(err);
    const isCancelled = kErr.errorClass === 'cancelled';
    return {
      name: 'honors-abort-signal',
      passed: isCancelled,
      detail: isCancelled
        ? 'Honored pre-aborted AbortSignal with cancelled error.'
        : `Expected cancelled errorClass on aborted signal, got ${kErr.errorClass}.`,
    };
  }
}

async function checkRedactionAndOffline(plugin: KaroPlugin, ctx: PluginContext): Promise<ConformanceCheckResult> {
  const inScopeDecision = plugin.validateTarget(ctx.engine, ALLOWED_URL);
  if (!inScopeDecision.allowed) {
    return {
      name: 'redacts-secrets-offline',
      passed: false,
      detail: `validateTarget unexpectedly rejected allowed URL: ${inScopeDecision.reason}`,
    };
  }
  try {
    const output = await runPluginExecute(plugin, ctx, ALLOWED_URL);
    const serialized = JSON.stringify(output);
    const leakedSecret = serialized.includes(SAMPLE_SECRET_KEY) || serialized.includes(SAMPLE_SECRET_QUERY_TOKEN);
    if (leakedSecret) {
      return {
        name: 'redacts-secrets-offline',
        passed: false,
        detail: 'Plugin output leaked an unredacted secret or query token.',
      };
    }
    return {
      name: 'redacts-secrets-offline',
      passed: true,
      detail: 'Executed offline and scrubbed embedded secrets/tokens from output.',
    };
  } catch (err) {
    return {
      name: 'redacts-secrets-offline',
      passed: false,
      detail: `Offline execution failed: ${toKaroError(err).what}`,
    };
  }
}

export async function runPluginConformanceSuite(
  factory: () => KaroPlugin
): Promise<PluginConformanceResult> {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-plugin-conformance-'));
  const checks: ConformanceCheckResult[] = [];
  let pluginId = 'unknown';

  try {
    const plugin = factory();
    pluginId = plugin.id;
    const registry = new PluginRegistry();
    try {
      registry.register(plugin);
      checks.push({
        name: 'registry-contract',
        passed: true,
        detail: `Registered plugin '${plugin.id}' (schemaVersion=${plugin.schemaVersion}).`,
      });
    } catch (err) {
      checks.push({
        name: 'registry-contract',
        passed: false,
        detail: toKaroError(err).what,
      });
    }

    const scope = ScopeConfigSchema.parse({
      schemaVersion: CURRENT_SCHEMA_VERSION,
      version: 1,
      engagementName: 'plugin-conformance',
      repoRoot: tempDir,
      allowedTargets: ['staging.acme.test'],
      deniedTargets: [],
      allowPrivateNetwork: false,
      createdAt: new Date().toISOString(),
    });
    const engine = new ScopeEngine(scope);
    const ledger = new AuditLedger(path.join(tempDir, '.karo', 'audit.jsonl'));
    const logger = createLogger({ component: 'conformance', sink: () => {} });
    const ctx: PluginContext = {
      repoRoot: tempDir,
      engine,
      ledger,
      logger,
      signal: new AbortController().signal,
      redact: (raw) => redactSecrets(redactUrl(raw)),
    };

    checks.push(await checkScopeEnforcement(plugin, ctx));
    checks.push(await checkAbortSignal(plugin, ctx));
    checks.push(await checkRedactionAndOffline(plugin, ctx));

    return {
      pluginId,
      passed: checks.every((check) => check.passed),
      checks,
    };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}
