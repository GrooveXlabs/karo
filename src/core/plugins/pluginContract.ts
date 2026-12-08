import { KaroError } from '@errors/codes';
import type { AuditLedger } from '@core/audit/auditLedger';
import type { KaroLogger } from '@core/logging/logger';
import type { ScopeDecision, ScopeEngine } from '@core/scope/scopeEngine';
import { CURRENT_SCHEMA_VERSION, type FindingItem } from '@shared/schemas';

export const PLUGIN_ID_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;

export type PluginKind = 'scanner' | 'ocr' | 'secret-validator';

export interface KaroPluginBase {
  id: string;
  kind: PluginKind;
  schemaVersion: number;
  displayName: string;
}

export interface PluginContext {
  repoRoot: string;
  engine: ScopeEngine;
  ledger: AuditLedger;
  logger: KaroLogger;
  signal: AbortSignal;
  redact: (input: string) => string;
}

export interface ScannerPluginInput {
  target: string;
  options?: Record<string, unknown>;
}

export interface ScannerPluginOutput {
  target: string;
  findings: FindingItem[];
  rawSummary: string;
}

export interface OcrPluginInput {
  target: string;
  content: Buffer | string;
  mimeType?: string;
}

export interface OcrPluginOutput {
  extractedText: string;
  blockedTargets: string[];
}

export interface SecretValidatorPluginInput {
  target: string;
  secretValue: string;
  provider: string;
}

export interface SecretValidatorPluginOutput {
  provider: string;
  status: 'live' | 'dead' | 'unverifiable' | 'rate_limited';
  secretSha256: string;
  last4: string;
  detail: string;
}

export interface ScannerPlugin extends KaroPluginBase {
  kind: 'scanner';
  validateTarget(engine: ScopeEngine, target: string): ScopeDecision;
  execute(ctx: PluginContext, input: ScannerPluginInput): Promise<ScannerPluginOutput>;
}

export interface OcrProviderPlugin extends KaroPluginBase {
  kind: 'ocr';
  validateTarget(engine: ScopeEngine, target: string): ScopeDecision;
  execute(ctx: PluginContext, input: OcrPluginInput): Promise<OcrPluginOutput>;
}

export interface SecretValidatorPlugin extends KaroPluginBase {
  kind: 'secret-validator';
  validateTarget(engine: ScopeEngine, target: string): ScopeDecision;
  execute(ctx: PluginContext, input: SecretValidatorPluginInput): Promise<SecretValidatorPluginOutput>;
}

export type KaroPlugin = ScannerPlugin | OcrProviderPlugin | SecretValidatorPlugin;

export class PluginRegistry {
  private readonly plugins = new Map<string, KaroPlugin>();

  register(plugin: KaroPlugin): void {
    if (!PLUGIN_ID_RE.test(plugin.id)) {
      throw new KaroError({
        code: 'KARO_PLUGIN_INVALID_ID',
        errorClass: 'config',
        what: `Invalid plugin identifier '${plugin.id}'.`,
        why: 'Plugin IDs must match /^[a-z0-9][a-z0-9._-]{1,63}$/.',
        fix: 'Rename the plugin ID to lowercase alphanumeric characters, dots, underscores, or hyphens.',
      });
    }
    if (plugin.schemaVersion !== CURRENT_SCHEMA_VERSION) {
      throw new KaroError({
        code: 'KARO_PLUGIN_SCHEMA_MISMATCH',
        errorClass: 'config',
        what: `Plugin '${plugin.id}' targets schemaVersion ${plugin.schemaVersion}, expected ${CURRENT_SCHEMA_VERSION}.`,
        why: 'Incompatible plugin contract versions are rejected fail-closed.',
        fix: `Update plugin '${plugin.id}' to schemaVersion ${CURRENT_SCHEMA_VERSION}.`,
      });
    }
    if (this.plugins.has(plugin.id)) {
      throw new KaroError({
        code: 'KARO_PLUGIN_DUPLICATE',
        errorClass: 'config',
        what: `Plugin '${plugin.id}' is already registered.`,
        why: 'Duplicate plugin IDs create ambiguous dispatch behavior.',
        fix: `Remove the duplicate registration for '${plugin.id}' or assign a unique ID.`,
      });
    }
    this.plugins.set(plugin.id, plugin);
  }

  has(id: string): boolean {
    return this.plugins.has(id);
  }

  get(id: string): KaroPlugin | undefined {
    return this.plugins.get(id);
  }

  list(kind?: PluginKind): KaroPlugin[] {
    const all = Array.from(this.plugins.values());
    if (!kind) {
      return all;
    }
    return all.filter((plugin) => plugin.kind === kind);
  }
}
