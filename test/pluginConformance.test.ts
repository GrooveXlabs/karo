import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { KaroError } from '@errors/codes';
import { throwIfAborted } from '@core/execution/budgets';
import { runPluginConformanceSuite } from '@core/plugins/conformanceKit';
import {
  PluginRegistry,
  type OcrProviderPlugin,
  type ScannerPlugin,
  type SecretValidatorPlugin,
} from '@core/plugins/pluginContract';
import { CURRENT_SCHEMA_VERSION } from '@shared/schemas';

function makeCompliantScannerPlugin(): ScannerPlugin {
  return {
    id: 'acme.header-scanner',
    kind: 'scanner',
    schemaVersion: CURRENT_SCHEMA_VERSION,
    displayName: 'Acme Header Scanner',
    validateTarget(engine, target) {
      return engine.isTargetAllowed(target);
    },
    async execute(ctx, input) {
      throwIfAborted(ctx.signal, 'acme.header-scanner');
      const decision = this.validateTarget(ctx.engine, input.target);
      if (!decision.allowed) {
        throw new KaroError({
          code: 'KARO_PLUGIN_SCOPE_BLOCKED',
          errorClass: 'scope',
          what: `Blocked out-of-scope target: ${ctx.redact(input.target)}`,
          why: decision.reason,
          fix: 'Add the target to allowedTargets in .karo/karo.scope.json.',
        });
      }
      return {
        target: ctx.redact(input.target),
        findings: [],
        rawSummary: ctx.redact(`Scanned ${input.target} ${JSON.stringify(input.options ?? {})}`),
      };
    },
  };
}

function makeCompliantOcrPlugin(): OcrProviderPlugin {
  return {
    id: 'acme.ocr-local',
    kind: 'ocr',
    schemaVersion: CURRENT_SCHEMA_VERSION,
    displayName: 'Acme Local OCR',
    validateTarget(engine, target) {
      return engine.isTargetAllowed(target);
    },
    async execute(ctx, input) {
      throwIfAborted(ctx.signal, 'acme.ocr-local');
      const decision = this.validateTarget(ctx.engine, input.target);
      if (!decision.allowed) {
        throw new KaroError({
          code: 'KARO_PLUGIN_SCOPE_BLOCKED',
          errorClass: 'scope',
          what: 'Blocked out-of-scope OCR target.',
          why: decision.reason,
          fix: 'Add target to allowedTargets.',
        });
      }
      return {
        extractedText: ctx.redact(String(input.content)),
        blockedTargets: [],
      };
    },
  };
}

function makeCompliantSecretPlugin(): SecretValidatorPlugin {
  return {
    id: 'acme.secret-validator',
    kind: 'secret-validator',
    schemaVersion: CURRENT_SCHEMA_VERSION,
    displayName: 'Acme Secret Validator',
    validateTarget(engine, target) {
      return engine.isTargetAllowed(target);
    },
    async execute(ctx, input) {
      throwIfAborted(ctx.signal, 'acme.secret-validator');
      const decision = this.validateTarget(ctx.engine, input.target);
      if (!decision.allowed) {
        throw new KaroError({
          code: 'KARO_PLUGIN_SCOPE_BLOCKED',
          errorClass: 'scope',
          what: 'Blocked out-of-scope secret validation target.',
          why: decision.reason,
          fix: 'Allow target host in ScopeEngine.',
        });
      }
      return {
        provider: input.provider,
        status: 'unverifiable',
        secretSha256: crypto.createHash('sha256').update(input.secretValue).digest('hex'),
        last4: input.secretValue.slice(-4),
        detail: ctx.redact(`Checked ${input.target} offline`),
      };
    },
  };
}

describe('PluginRegistry and plugin conformance test kit', () => {
  it('validates plugin IDs, schema versions, and duplicates in PluginRegistry', () => {
    const registry = new PluginRegistry();
    const scanner = makeCompliantScannerPlugin();
    registry.register(scanner);
    expect(registry.has(scanner.id)).toBe(true);
    expect(registry.get(scanner.id)?.displayName).toBe('Acme Header Scanner');
    expect(registry.list()).toHaveLength(1);
    expect(registry.list('scanner')).toHaveLength(1);
    expect(registry.list('ocr')).toHaveLength(0);

    const expectKaroErr = (fn: () => void, code: string, whyNeedle: string, fixNeedle: string) => {
      try {
        fn();
        throw new Error('Expected KaroError');
      } catch (err) {
        expect(err).toBeInstanceOf(KaroError);
        const k = err as KaroError;
        expect(k.code).toBe(code);
        expect(k.errorClass).toBe('config');
        expect(k.why).toContain(whyNeedle);
        expect(k.fix).toContain(fixNeedle);
      }
    };

    expectKaroErr(() => registry.register(scanner), 'KARO_PLUGIN_DUPLICATE', 'Duplicate', scanner.id);
    expectKaroErr(() => registry.register({ ...scanner, id: 'Invalid Uppercase!' }), 'KARO_PLUGIN_INVALID_ID', 'Plugin IDs must match', 'lowercase');
    expectKaroErr(() => registry.register({ ...scanner, id: 'acme.old-plugin', schemaVersion: 1 }), 'KARO_PLUGIN_SCHEMA_MISMATCH', 'Incompatible', 'schemaVersion 2');
  });

  it('passes all conformance checks for compliant scanner, ocr, and secret-validator plugins', async () => {
    const scannerRes = await runPluginConformanceSuite(makeCompliantScannerPlugin);
    expect(scannerRes.passed).toBe(true);

    const ocrRes = await runPluginConformanceSuite(makeCompliantOcrPlugin);
    expect(ocrRes.passed).toBe(true);

    const secretRes = await runPluginConformanceSuite(makeCompliantSecretPlugin);
    expect(secretRes.passed).toBe(true);
  });

  it('flags non-conforming plugins that leak secrets or ignore scope and AbortSignal', async () => {
    const leakyRes = await runPluginConformanceSuite(() => ({
      id: 'acme.leaky-plugin',
      kind: 'scanner',
      schemaVersion: CURRENT_SCHEMA_VERSION,
      displayName: 'Leaky Plugin',
      validateTarget: () => ({ allowed: true, reason: 'Broken allow-all' }),
      execute: async (_ctx, input) => ({
        target: input.target,
        findings: [],
        rawSummary: `leaked ${JSON.stringify(input.options)}`,
      }),
    }));

    expect(leakyRes.passed).toBe(false);
    expect(leakyRes.checks.find((c) => c.name === 'scope-before-side-effects')?.passed).toBe(false);
    expect(leakyRes.checks.find((c) => c.name === 'honors-abort-signal')?.passed).toBe(false);
    expect(leakyRes.checks.find((c) => c.name === 'redacts-secrets-offline')?.passed).toBe(false);
  });
});
