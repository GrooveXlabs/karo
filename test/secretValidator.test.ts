import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { runPluginConformanceSuite } from '@core/plugins/conformanceKit';
import type { SecretValidatorPlugin } from '@core/plugins/pluginContract';
import {
  SUPPORTED_SECRET_PROVIDERS,
  createBuiltinSecretValidatorPlugin,
  detectSecretCandidates,
  type SecretTransportFn,
} from '@core/secrets/providers';
import { KaroRuntime } from '@core/karoRuntime';

const tempDirs: string[] = [];

function makeRepo(): { dir: string; rt: KaroRuntime } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-secval-'));
  tempDirs.push(dir);
  execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
  const rt = new KaroRuntime(dir);
  rt.updateScope({
    allowedTargets: [
      'api.stripe.com',
      'api.github.com',
      'gitlab.com',
      'slack.com',
      'api.sendgrid.com',
      'www.googleapis.com',
      'myacct.blob.core.windows.net',
      'api.twilio.com',
      'api.anthropic.com',
      'api.openai.com',
      'registry.npmjs.org',
      'pypi.org',
      'hub.docker.com',
      'staging.acme.test',
    ],
    deniedTargets: ['forbidden.invalid'],
    allowPrivateNetwork: false,
  });
  return { dir, rt };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('§10 validated secrets pipeline (15+ providers, offline mock transport)', () => {
  it('registers >= 15 distinct providers and detects all supported secret classes without overlap', () => {
    expect(SUPPORTED_SECRET_PROVIDERS.length).toBeGreaterThanOrEqual(15);

    const syntheticBlob = [
      ('AWS=AK' + 'IAIOSFODNN7EXAMPLE'),
      ('STRIPE=sk_' + 'test_karoFixture00000000000001'),
      ('GH=gh' + 'p_1234567890abcdef123456'),
      ('GL=gl' + 'pat-abcdef1234567890'),
      ('SL=xo' + 'xb-123456-abcdef1234'),
      ('SG=SG.' + 'abcdefghijkl.mnopqrstuvwxyz'),
      ('GCP=AIz' + 'aSyDummyKeyForOfflineTests1234567'),
      'AZ=https://myacct.blob.core.windows.net/data/file.txt?sv=2023&sig=AbCdEfGhIjKlMnOpQrStUvWx',
      ('TW=SK' + '0123456789abcdef0123456789abcdef'),
      ('ANTH=sk-' + 'ant-api03-offlineTestKey1234567890'),
      ('OAI=sk-' + 'proj-offlineOpenAiTest1234567890'),
      ('NPM=np' + 'm_1234567890abcdef1234'),
      ('PYPI=py' + 'pi-AgEIcHlwaS5vcmcTest123456'),
      ('DCKR=dckr_' + 'pat_offlineTest123456'),
      'PG=postgresql://app:pw123456@db.internal:5432/prod',
      'RD=redis://:redispass123@cache.internal:6379',
    ].join('\n');

    const detected = detectSecretCandidates(syntheticBlob, 'config/env.example');
    const providersFound = new Set(detected.map((d) => d.provider));
    expect(providersFound.size).toBe(16);
    expect(providersFound.has('anthropic_key')).toBe(true);
    expect(providersFound.has('openai_key')).toBe(true);
  });

  it('deduplicates repeated secrets, scrubs raw values from disk/ledger, and classifies 200/401/429/offline accurately', async () => {
    const { dir, rt } = makeRepo();
    const stripeKey = ('sk_' + 'test_karoFixture00000000000001');
    const githubKey = ('gh' + 'p_1234567890abcdef123456');
    const openaiKey = ('sk-' + 'proj-offlineOpenAiTest1234567890');
    const npmKey = ('np' + 'm_1234567890abcdef1234');

    rt.addFinding({
      id: 'f-sec-1',
      severity: 'HIGH',
      title: 'Exposed Stripe key',
      target: `https://staging.acme.test/config.js?token=${stripeKey}`,
      pocCommand: `curl https://staging.acme.test/config.js`,
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
    });

    const probedUrls: string[] = [];
    const mockTransport: SecretTransportFn = async (req) => {
      probedUrls.push(req.url);
      if (req.url.includes('api.stripe.com')) {
        return { status: 200, headers: {} as Record<string, string>, body: '{"id":"acct_123"}' };
      }
      if (req.url.includes('api.github.com')) {
        return { status: 401, headers: {} as Record<string, string>, body: '{"message":"Bad credentials"}' };
      }
      if (req.url.includes('api.openai.com')) {
        return { status: 429, headers: { 'retry-after': '0' } as Record<string, string>, body: 'rate limit' };
      }
      return { status: 503, headers: {} as Record<string, string>, body: 'unavailable' };
    };
    const report = await rt.validateWorkspaceSecrets({
      runId: 'sec-online-mock',
      onlineValidate: true,
      additionalSources: [
        { location: 'src/a.ts', content: `const a = "${stripeKey}"; const g = "${githubKey}";` },
        { location: 'src/b.ts', content: `const s = "${stripeKey}"; const o = "${openaiKey}"; const n = "${npmKey}";` },
      ],
      transport: mockTransport,
    });

    expect(report.totalCandidates).toBeGreaterThanOrEqual(5);
    expect(report.dedupedCount).toBe(4);
    expect(report.liveCount).toBe(1);
    expect(report.deadCount).toBe(1);
    expect(report.rateLimitedCount).toBe(1);
    expect(report.unverifiableCount).toBe(1);

    // Every item must never reveal raw secret anywhere
    const serialized = JSON.stringify(report);
    for (const secret of [stripeKey, githubKey, openaiKey, npmKey]) {
      expect(serialized).not.toContain(secret);
    }

    const stripeItem = report.items.find((i) => i.provider === 'stripe_key');
    expect(stripeItem?.status).toBe('live');
    expect(stripeItem?.last4).toBe('...0001');
    expect(stripeItem?.locations).toHaveLength(3); // deduplicated across finding + src/a.ts + src/b.ts
    expect(probedUrls.some((u) => u.includes('api.stripe.com'))).toBe(true);

    // Ledger & artifact never leak plaintext secret
    const ledgerText = fs.readFileSync(rt.getLedger().getPath(), 'utf8');
    const artifactText = fs.readFileSync(path.join(dir, '.karo', 'secrets', 'sec-online-mock.json'), 'utf8');
    expect(ledgerText).not.toContain(stripeKey);
    expect(artifactText).not.toContain(stripeKey);
    expect(rt.getLedger().verify().valid).toBe(true);
  });

  it('degrades cleanly to unverifiable when offline or out-of-scope, and passes plugin conformance kit', async () => {
    const { rt } = makeRepo();
    const offline = await rt.validateWorkspaceSecrets({
      runId: 'sec-offline',
      onlineValidate: false,
      additionalSources: [{ location: 'src/key.ts', content: ('gl' + 'pat-abcdef1234567890') }],
    });
    expect(offline.unverifiableCount).toBe(1);
    expect(offline.liveCount).toBe(0);

    const plugin: SecretValidatorPlugin = createBuiltinSecretValidatorPlugin('openai_key', async () => ({
      status: 401,
      headers: {},
      body: 'unauthorized',
    }));
    const conformance = await runPluginConformanceSuite(() => plugin);
    expect(conformance.passed).toBe(true);
  });
});
