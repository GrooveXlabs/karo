import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createLogger } from '@core/logging/logger';
import { runPluginConformanceSuite } from '@core/plugins/conformanceKit';
import type { SecretValidatorPlugin } from '@core/plugins/pluginContract';
import {
  SUPPORTED_SECRET_PROVIDERS,
  createBuiltinSecretValidatorPlugin,
  detectSecretCandidates,
  formatSecretLast4,
  getProviderSpec,
  hashSecretSha256,
  isHostAllowlistedForProvider,
  mapHttpStatusToValidation,
  type SecretTransportFn,
} from '@core/secrets/providers';
import { KaroError } from '@errors/codes';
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

  it('builds exact provider auth headers, formats last4, hashes utf8, gates allowlisted hosts, and enforces plugin error contracts', async () => {
    const s = 'SECRETVALUE123';
    const bearer = { authorization: `Bearer ${s}` };
    for (const id of ['stripe_key', 'slack_token', 'sendgrid_key', 'twilio_key', 'openai_key', 'npm_token', 'pypi_token', 'dockerhub_pat']) {
      expect(getProviderSpec(id)?.buildHeaders?.(s)).toEqual(bearer);
    }
    expect(getProviderSpec('github_token')?.buildHeaders?.(s)).toEqual({ authorization: `Bearer ${s}`, 'user-agent': 'karo-secret-validator' });
    expect(getProviderSpec('gitlab_token')?.buildHeaders?.(s)).toEqual({ 'private-token': s });
    expect(getProviderSpec('gcp_api_key')?.buildHeaders?.(s)).toEqual({ 'x-goog-api-key': s });
    expect(getProviderSpec('anthropic_key')?.buildHeaders?.(s)).toEqual({ 'x-api-key': s, 'anthropic-version': '2023-06-01' });
    expect(getProviderSpec('does-not-exist')).toBeUndefined();

    expect(formatSecretLast4('abcd')).toBe('****');
    expect(formatSecretLast4('abcde')).toBe('...bcde');
    expect(hashSecretSha256('é')).toBe(crypto.createHash('sha256').update(Buffer.from('é', 'utf8')).digest('hex'));
    expect(hashSecretSha256('é')).not.toBe(crypto.createHash('sha256').update(Buffer.from('é', 'latin1')).digest('hex'));

    const stripe = getProviderSpec('stripe_key')!;
    expect(isHostAllowlistedForProvider('not a url', stripe)).toBe(false);
    expect(isHostAllowlistedForProvider('https://API.STRIPE.COM/v1', stripe)).toBe(true);
    expect(isHostAllowlistedForProvider('https://evil-api.stripe.com.attacker.test/', stripe)).toBe(false);
    const azure = getProviderSpec('azure_sas')!;
    expect(isHostAllowlistedForProvider('https://acct.blob.core.windows.net/x', azure)).toBe(true);
    expect(isHostAllowlistedForProvider('https://db.internal/x', getProviderSpec('postgres_uri')!)).toBe(false);

    expect(mapHttpStatusToValidation(200, 'slack_token')).toBe('live');
    expect(mapHttpStatusToValidation(200, 'slack_token', '{"ok":false}')).toBe('dead');
    expect(mapHttpStatusToValidation(200, 'github_token', '{"ok":false}')).toBe('live');
    expect(mapHttpStatusToValidation(403, 'github_token')).toBe('dead');
    expect(mapHttpStatusToValidation(429, 'github_token')).toBe('rate_limited');
    expect(mapHttpStatusToValidation(500, 'github_token')).toBe('unverifiable');

    try {
      createBuiltinSecretValidatorPlugin('nope', async () => ({ status: 200, headers: {}, body: '' }));
      throw new Error('expected unknown provider');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_UNKNOWN_PROVIDER');
      expect(k.errorClass).toBe('config');
      expect(k.what).toBe("Unknown secret provider 'nope'.");
      expect(k.why).toContain('SUPPORTED_SECRET_PROVIDERS');
      expect(k.fix).toContain('documented providers');
    }

    const seen: Array<{ url: string; method: string; headers: Record<string, string>; body?: string }> = [];
    const plugin = createBuiltinSecretValidatorPlugin('stripe_key', async (req) => {
      seen.push({ url: req.url, method: req.method, headers: req.headers, body: req.body });
      return { status: 200, headers: {}, body: '{}' };
    });
    const allowAll = { isTargetAllowed: () => ({ allowed: true, reason: 'ok' }) } as never;
    const denyAll = { isTargetAllowed: () => ({ allowed: false, reason: 'not in allowedTargets' }) } as never;
    const out = await plugin.execute(
      { engine: allowAll, signal: new AbortController().signal } as never,
      { target: '', secretValue: ('sk_' + 'test_karoPluginExec000000001') } as never
    );
    expect(seen[0]).toEqual({
      url: 'https://api.stripe.com/v1/account',
      method: 'GET',
      headers: { authorization: ('Bearer sk_' + 'test_karoPluginExec000000001') },
      body: undefined,
    });
    expect(out).toEqual({
      provider: 'stripe_key',
      status: 'live',
      secretSha256: hashSecretSha256(('sk_' + 'test_karoPluginExec000000001')),
      last4: '...0001',
      detail: 'Provider HTTP 200 (live)',
    });

    const azurePlugin = createBuiltinSecretValidatorPlugin('azure_sas', async () => ({ status: 200, headers: {}, body: '' }));
    try {
      await azurePlugin.execute({ engine: denyAll, signal: new AbortController().signal } as never, { target: '', secretValue: 'x'.repeat(12) } as never);
      throw new Error('expected scope block');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_SCOPE_SECRET_BLOCKED');
      expect(k.errorClass).toBe('scope');
      expect(k.what).toContain('https://invalid.local');
      expect(k.why).toBe('not in allowedTargets');
      expect(k.fix).toContain('offline secret validation');
    }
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
      description: 'Found inside poc headers too',
      target: `https://staging.acme.test/config.js?token=${stripeKey}`,
      pocCommand: `curl https://staging.acme.test/config.js`,
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
      pocSpec: {
        kind: 'http_poc',
        method: 'GET',
        url: 'https://staging.acme.test/config.js',
        headers: { 'x-openai-backup': openaiKey },
        expectVulnerable: { status: 200 },
        expectPatched: { status: 403 },
      },
    });

    const probedUrls: string[] = [];
    const seenMethods: Record<string, string> = {};
    let currentInFlight = 0;
    let peakInFlight = 0;
    const mockTransport: SecretTransportFn = async (req) => {
      currentInFlight += 1;
      peakInFlight = Math.max(peakInFlight, currentInFlight);
      probedUrls.push(req.url);
      seenMethods[new URL(req.url).hostname] = req.method;
      await new Promise((r) => setTimeout(r, 15));
      currentInFlight -= 1;
      if (req.url.includes('api.stripe.com')) {
        return { status: 200, headers: {} as Record<string, string>, body: '{"id":"acct_123"}' };
      }
      if (req.url.includes('api.github.com')) {
        return { status: 401, headers: {} as Record<string, string>, body: '{"message":"Bad credentials"}' };
      }
      if (req.url.includes('api.openai.com')) {
        return { status: 429, headers: { 'retry-after': ' 0 ' } as Record<string, string>, body: 'rate limit' };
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
    expect(peakInFlight).toBe(2);
    expect(seenMethods['api.stripe.com']).toBe('GET');

    // Every item must never reveal raw secret anywhere
    const serialized = JSON.stringify(report);
    for (const secret of [stripeKey, githubKey, openaiKey, npmKey]) {
      expect(serialized).not.toContain(secret);
    }

    const stripeItem = report.items.find((i) => i.provider === 'stripe_key')!;
    expect(stripeItem.findingId).toMatch(/^sec-[0-9a-f]{12}$/);
    expect(stripeItem.status).toBe('live');
    expect(stripeItem.last4).toBe('...0001');
    expect(stripeItem.reason).toBe('Read-only provider verification returned HTTP 200 (live).');
    expect(stripeItem.locations).toEqual([
      'https://staging.acme.test/config.js?token=[REDACTED]',
      'src/a.ts',
      'src/b.ts',
    ]);
    expect(probedUrls.some((u) => u.includes('api.stripe.com'))).toBe(true);

    // Determinism across repeated sorted items
    expect(report.items.map((i) => i.valueHash)).toEqual([...report.items.map((i) => i.valueHash)].sort());

    // Ledger & artifact never leak plaintext secret and secrets.validate marks decision=info when live > 0
    const ledgerText = fs.readFileSync(rt.getLedger().getPath(), 'utf8');
    const secLedgerLine = ledgerText.split(/\r?\n/).find((l) => l.includes('"action":"secrets.validate"'));
    expect(secLedgerLine).toContain('"decision":"info"');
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
      additionalSources: [
        { location: 'src/z.ts', content: ('gl' + 'pat-abcdef1234567890') },
        { location: 'src/a.ts', content: ('gl' + 'pat-abcdef1234567890') },
      ],
    });
    expect(offline.items[0]?.findingId).toMatch(/^sec-[0-9a-f]{12}$/);
    expect(offline.items[0]?.locations).toEqual(['src/a.ts', 'src/z.ts']);
    expect(offline.unverifiableCount).toBe(1);
    expect(offline.liveCount).toBe(0);

    const plugin: SecretValidatorPlugin = createBuiltinSecretValidatorPlugin('openai_key', async () => ({
      status: 401,
      headers: {},
      body: 'unauthorized',
    }));
    const conformance = await runPluginConformanceSuite(() => plugin);
    expect(conformance.passed).toBe(true);

    // Exercise Slack HTTP 200 {"ok":false} -> dead, multi-provider header builders, and out-of-scope host degradation
    const { rt: multiRt } = makeRepo();
    multiRt.updateScope({
      allowedTargets: [
        'slack.com', 'gitlab.com', 'api.sendgrid.com', 'www.googleapis.com',
        'api.twilio.com', 'api.anthropic.com', 'registry.npmjs.org', 'pypi.org', 'hub.docker.com',
      ],
    });
    const seenAuthHeaders: Record<string, Record<string, string>> = {};
    const multiReport = await multiRt.validateWorkspaceSecrets({
      runId: 'sec-multi',
      onlineValidate: true,
      additionalSources: [
        {
          location: 'src/all.ts',
          content: [
            ('xo' + 'xb-123456-abcdef1234'),
            ('gl' + 'pat-abcdef1234567890'),
            ('SG.' + 'abcdefghijkl.mnopqrstuvwxyz'),
            ('AIz' + 'aSyDummyKeyForOfflineTests1234567'),
            ('SK' + '0123456789abcdef0123456789abcdef'),
            ('sk-' + 'ant-api03-offlineTestKey1234567890'),
            ('np' + 'm_1234567890abcdef1234'),
            ('py' + 'pi-AgEIcHlwaS5vcmcTest123456'),
            ('dckr_' + 'pat_offlineTest123456'),
            'https://outofscope.blob.core.windows.net/c/b?sv=1&sig=AbCdEfGhIjKl',
          ].join('\n'),
        },
      ],
      transport: async (req) => {
        const host = new URL(req.url).hostname;
        seenAuthHeaders[host] = req.headers;
        if (host === 'slack.com') return { status: 200, headers: {} as Record<string, string>, body: '{"ok":false}' };
        if (host === 'gitlab.com') return { status: 200, headers: {} as Record<string, string>, body: '{"username":"u"}' };
        if (host === 'pypi.org') throw new Error('Simulated socket reset');
        return { status: 403, headers: {} as Record<string, string>, body: 'denied' };
      },
    });
    expect(seenAuthHeaders['gitlab.com']?.['private-token']).toBeTruthy();
    expect(seenAuthHeaders['api.anthropic.com']?.['x-api-key']).toBeTruthy();
    expect(multiReport.items.find((i) => i.provider === 'slack_token')?.status).toBe('dead');
    expect(multiReport.items.find((i) => i.provider === 'gitlab_token')?.status).toBe('live');
    expect(multiReport.items.find((i) => i.provider === 'pypi_token')?.status).toBe('unverifiable');
    expect(multiReport.items.find((i) => i.provider === 'pypi_token')?.reason).toContain('Secret probe failed cleanly without failing build: Simulated socket reset');
    const azureItem = multiReport.items.find((i) => i.provider === 'azure_sas');
    expect(azureItem?.status).toBe('unverifiable');
    expect(azureItem?.probeHost).toBe('outofscope.blob.core.windows.net');
    expect(azureItem?.reason).toContain('Out-of-scope verification host');

    // Offline reasons (both !onlineValidate and !supportsNetworkCheck), logger output, defaultFetchTransport, Retry-After cap, and abort signal
    const { rt: edgeRt } = makeRepo();
    expect(offline.items[0]?.reason).toBe('Offline mode enabled; live provider validation skipped safely.');
    expect(fs.readFileSync(rt.getLedger().getPath(), 'utf8')).toContain('"decision":"allow"');

    const logs: string[] = [];
    const loggedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-sec-log-'));
    tempDirs.push(loggedDir);
    execFileSync('git', ['init'], { cwd: loggedDir, stdio: 'ignore' });
    const loggedRt = new KaroRuntime(loggedDir, { logger: createLogger({ component: 'sec', sink: (l) => logs.push(l) }) });
    loggedRt.updateScope({ allowedTargets: ['api.stripe.com', 'api.openai.com', 'myacct.file.core.windows.net'] });
    loggedRt.addFinding({
      id: 'f-no-target',
      severity: 'HIGH',
      title: ('AWS key without network check AK' + 'IAIOSFODNN7EXAMPLE'),
      description: 'Bearer hint none',
      target: '',
      pocCommand: 'echo',
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
      pocSpec: { kind: 'worktree_command', command: 'node -v', expectPatchedExit: 0 },
    });
    const awsRes = await loggedRt.validateWorkspaceSecrets({
      runId: 'invalid/id/chars',
      onlineValidate: true,
      additionalSources: [
        { location: 'src/az-file.ts', content: 'https://myacct.file.core.windows.net/share/f.txt?sv=2023&sig=AbCdEfGhIjKlMnOpQrStUvWx' },
      ],
      transport: async () => ({ status: 200, headers: {}, body: 'ok' }),
    });
    expect(awsRes.items.find((i) => i.provider === 'aws_access_key')?.locations).toEqual(['f-no-target']);
    expect(awsRes.items.find((i) => i.provider === 'aws_access_key')?.reason).toContain('multi-part credentials');
    const unallowAz = awsRes.items.find((i) => i.provider === 'azure_sas')!;
    expect(unallowAz.status).toBe('unverifiable');
    expect(unallowAz.reason).toBe('Verification URL host is outside provider allowlist; blocked safely.');
    expect(logs.some((l) => l.includes('secrets.validate.completed') && l.includes('Validated 2 deduplicated secret(s)') && l.includes('"unverifiableCount":2'))).toBe(true);

    // defaultFetchTransport exercised cleanly with mocked globalThis.fetch (verifies redirect:'error', lowercased RETRY-AFTER headers, & default runId)
    const fetchCalls: Array<{ url: string; redirect?: string; method?: string }> = [];
    let fetchAttempt = 0;
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (inputUrl, init) => {
      fetchAttempt += 1;
      fetchCalls.push({ url: String(inputUrl), redirect: init?.redirect, method: init?.method });
      if (fetchAttempt === 1) {
        return new Response('rate limit', { status: 429, headers: { 'RETRY-AFTER': '0' } });
      }
      return new Response('{"id":"acct"}', { status: 200, headers: { 'X-RateLimit': '99' } });
    });
    try {
      const defRes = await loggedRt.validateWorkspaceSecrets({
        onlineValidate: true,
        additionalSources: [{ location: 'src/f.ts', content: ('sk_' + 'test_karoFetchDefault00000001') }],
      });
      expect(defRes.runId).toMatch(/^secrets-\d+$/);
      expect(defRes.liveCount).toBe(1);
      expect(fetchAttempt).toBe(2);
      expect(fetchCalls[0]?.redirect).toBe('error');
    } finally {
      fetchSpy.mockRestore();
    }

    // 429 WITHOUT Retry-After returns 0ms backoff; positive Retry-After caps at 4000ms and is cancellable via AbortSignal
    let noHeader429 = 0;
    const noRaRes = await loggedRt.validateWorkspaceSecrets({
      runId: 'sec-429-no-ra',
      onlineValidate: true,
      additionalSources: [{ location: 'src/nora.ts', content: ('sk-' + 'proj-noHeader429OpenAi1234567890') }],
      transport: async () => {
        noHeader429 += 1;
        return noHeader429 === 1
          ? { status: 429, headers: {}, body: 'rl' }
          : { status: 200, headers: {}, body: '{"data":[]}' };
      },
    });
    expect(noRaRes.liveCount).toBe(1);
    vi.useFakeTimers();
    try {
      let attempt = 0;
      const promise = loggedRt.validateWorkspaceSecrets({
        onlineValidate: true,
        additionalSources: [{ location: 'src/r.ts', content: ('sk-' + 'proj-retryCapOpenAiKey1234567890') }],
        transport: async () => {
          attempt += 1;
          return attempt === 1
            ? { status: 429, headers: { 'retry-after': ' 999 ' } as Record<string, string>, body: 'slow' }
            : { status: 200, headers: {} as Record<string, string>, body: '{"data":[]}' };
        },
      });
      await vi.advanceTimersByTimeAsync(3_999);
      expect(attempt).toBe(1);
      await vi.advanceTimersByTimeAsync(1);
      const retried = await promise;
      expect(attempt).toBe(2);
      expect(retried.liveCount).toBe(1);

      // Abort mid-sleep cleanly propagates signal error
      const cancelCtrl = new AbortController();
      const abortPromise = loggedRt.validateWorkspaceSecrets({
        onlineValidate: true,
        signal: cancelCtrl.signal,
        additionalSources: [{ location: 'src/ab.ts', content: ('sk-' + 'proj-retryAbortOpenAi1234567890') }],
        transport: async () => ({ status: 429, headers: { 'retry-after': '5' }, body: 'slow' }),
      });
      const handledAbort = abortPromise.catch((err: unknown) => err);
      await vi.advanceTimersByTimeAsync(100);
      cancelCtrl.abort();
      const abortErr = await handledAbort;
      expect(abortErr).toBeInstanceOf(Error);
    } finally {
      vi.useRealTimers();
    }
    void edgeRt;
  });
});
