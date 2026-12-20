'use strict';

const { createHash } = require('node:crypto');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const {
  POLICY, classifyRpcNetwork, configPresence, createXrplProbe, evaluateOperationalStatus,
} = require('../src/monitoring');
const { createApiServer } = require('../src/api');
const { connectClient } = require('../src/client');

const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const NOW = Date.UTC(2026, 10, 30, 18, 0, 0);
const SECRETS = {
  DATABASE_URL: 'postgresql://verichar_user:SUPERSECRETpassword123@dpg-example-a/verichar_db',
  APPLICATION_DATA_KEY: 'ab'.repeat(32),
  TURNSTILE_SECRET_KEY: '0x4AAAAAAA-turnstile-secret-value',
  API_TOKENS_JSON: '[{"tenantId":"t"}]',
  VENDOR_ORACLE_REGISTRY_JSON: '[{"oracle_id":"o"}]',
  VENDOR_POD_TRUSTED_RECEIVERS_JSON: '["rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx"]',
  RENDER_GIT_COMMIT: '8194524'.padEnd(40, '0'),
};
const TOKEN = 'monitoring-test-token-0123456789abcdef';
const healthyStore = { ping: async () => true };
const okProbe = async () => ({ status: 'ok', validated_ledger: 130774, server_state: 'full', latency_ms: 5, cached: false });
const assertNoSecretValues = (body) => {
  const text = JSON.stringify(body);
  for (const [name, value] of Object.entries(SECRETS)) {
    if (!['DATABASE_URL', 'APPLICATION_DATA_KEY', 'TURNSTILE_SECRET_KEY'].includes(name)) continue;
    assert.ok(!text.includes(value), `leaked ${name}`);
    assert.ok(!text.includes(value.slice(0, 12)), `leaked a prefix of ${name}`);
  }
  assert.ok(!text.includes('SUPERSECRET'));
  assert.ok(!text.includes('dpg-example'));
};

describe('monitoring: evaluateOperationalStatus', () => {
  it('healthy: every check ok, 200, guardrails intact, booleans only', async () => {
    const { httpStatus, body } = await evaluateOperationalStatus({
      env: SECRETS, applicationStore: healthyStore, xrplProbe: okProbe, now: () => NOW,
    });
    assert.equal(httpStatus, 200);
    assert.equal(body.policy, POLICY);
    assert.equal(body.status, 'ok');
    assert.deepEqual(body.degraded_by, []);
    assert.equal(body.checked_at, '2026-11-30T18:00:00.000Z');
    assert.equal(body.code_version, '8194524');
    assert.equal(body.checks.network.active_network, 'testnet');
    assert.equal(body.checks.database.status, 'ok');
    assert.equal(body.checks.xrpl_testnet.validated_ledger, 130774);
    for (const value of Object.values(body.config)) assert.equal(typeof value, 'boolean');
    assert.equal(body.config.application_data_key_valid, true);
    assert.equal(body.guardrails.ready_for_mainnet, false);
    assert.equal(body.guardrails.mainnet_enabled, false);
    assert.equal(body.guardrails.config_testnet_only, true);
    assert.equal(body.guardrails.compliance_mainnet_closed, true);
    assert.equal(body.guardrails.product_doors, '403 compliance_closed');
    assert.equal(body.guardrails.signing_seed_endpoints, 'none');
    assert.ok(body.warnings.some((w) => w.startsWith('mainnet_not_ready: 26 '))); // 16 core (11 operations + 5 Goods legal) + 10 care counsel gates
    assertNoSecretValues(body);
  });

  it('degraded: DATABASE_URL set but the database does not answer (error or timeout) gives 503', async () => {
    for (const applicationStore of [
      { ping: async () => { throw new Error(`connect ECONNREFUSED ${SECRETS.DATABASE_URL}`); } },
      { ping: () => new Promise(() => {}) },
      { ping: async () => false },
      {},
    ]) {
      const { httpStatus, body } = await evaluateOperationalStatus({
        env: SECRETS, applicationStore, xrplProbe: okProbe, timeoutMs: 50, now: () => NOW,
      });
      assert.equal(httpStatus, 503);
      assert.equal(body.status, 'degraded');
      assert.equal(body.checks.database.status, 'unavailable');
      assert.ok(body.degraded_by.includes('database_unavailable'));
      assertNoSecretValues(body);
    }
  });

  it('degraded: missing production settings are reported as false, never as values', async () => {
    const { httpStatus, body } = await evaluateOperationalStatus({
      env: { APPLICATION_DATA_KEY: 'too-short' }, applicationStore: healthyStore, xrplProbe: okProbe, now: () => NOW,
    });
    assert.equal(httpStatus, 503);
    assert.equal(body.checks.database.status, 'not_configured');
    assert.deepEqual(body.degraded_by.sort(), [
      'application_data_key_missing_or_invalid', 'database_not_configured', 'turnstile_secret_key_missing',
    ]);
    assert.equal(body.config.application_data_key, true);
    assert.equal(body.config.application_data_key_valid, false);
    assert.equal(body.config.database_url, false);
    assert.ok(!JSON.stringify(body).includes('too-short'));
    assert.equal(body.code_version, null);
  });

  it('degraded when the XRPL Testnet probe fails; ?xrpl=skip style skip does not degrade', async () => {
    const down = await evaluateOperationalStatus({
      env: SECRETS, applicationStore: healthyStore, xrplProbe: async () => ({ status: 'unavailable' }), now: () => NOW,
    });
    assert.equal(down.httpStatus, 503);
    assert.ok(down.body.degraded_by.includes('xrpl_testnet_unavailable'));
    const skipped = await evaluateOperationalStatus({
      env: SECRETS, applicationStore: healthyStore, xrplProbe: okProbe, skipXrpl: true, now: () => NOW,
    });
    assert.equal(skipped.httpStatus, 200);
    assert.equal(skipped.body.checks.xrpl_testnet.status, 'skipped');
  });

  it('configPresence returns booleans for every setting', () => {
    const flags = configPresence(SECRETS);
    assert.deepEqual(Object.keys(flags).sort(), [
      'api_tokens', 'application_data_key', 'application_data_key_valid', 'database_url',
      'turnstile_secret_key', 'vendor_oracle_registry', 'vendor_pod_trusted_receivers',
    ]);
    assert.ok(Object.values(flags).every((v) => v === true));
    assert.ok(Object.values(configPresence({ DATABASE_URL: '   ' })).every((v) => v === false));
    // API_TOKENS_JSON "[]" (or unset): an empty list is reported as not configured.
    const empty = configPresence({ API_TOKENS_JSON: '[]', VENDOR_ORACLE_REGISTRY_JSON: 'not json', VENDOR_POD_TRUSTED_RECEIVERS_JSON: '{}' });
    assert.equal(empty.api_tokens, false);
    assert.equal(empty.vendor_oracle_registry, false);
    assert.equal(empty.vendor_pod_trusted_receivers, false);
  });
});

describe('monitoring: active network is dynamic (testnet vs mainnet), fail-closed on mismatch', () => {
  const { CLOSED } = require('../src/compliance');
  const TESTNET_RPC = 'wss://s.altnet.rippletest.net:51233';
  const MAINNET_RPC = 'wss://xrplcluster.com';
  const evaluate = (extra) => evaluateOperationalStatus({
    env: SECRETS, applicationStore: healthyStore, xrplProbe: okProbe, now: () => NOW, ...extra,
  });

  it('classifies RPC URLs by the config.js allowlists and never trusts ws:, credentials, or unknown hosts', () => {
    assert.equal(classifyRpcNetwork(TESTNET_RPC), 'testnet');
    assert.equal(classifyRpcNetwork('wss://clio.altnet.rippletest.net/'), 'testnet');
    assert.equal(classifyRpcNetwork(MAINNET_RPC), 'mainnet');
    assert.equal(classifyRpcNetwork('wss://s1.ripple.com/'), 'mainnet');
    for (const bad of ['ws://xrplcluster.com', 'wss://user:pass@xrplcluster.com', 'wss://devnet.xrpl-labs.com', 'not a url', '', undefined]) {
      assert.equal(classifyRpcNetwork(bad), 'unknown', String(bad));
    }
  });

  it('active network = testnet with a healthy Testnet RPC: 200 ok, reports testnet', async () => {
    for (const extra of [{}, { network: 'testnet' }, { env: { ...SECRETS, NETWORK: 'testnet', XRPL_WS_URL: TESTNET_RPC } }]) {
      const { httpStatus, body } = await evaluate(extra);
      assert.equal(httpStatus, 200);
      assert.equal(body.status, 'ok');
      assert.deepEqual(body.degraded_by, []);
      assert.deepEqual(body.checks.network, { status: 'ok', active_network: 'testnet', rpc_network: 'testnet' });
      assert.equal(body.checks.xrpl_testnet.validated_ledger, 130774);
      assert.equal(body.checks.xrpl.network, 'testnet');
      assert.equal(body.checks.xrpl.validated_ledger, 130774);
    }
  });

  it('active network = mainnet (injected) with a healthy Mainnet RPC: 200 ok, reports mainnet, no network_not_testnet', async () => {
    for (const extra of [
      { network: 'mainnet' },
      { network: 'mainnet', xrplWsUrl: 'wss://s2.ripple.com/' },
      { env: { ...SECRETS, NETWORK: 'mainnet' } },
      { env: { ...SECRETS, NETWORK: 'mainnet', XRPL_WS_URL: MAINNET_RPC } },
    ]) {
      const { httpStatus, body } = await evaluate(extra);
      assert.equal(httpStatus, 200, JSON.stringify(body.degraded_by));
      assert.equal(body.status, 'ok');
      assert.deepEqual(body.degraded_by, []);
      assert.deepEqual(body.checks.network, { status: 'ok', active_network: 'mainnet', rpc_network: 'mainnet' });
      assert.equal(body.checks.xrpl.network, 'mainnet');
      // Reporting Mainnet health never opens Mainnet: guardrails still say closed.
      assert.equal(body.guardrails.mainnet_enabled, false);
      assert.equal(body.guardrails.compliance_mainnet_closed, true);
      assertNoSecretValues(body);
    }
    assert.equal(CLOSED.mainnet, false);
  });

  it('network/RPC mismatch is degraded (503), fail-closed, and never echoes the RPC URL', async () => {
    const cases = [
      [{ network: 'testnet', xrplWsUrl: MAINNET_RPC }, 'testnet', 'xrpl_rpc_not_testnet', 'mainnet'],
      [{ env: { ...SECRETS, NETWORK: 'testnet', XRPL_WS_URL: 'wss://s1.ripple.com' } }, 'testnet', 'xrpl_rpc_not_testnet', 'mainnet'],
      [{ network: 'mainnet', xrplWsUrl: TESTNET_RPC }, 'mainnet', 'xrpl_rpc_not_mainnet', 'testnet'],
      [{ env: { ...SECRETS, NETWORK: 'mainnet', XRPL_WS_URL: TESTNET_RPC } }, 'mainnet', 'xrpl_rpc_not_mainnet', 'testnet'],
      [{ network: 'mainnet', xrplWsUrl: 'ws://xrplcluster.com' }, 'mainnet', 'xrpl_rpc_not_mainnet', 'unknown'],
      [{ network: 'mainnet', xrplWsUrl: 'wss://rpc.example.invalid/secret-path' }, 'mainnet', 'xrpl_rpc_not_mainnet', 'unknown'],
      [{ network: 'devnet' }, 'unknown', 'network_unknown', 'unknown'],
    ];
    for (const [extra, reported, reason, rpc] of cases) {
      const { httpStatus, body } = await evaluate(extra);
      assert.equal(httpStatus, 503, JSON.stringify(extra));
      assert.equal(body.status, 'degraded');
      assert.ok(body.degraded_by.includes(reason), JSON.stringify(extra) + ' -> ' + body.degraded_by);
      assert.equal(body.checks.network.status, 'unavailable');
      assert.equal(body.checks.network.active_network, reported);
      assert.equal(body.checks.network.rpc_network, rpc);
      const text = JSON.stringify(body);
      assert.ok(!text.includes('secret-path') && !text.includes('wss://') && !text.includes('ws://'));
    }
  });

  it('an unreachable RPC is degraded (503) on either network, with a network-truthful reason', async () => {
    const down = async () => ({ status: 'unavailable', validated_ledger: null, server_state: null });
    const t = await evaluate({ xrplProbe: down });
    assert.equal(t.httpStatus, 503);
    assert.ok(t.body.degraded_by.includes('xrpl_testnet_unavailable'));
    const m = await evaluate({ network: 'mainnet', xrplProbe: down });
    assert.equal(m.httpStatus, 503);
    assert.equal(m.body.checks.network.active_network, 'mainnet');
    assert.ok(m.body.degraded_by.includes('xrpl_mainnet_unavailable'));
    assert.ok(!m.body.degraded_by.includes('network_not_testnet'));
    const probe = createXrplProbe({ openTestnetClient: async () => { throw new Error('ETIMEDOUT'); } });
    const viaProbe = await evaluate({ network: 'mainnet', xrplProbe: probe });
    assert.equal(viaProbe.httpStatus, 503);
  });
});

describe('monitoring: XRPL probe', () => {
  it('reads server_info once, closes the connection, and caches the result', async () => {
    let opened = 0;
    let closed = 0;
    let clock = 1000;
    const probe = createXrplProbe({
      openTestnetClient: async () => {
        opened += 1;
        let connected = true;
        return {
          request: async (req) => {
            assert.deepEqual(req, { command: 'server_info' });
            return { result: { info: { server_state: 'full', validated_ledger: { seq: 42 } } } };
          },
          isConnected: () => connected,
          disconnect: async () => { connected = false; closed += 1; },
        };
      },
      now: () => clock,
    });
    const first = await probe();
    assert.equal(first.status, 'ok');
    assert.equal(first.validated_ledger, 42);
    assert.equal(first.cached, false);
    const second = await probe();
    assert.equal(second.cached, true);
    assert.equal(opened, 1);
    clock += 31_000;
    await probe();
    assert.equal(opened, 2);
    assert.equal(closed, 2);
  });

  it('times out fast and closes a connection that opens late', async () => {
    let closed = false;
    const probe = createXrplProbe({
      timeoutMs: 30,
      openTestnetClient: () => new Promise((resolve) => setTimeout(() => resolve({
        request: async () => ({}), isConnected: () => !closed, disconnect: async () => { closed = true; },
      }), 80)),
    });
    const started = Date.now();
    const result = await probe();
    assert.equal(result.status, 'unavailable');
    assert.ok(Date.now() - started < 75);
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(closed, true);
  });

  it('a connection error is unavailable, never thrown', async () => {
    const probe = createXrplProbe({ openTestnetClient: async () => { throw new Error('ECONNREFUSED'); } });
    assert.equal((await probe()).status, 'unavailable');
  });
});

describe('GET /v1/monitoring/status', () => {
  let server;
  let baseUrl;
  let dbHealthy = true;

  before(async () => {
    server = createApiServer({
      tokenRecords: [{ keyHash: createHash('sha256').update(TOKEN).digest('hex'), tenantId: 'tenant-a', scopes: ['tenant:read', 'ledger:read'] }],
      corsOrigins: ['https://verichar.net'],
      monitoringEnv: SECRETS,
      applicationStore: { ping: async () => dbHealthy, listPublicCharities: async () => [] },
      xrplProbe: okProbe,
      now: () => NOW,
      openTestnetClient: async () => { throw new Error('no ledger in this test'); },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    await new Promise((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
  });

  it('answers 200 with status ok when healthy, no-store, and no secret values', async () => {
    dbHealthy = true;
    const response = await fetch(`${baseUrl}/v1/monitoring/status`);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const body = await response.json();
    assert.equal(body.status, 'ok');
    assertNoSecretValues(body);
  });

  it('answers 503 degraded when the database probe fails', async () => {
    dbHealthy = false;
    const response = await fetch(`${baseUrl}/v1/monitoring/status?xrpl=skip`);
    assert.equal(response.status, 503);
    const body = await response.json();
    assert.equal(body.status, 'degraded');
    assert.equal(body.checks.xrpl_testnet.status, 'skipped');
    assertNoSecretValues(body);
    dbHealthy = true;
  });

  it('is read-only: non-GET methods answer 405', async () => {
    for (const method of ['POST', 'PUT', 'DELETE']) {
      const response = await fetch(`${baseUrl}/v1/monitoring/status`, { method });
      assert.equal(response.status, 405);
      assert.equal(response.headers.get('allow'), 'GET');
    }
  });

  it('every existing guardrail still holds next to the new endpoint', async () => {
    assert.equal((await fetch(`${baseUrl}/healthz`)).status, 200);
    for (const [path, action] of [
      ['/v1/donations', 'acceptDonation'],
      ['/v1/receipts', 'issueTaxReceipt'],
      ['/v1/charities/abc/verify', 'markCharityVerified'],
      ['/v1/networks/testnet/transactions', 'submitLedgerTransaction'],
    ]) {
      const response = await fetch(`${baseUrl}${path}`, { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } });
      assert.equal(response.status, 403, path);
      assert.deepEqual(await response.json(), { error: 'compliance_closed', action });
    }
    const mainnet = await fetch(`${baseUrl}/v1/networks/mainnet/accounts/rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(mainnet.status, 404);
    assert.equal((await mainnet.json()).error, 'network_unavailable');
    const credentials = await fetch(`${baseUrl}/v1/networks/testnet/credentials`, { method: 'POST', body: '{}' });
    assert.equal(credentials.status, 405);
    const readiness = await (await fetch(`${baseUrl}/v1/mainnet/readiness`)).json();
    assert.equal(readiness.ready_for_mainnet, false);
  });
});

describe('Mainnet readiness stays honest about the new operations work', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const { MAINNET_GATES, evaluateMainnetReadiness } = require('../src/mainnetReadiness');
  const root = path.join(__dirname, '..', '..');

  it('runbook, screening, and monitoring gates stay pending sign-off and cite files that exist', () => {
    for (const id of ['incident_response_runbook', 'sanctions_screening', 'production_monitoring']) {
      const gate = MAINNET_GATES.find((g) => g.id === id);
      assert.equal(gate.status, 'pending_signoff', id);
      for (const file of gate.evidence.match(/(backend\/[\w/]+\.js|[A-Z_]+\.md)/g) || []) {
        assert.ok(fs.existsSync(repoFile(file)), `${id}: ${file}`);
      }
    }
    const readiness = evaluateMainnetReadiness();
    assert.equal(readiness.ready_for_mainnet, false);
    assert.equal(readiness.summary.pending_signoff, 26); // 16 core (11 operations + 5 Goods legal) + 10 care counsel gates (pending_signoff)
  });

  it('ships the incident runbook and the legal and audit briefing', () => {
    for (const doc of ['INCIDENT_RESPONSE_RUNBOOK.md', 'LEGAL_AND_AUDIT_BRIEFING.md']) {
      const text = fs.readFileSync(repoFile(doc), 'utf8');
      assert.ok(text.includes('Brianne Salato'), doc);
      assert.ok(/not legal advice/i.test(text), doc);
    }
  });
});

describe('monitoring on live Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  it('the real XRPL Testnet probe reads a validated ledger within the timeout', async () => {
    const probe = createXrplProbe({ openTestnetClient: connectClient, timeoutMs: 15_000 });
    const result = await probe();
    assert.equal(result.status, 'ok', JSON.stringify(result));
    assert.ok(Number.isSafeInteger(result.validated_ledger) && result.validated_ledger > 0);
  });
});

describe('monitoring: dedicated Mainnet RPC (Wave 5 pre-QA)', () => {
  const DEDICATED = 'wss://mainnet-rpc.example-provider.com/v1/dedicated-rpc-token-sentinel';
  const evaluate = (extra) => evaluateOperationalStatus({
    env: SECRETS, applicationStore: healthyStore, xrplProbe: okProbe, now: () => NOW, ...extra,
  });

  it('classifies the configured dedicated Mainnet host as mainnet, and only when wss: and without credentials', () => {
    assert.equal(classifyRpcNetwork(DEDICATED, DEDICATED), 'mainnet');
    assert.equal(classifyRpcNetwork('wss://mainnet-rpc.example-provider.com/other', { host: 'mainnet-rpc.example-provider.com' }), 'mainnet');
    assert.equal(classifyRpcNetwork(DEDICATED), 'unknown', 'no dedicated endpoint configured: unknown');
    assert.equal(classifyRpcNetwork(DEDICATED, 'ws://mainnet-rpc.example-provider.com'), 'unknown', 'an invalid dedicated value is ignored');
    assert.equal(classifyRpcNetwork('ws://mainnet-rpc.example-provider.com', DEDICATED), 'unknown');
    assert.equal(classifyRpcNetwork('wss://user:pass@mainnet-rpc.example-provider.com', DEDICATED), 'unknown');
    assert.equal(classifyRpcNetwork('wss://other.example-provider.com', DEDICATED), 'unknown');
    assert.equal(classifyRpcNetwork('wss://s.altnet.rippletest.net:51233', DEDICATED), 'testnet');
  });

  it('Mainnet process on XRPL_MAINNET_DEDICATED_WSS_URL: 200 ok, active_network and rpc_network mainnet', async () => {
    for (const extra of [
      { env: { ...SECRETS, NETWORK: 'mainnet', XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED, XRPL_WS_URL: DEDICATED } },
      { env: { ...SECRETS, NETWORK: 'mainnet', XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED }, network: 'mainnet', xrplWsUrl: DEDICATED },
    ]) {
      const { httpStatus, body } = await evaluate(extra);
      assert.equal(httpStatus, 200, JSON.stringify(body.degraded_by));
      assert.equal(body.status, 'ok');
      assert.deepEqual(body.degraded_by, []);
      assert.deepEqual(body.checks.network, { status: 'ok', active_network: 'mainnet', rpc_network: 'mainnet' });
      assert.equal(body.guardrails.compliance_mainnet_closed, true);
      const text = JSON.stringify(body);
      assert.ok(!text.includes('dedicated-rpc-token-sentinel') && !text.includes('example-provider'));
    }
    // A Testnet process pointed at the dedicated Mainnet host is still a mismatch (degraded).
    const t = await evaluate({ env: { ...SECRETS, NETWORK: 'testnet', XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED, XRPL_WS_URL: DEDICATED } });
    assert.equal(t.httpStatus, 503);
    assert.ok(t.body.degraded_by.includes('xrpl_rpc_not_testnet'));
  });
});
