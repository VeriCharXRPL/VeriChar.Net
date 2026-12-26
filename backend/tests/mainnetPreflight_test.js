'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const pf = require('../scripts/mainnetPreflight');

const SCRIPT = path.join(__dirname, '..', 'scripts', 'mainnetPreflight.js');
const KEY_A = '3f9a1c7e5b2d8046a1e3c5f7092b4d6e8a0c2e4f61739b5d7f1a3c5e7092b4d6'.slice(0, 64);
const SECRETS = {
  APPLICATION_DATA_KEY: KEY_A,
  VAULT_VERIFIER_PEPPER: '7b2e9c4a1d6f8035b2e4d6f8103a5c7e9b1d3f507284a6c8e0f123456789abcd',
  TURNSTILE_SECRET_KEY: '0x4AAAAAAA-turnstile-secret-sentinel',
  CARRIER_WEBHOOK_SECRET: 'carrier-webhook-secret-sentinel-0123456789',
};
const DB_PASSWORD = 'hunter2-db-password-sentinel';
const DEDICATED_TOKEN = 'dedicated-rpc-token-sentinel';
const DEDICATED_URL = 'wss://mainnet-rpc.example-provider.com/v1/' + DEDICATED_TOKEN;

const goodMainnetEnv = () => ({
  NETWORK: 'mainnet',
  MAINNET_ENABLED: 'true',
  XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED_URL, // XRPL_WS_URL unset: defaults to the dedicated endpoint
  DATABASE_URL: 'postgres://verichar:' + DB_PASSWORD + '@db.internal.example:5432/verichar',
  API_CORS_ORIGINS: '["https://verichar.net","https://www.verichar.net"]',
  API_TOKENS_JSON: '[{"keyHash":"' + '0a'.repeat(32) + '","tenantId":"t1","scopes":["ledger:read"]}]',
  VENDOR_ORACLE_REGISTRY_JSON: '[{"id":"oracle-1"}]',
  VENDOR_POD_TRUSTED_RECEIVERS_JSON: '[{"id":"receiver-1"}]',
  ...SECRETS,
});
const goodTestnetEnv = () => ({ ...goodMainnetEnv(), NETWORK: 'testnet', MAINNET_ENABLED: undefined, XRPL_WS_URL: 'wss://s.altnet.rippletest.net:51233' });

const NETWORKS = {
  testnet: { hosts: ['s.altnet.rippletest.net', 'clio.altnet.rippletest.net', 'testnet.honeycluster.io', 'testnet.xrpl-labs.com'], defaultWsUrl: 'wss://s.altnet.rippletest.net:51233' },
  mainnet: { hosts: ['xrplcluster.com', 's1.ripple.com', 's2.ripple.com'], defaultWsUrl: 'wss://xrplcluster.com' },
};
const CARE_IDS = ['care_a', 'care_b'];
const gate = (id, status) => ({ id, category: 'legal_compliance', title: 'Gate ' + id, status, blocker_for_mainnet: true, evidence: 'evidence for ' + id });
const fakeModules = ({ gates, mainnetOpened = false, careOpened = false, evaluate, careIds } = {}) => {
  const list = gates || [gate('a', 'verified_testnet'), gate('b', 'verified_testnet')];
  const care = careIds || [];
  return {
    readiness: {
      MAINNET_GATES: list,
      ...(careIds ? { CARE_COUNSEL_GATE_IDS: care } : {}),
      // Like the real evaluators: core blockers exclude care ids; care blockers cover only care ids.
      evaluateMainnetReadiness: evaluate || (({ gates: g }) => {
        const blockers = g.filter((x) => !care.includes(x.id) && x.status !== 'verified_testnet').map((x) => x.id);
        return { ready_for_mainnet: blockers.length === 0, blockers };
      }),
      ...(careIds ? { evaluateCareVoucherReadiness: ({ gates: g }) => ({ blockers: care.filter((id) => !g.some((x) => x.id === id && x.status === 'verified_testnet')) }) } : {}),
    },
    compliance: { CLOSED: { acceptDonation: false, mainnet: mainnetOpened, careVouchers: careOpened } },
    config: { NETWORKS },
  };
};
const byId = (report, id) => report.checks.find((c) => c.id === id);

// A mock read-only database that answers exactly from the repo's migration files.
function mockDb({ dropArtifact, plaintext = 0, total = 3, fail: failWith, convalidated = true, noConstraint = false } = {}) {
  const a = pf.parseMigrationArtifacts();
  const tables = a.tables.map((t) => t.name).filter((n) => n !== dropArtifact);
  const columns = a.columns.map((c) => c.name).filter((n) => n !== dropArtifact);
  const indexes = a.indexes.map((i) => i.name).filter((n) => n !== dropArtifact);
  const seen = [];
  const query = async (sql) => {
    seen.push(sql);
    if (failWith) throw Object.assign(new Error('connect ECONNREFUSED postgres://u:' + DB_PASSWORD + '@h/db'), { code: failWith });
    if (/pg_tables/.test(sql)) return { rows: tables.map((name) => ({ name })) };
    if (/information_schema\.columns/.test(sql)) return { rows: columns.map((name) => ({ name })) };
    if (/pg_indexes/.test(sql)) return { rows: indexes.map((name) => ({ name })) };
    if (/pg_constraint/.test(sql)) return { rows: noConstraint ? [] : [{ convalidated }] };
    if (/delivery_shipping_tracking/.test(sql)) return { rows: [{ plaintext, encrypted: total - plaintext, total }] };
    throw new Error('unexpected query');
  };
  return { query, seen };
}

describe('Mainnet preflight: gates (dynamic)', () => {
  it('loads the real MAINNET_GATES from mainnetReadiness.js and blocks while any gate is open', () => {
    const before = { NETWORK: process.env.NETWORK, XRPL_WS_URL: process.env.XRPL_WS_URL };
    const modules = pf.loadRepoModules();
    assert.deepEqual({ NETWORK: process.env.NETWORK, XRPL_WS_URL: process.env.XRPL_WS_URL }, before, 'loading must restore the environment');
    const g = pf.evaluateGates(modules);
    assert.equal(g.total, modules.readiness.MAINNET_GATES.length);
    assert.equal(g.total, 34, 'all 34 gates stay visible (24 core incl. 5 Goods-scope legal gates + 10 care)');
    assert.equal(g.core.total, 24);
    assert.equal(g.care_vouchers.total, 10);
    assert.equal(g.core.blocking, true);
    assert.equal(g.care_vouchers.blocking, false, 'care-voucher gates never block Goods Mainnet unless asked');
    assert.deepEqual(g.blockers.filter((b) => b.scope === 'care_vouchers').map((b) => b.id).sort(), [...modules.readiness.CARE_COUNSEL_GATE_IDS].sort());
    assert.equal(g.passed + g.open, g.total);
    assert.equal(g.ok, g.core.open === 0);
    assert.equal(g.ok, false);
    assert.ok(g.blockers.every((b) => b.id && b.status && b.scope));
    // On this fail-closed source at least the founder sign-off gate is open.
    assert.ok(g.blockers.some((b) => b.id === 'founder_signoff') || g.ok);
  });

  it('loads under a Mainnet-shaped environment without throwing (config.js would refuse it)', () => {
    const saved = { NETWORK: process.env.NETWORK, MAINNET_ENABLED: process.env.MAINNET_ENABLED, XRPL_WS_URL: process.env.XRPL_WS_URL };
    process.env.NETWORK = 'mainnet';
    delete process.env.MAINNET_ENABLED;
    process.env.XRPL_WS_URL = 'wss://xrplcluster.com';
    process.env.XRPL_MAINNET_DEDICATED_WSS_URL = 'not a url at all'; // config.js would throw on Mainnet; loading pins it away
    try {
      assert.ok(pf.loadRepoModules().readiness.MAINNET_GATES.length >= 19);
      assert.equal(process.env.NETWORK, 'mainnet');
      assert.equal(process.env.XRPL_MAINNET_DEDICATED_WSS_URL, 'not a url at all', 'loading must restore the environment');
      assert.equal(process.env.XRPL_WS_URL, 'wss://xrplcluster.com');
    } finally {
      for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
      delete process.env.XRPL_MAINNET_DEDICATED_WSS_URL;
    }
  });

  it('passes when every gate is closed and fails with the open gate listed otherwise', () => {
    assert.equal(pf.evaluateGates(fakeModules()).ok, true);
    const open = pf.evaluateGates(fakeModules({ gates: [gate('a', 'verified_testnet'), gate('legal', 'pending_signoff')] }));
    assert.equal(open.ok, false);
    assert.equal(open.open, 1);
    assert.deepEqual(open.blockers.map((b) => [b.id, b.status]), [['legal', 'pending_signoff']]);
  });

  it('splits Goods Mainnet (core gates) from Care-Voucher Mainnet (counsel gates): care gates never block goods', () => {
    const list = [gate('core1', 'verified_testnet'), gate('core2', 'verified_testnet'), gate('care_a', 'pending_signoff'), gate('care_b', 'pending_signoff')];
    const mods = fakeModules({ gates: list, careIds: CARE_IDS, mainnetOpened: true });
    const goods = pf.evaluateGates(mods, { target: 'mainnet' });
    assert.equal(goods.ok, true, 'goods gifts are not blocked by healthcare counsel');
    assert.deepEqual([goods.total, goods.core.total, goods.core.open, goods.care_vouchers.total, goods.care_vouchers.open], [4, 2, 0, 2, 2]);
    assert.equal(goods.care_vouchers.blocking, false);
    assert.deepEqual(goods.blockers.map((b) => [b.id, b.scope]), [['care_a', 'care_vouchers'], ['care_b', 'care_vouchers']]);
    assert.equal(pf.gateCheck(goods, 'mainnet').status, 'pass');
    const careSkip = pf.careGateCheck(goods, 'mainnet');
    assert.equal(careSkip.status, 'skip');
    assert.equal(careSkip.blocker, false);
    assert.match(careSkip.detail, /Care-Voucher Mainnet only|care vouchers only|block Care-Voucher Mainnet only/);
    // With --care-vouchers the ten counsel gates block too.
    const care = pf.evaluateGates(mods, { target: 'mainnet', careVouchers: true });
    assert.equal(care.ok, true, 'ok still means the core gates');
    assert.equal(care.care_vouchers.blocking, true);
    const careFail = pf.careGateCheck(care, 'mainnet');
    assert.deepEqual([careFail.status, careFail.blocker], ['fail', true]);
    // An open core gate blocks goods whatever the care gates say.
    const coreOpen = pf.evaluateGates(fakeModules({ gates: [gate('core1', 'pending_signoff'), gate('care_a', 'verified_testnet'), gate('care_b', 'verified_testnet')], careIds: CARE_IDS }));
    assert.equal(coreOpen.ok, false);
    assert.equal(pf.careGateCheck(coreOpen, 'mainnet').status, 'pass');
    // Care gates all closed: care check passes. The Testnet target never blocks on either scope.
    assert.equal(pf.evaluateGates(fakeModules({ gates: list, careIds: CARE_IDS }), { target: 'testnet', careVouchers: true }).care_vouchers.blocking, false);
    // Unrecognised gate ids are core gates (fail closed); a care evaluator that throws opens every care gate.
    const unknown = pf.evaluateGates(fakeModules({ gates: [gate('brand_new', 'pending_signoff'), gate('care_a', 'verified_testnet')], careIds: CARE_IDS }));
    assert.deepEqual([unknown.ok, unknown.core.open], [false, 1]);
    const careThrows = fakeModules({ gates: [gate('core1', 'verified_testnet'), gate('care_a', 'verified_testnet')], careIds: CARE_IDS });
    careThrows.readiness.evaluateCareVoucherReadiness = () => { throw new Error('x'); };
    assert.equal(pf.evaluateGates(careThrows, { careVouchers: true }).care_vouchers.open, 1);
  });

  it('reads the scope split from the real mainnetReadiness.js (24 core, 10 care) and keeps both closed doors', () => {
    const modules = pf.loadRepoModules();
    assert.equal(modules.readiness.CORE_MAINNET_GATES.length, 24);
    assert.equal(modules.readiness.CARE_VOUCHER_GATES.length, 10);
    assert.equal(modules.compliance.CLOSED.mainnet, false);
    assert.equal(modules.compliance.CLOSED.careVouchers, false);
    const real = pf.evaluateGates(modules, { careVouchers: true });
    assert.equal(real.core.open, 16); // 11 operations + 5 Goods-scope legal gates (H-1)
    assert.equal(real.care_vouchers.open, 10);
    assert.equal(real.care_vouchers.blocking, true);
  });

  it('checks the care-voucher door: closed by default (not blocking goods), blocking with --care-vouchers, never open while counsel gates are open', () => {
    const openGates = pf.evaluateGates(fakeModules({ gates: [gate('care_a', 'pending_signoff')], careIds: ['care_a'] }));
    const closedGates = pf.evaluateGates(fakeModules({ gates: [gate('care_a', 'verified_testnet')], careIds: ['care_a'] }));
    const door = (mods, gates, target = 'mainnet', opts) => pf.checkCareVoucherDoor(mods, target, gates, opts);
    assert.equal(door(fakeModules(), openGates).status, 'pass');
    assert.equal(door(fakeModules(), openGates, 'mainnet', { careVouchers: true }).status, 'fail');
    assert.equal(door(fakeModules(), openGates, 'testnet', { careVouchers: true }).status, 'pass');
    assert.equal(door(fakeModules({ careOpened: true }), openGates).status, 'fail', 'opened in source while counsel gates are open');
    assert.equal(door(fakeModules({ careOpened: true }), closedGates).status, 'pass');
    assert.equal(door({ compliance: { CLOSED: {} } }, openGates).status, 'fail');
    assert.equal(door(null, openGates).status, 'fail');
  });

  it('picks up extra gates automatically (35 gates, one open) and treats unknown statuses as open', () => {
    const many = Array.from({ length: 35 }, (_, i) => gate('g' + i, 'verified_testnet'));
    assert.equal(pf.evaluateGates(fakeModules({ gates: many })).total, 35);
    many[34] = gate('g34', 'who_knows');
    const g = pf.evaluateGates(fakeModules({ gates: many }));
    assert.equal(g.ok, false);
    assert.equal(g.total, 35);
    assert.equal(g.passed, 34);
  });

  it('fails closed when gates are missing, empty, or the evaluator throws or disagrees', () => {
    assert.equal(pf.evaluateGates(null).ok, false);
    assert.equal(pf.evaluateGates(null).core.ok, false);
    assert.equal(pf.evaluateGates(null).care_vouchers.ok, false);
    assert.equal(pf.evaluateGates({ readiness: { MAINNET_GATES: [] } }).ok, false);
    const throwing = pf.evaluateGates(fakeModules({ evaluate: () => { throw new Error('boom'); } }));
    assert.equal(throwing.ok, false);
    assert.match(throwing.error, /evaluator failed/);
    assert.equal(pf.evaluateGates(fakeModules({ evaluate: () => ({ ready_for_mainnet: false, blockers: ['a'] }) })).ok, false);
    assert.equal(pf.evaluateGates(fakeModules({ evaluate: () => ({ ready_for_mainnet: true, blockers: [] }), gates: [gate('a', 'pending_signoff')] })).ok, false);
  });

  it('keeps gates non-blocking for the Testnet target and compliance Mainnet door blocking for Mainnet', () => {
    const open = fakeModules({ gates: [gate('legal', 'pending_signoff')] });
    assert.equal(pf.evaluateGates(open, { target: 'testnet' }).blocking, false);
    assert.equal(pf.checkCompliance(fakeModules({ mainnetOpened: false }), 'mainnet').status, 'fail');
    assert.equal(pf.checkCompliance(fakeModules({ mainnetOpened: true }), 'mainnet').status, 'pass');
    assert.equal(pf.checkCompliance(fakeModules({ mainnetOpened: false }), 'testnet').status, 'pass');
    assert.equal(pf.checkCompliance(fakeModules({ mainnetOpened: true }), 'testnet').status, 'fail');
    assert.equal(pf.checkCompliance(null, 'mainnet').status, 'fail');
  });
});

describe('Mainnet preflight: environment', () => {
  it('passes a complete Mainnet environment end to end (all gates closed, mock DB clean)', async () => {
    const db = mockDb();
    const report = await pf.runPreflight({ env: goodMainnetEnv(), modules: fakeModules({ mainnetOpened: true }), query: db.query, now: () => new Date('2026-12-12T00:00:00Z') });
    assert.equal(report.ok, true, JSON.stringify(report.checks.filter((c) => c.status === 'fail')));
    assert.equal(report.summary.blocking_failures, 0);
    assert.equal(report.timestamp, '2026-12-12T00:00:00.000Z');
    assert.deepEqual(Object.keys(report).sort(), ['care_vouchers_evaluated', 'checks', 'gates', 'ok', 'summary', 'target', 'timestamp']);
    assert.equal(byId(report, 'xrpl_mainnet_dedicated_rpc').status, 'pass');
    assert.equal(byId(report, 'mainnet_boot_env').status, 'pass');
    assert.equal(byId(report, 'care_voucher_gates').status, 'skip', 'fake modules carry no care gates: listed, not blocking');
    assert.ok(db.seen.every((q) => /^SELECT /.test(q)), 'database access must be SELECT only');
  });

  it('fails every missing required Mainnet variable with a name-only message', async () => {
    const report = await pf.runPreflight({ env: {}, modules: fakeModules({ mainnetOpened: true }), offline: true });
    assert.equal(report.ok, false);
    for (const id of ['network_alignment', 'database_url', 'api_cors_origins', 'application_data_key', 'xrpl_mainnet_dedicated_rpc', 'mainnet_boot_env', 'api_tokens_json', 'vendor_oracle_registry_json', 'vendor_pod_trusted_receivers_json', 'turnstile_secret_key', 'carrier_webhook_secret']) {
      assert.equal(byId(report, id).status, 'fail', id);
    }
    assert.equal(byId(report, 'tracking_encryption_key'), undefined, 'no separate TRACKING_* key is required');
    assert.equal(byId(report, 'tracking_blind_index_key'), undefined);
    assert.equal(byId(report, 'keys_distinct'), undefined);
  });

  it('requires NETWORK=mainnet and MAINNET_ENABLED=true for the Mainnet target and forbids both on Testnet', () => {
    assert.equal(pf.checkNetworkAlignment({}, 'mainnet').status, 'fail');
    assert.equal(pf.checkNetworkAlignment({ NETWORK: 'testnet' }, 'mainnet').status, 'fail');
    assert.equal(pf.checkNetworkAlignment({ NETWORK: 'mainnet' }, 'mainnet').status, 'fail');
    assert.equal(pf.checkNetworkAlignment({ NETWORK: 'main', MAINNET_ENABLED: 'true' }, 'mainnet').status, 'fail');
    assert.equal(pf.checkNetworkAlignment({ NETWORK: 'mainnet', MAINNET_ENABLED: 'true' }, 'mainnet').status, 'pass');
    assert.equal(pf.checkNetworkAlignment({}, 'testnet').status, 'pass');
    assert.equal(pf.checkNetworkAlignment({ NETWORK: 'mainnet', MAINNET_ENABLED: 'true' }, 'testnet').status, 'fail');
    assert.equal(pf.checkNetworkAlignment({ NETWORK: 'testnet', MAINNET_ENABLED: 'true' }, 'testnet').status, 'fail');
  });

  it('rejects wildcard, http, localhost, path, and duplicate CORS origins on Mainnet', () => {
    const status = (v, t = 'mainnet') => pf.checkOrigins({ API_CORS_ORIGINS: v }, t)[0].status;
    assert.equal(status('["https://verichar.net"]'), 'pass');
    assert.equal(status('["*"]'), 'fail');
    assert.equal(status('["https://*.verichar.net"]'), 'fail');
    assert.equal(status('["http://verichar.net"]'), 'fail');
    assert.equal(status('["http://localhost:3000"]'), 'fail');
    assert.equal(status('["https://localhost"]'), 'fail');
    assert.equal(status('["https://verichar.net/"]'), 'fail');
    assert.equal(status('["https://verichar.net","https://verichar.net"]'), 'fail');
    assert.equal(status('[]'), 'fail');
    assert.equal(status('not json'), 'fail');
    assert.equal(status('https://verichar.net,https://x.example'), 'fail', 'config.js needs a JSON array');
    assert.equal(status('["http://localhost:3000"]', 'testnet'), 'pass');
    assert.equal(status('["http://example.com"]', 'testnet'), 'fail');
  });

  it('holds an ALLOWED_ORIGINS alias to the same rules when set', () => {
    const base = { API_CORS_ORIGINS: '["https://verichar.net"]' };
    assert.equal(pf.checkOrigins(base, 'mainnet').length, 1);
    const bad = pf.checkOrigins({ ...base, ALLOWED_ORIGINS: '*' }, 'mainnet');
    assert.equal(bad[1].status, 'fail');
    assert.equal(pf.checkOrigins({ ...base, ALLOWED_ORIGINS: 'https://verichar.net, https://www.verichar.net' }, 'mainnet')[1].status, 'pass');
  });

  it('validates DATABASE_URL and TLS', () => {
    const run = (env, t = 'mainnet') => pf.checkDatabaseUrl(env, t);
    assert.equal(run({})[0].status, 'fail');
    assert.equal(run({ DATABASE_URL: 'mysql://h/db' })[0].status, 'fail');
    assert.equal(run({ DATABASE_URL: 'postgres://localhost/db' })[0].status, 'fail');
    assert.equal(run({ DATABASE_URL: 'postgres://u:p@db.example/db?sslmode=disable' })[0].status, 'fail');
    assert.equal(run({ DATABASE_URL: 'postgresql://u:p@db.example/db' })[0].status, 'pass');
    assert.equal(run({ DATABASE_URL: 'postgres://u:p@db.example/db', DATABASE_SSL: 'false' })[1].status, 'fail');
    for (const off of ['false', '0', 'off', 'no', 'disable', 'disabled', 'OFF', ' False ']) {
      assert.equal(run({ DATABASE_URL: 'postgres://u:p@db.example/db', DATABASE_SSL: off })[1].status, 'fail', off);
    }
    assert.equal(run({ DATABASE_URL: 'postgres://u:p@db.example/db', DATABASE_SSL: 'true' })[1].status, 'pass');
    assert.equal(run({ DATABASE_URL: 'postgres://localhost/db', DATABASE_SSL: 'false' }, 'testnet').map((c) => c.status).join(), 'pass,pass');
  });

  it('validates APPLICATION_DATA_KEY only: 64 hex, not low-entropy; tracking keys are HKDF subkeys (no TRACKING_* variables)', () => {
    const st = (v, id = 'application_data_key') => pf.checkKeys({ APPLICATION_DATA_KEY: v }).find((c) => c.id === id).status;
    assert.equal(st(KEY_A), 'pass');
    assert.equal(st(KEY_A.toUpperCase()), 'pass');
    assert.equal(st(KEY_A, 'tracking_keys_hkdf'), 'pass', 'two distinct 32-byte HKDF subkeys derive from it');
    assert.equal(st(undefined), 'fail');
    assert.equal(st(undefined, 'tracking_keys_hkdf'), 'skip');
    assert.equal(st(''), 'fail');
    assert.equal(st(KEY_A.slice(0, 62)), 'fail');
    assert.equal(st(KEY_A + 'aa'), 'fail');
    assert.equal(st('g'.repeat(64)), 'fail');
    const lowEntropy = [
      '0'.repeat(64), 'f'.repeat(64), 'ab'.repeat(32), '0123'.repeat(16), '0123456789abcdef'.repeat(4),
      '00010203040506070809'.padEnd(64, '0'), // low distinct bytes
      Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, '0')).join(''), // 00 01 02 ... 1f
      Array.from({ length: 32 }, (_, i) => (255 - i).toString(16).padStart(2, '0')).join(''), // ff fe fd ...
      Array.from({ length: 32 }, (_, i) => ((i * 7) % 256).toString(16).padStart(2, '0')).join(''), // arithmetic step 7
      'deadbeef'.repeat(8),
    ];
    for (const weak of lowEntropy) {
      const c = pf.checkKeys({ APPLICATION_DATA_KEY: weak }).find((x) => x.id === 'application_data_key');
      assert.equal(c.status, 'fail', weak.slice(0, 12));
      assert.match(c.detail, /low-entropy|64 hexadecimal|not set/);
      assert.ok(!c.detail.includes(weak), 'never echoes the key');
    }
    // TRACKING_* are neither required nor validated; stale ones are only flagged (non-blocking), names only.
    const stale = pf.checkKeys({ APPLICATION_DATA_KEY: KEY_A, TRACKING_ENCRYPTION_KEY: 'sentinel-should-not-print', TRACKING_BLIND_INDEX_KEY: 'x' });
    const note = stale.find((c) => c.id === 'tracking_key_env_unused');
    assert.equal(note.status, 'skip');
    assert.equal(note.blocker, false);
    assert.match(note.detail, /TRACKING_ENCRYPTION_KEY, TRACKING_BLIND_INDEX_KEY/);
    assert.ok(!JSON.stringify(stale).includes('sentinel-should-not-print'));
    assert.equal(pf.checkKeys({ APPLICATION_DATA_KEY: KEY_A }).find((c) => c.id === 'tracking_key_env_unused'), undefined);
    assert.ok(pf.checkKeys({ APPLICATION_DATA_KEY: KEY_A }).every((c) => c.status !== 'fail'));
  });

  it('fails CARE_VOUCHERS_TESTNET=enabled on Mainnet but allows it closed', () => {
    const cv = (v, t = 'mainnet') => pf.checkOracleAndSecrets({ ...goodMainnetEnv(), CARE_VOUCHERS_TESTNET: v }, t).find((c) => c.id === 'care_vouchers_testnet').status;
    assert.equal(cv('enabled'), 'fail');
    assert.equal(cv(' Enabled '), 'fail');
    assert.equal(cv(undefined), 'pass');
    assert.equal(cv('disabled'), 'pass');
    assert.equal(cv('enabled', 'testnet'), 'pass');
  });

  it('enforces zero custody: no signing seed, no dev providers, no disabled account security on Mainnet', () => {
    const run = (extra, t = 'mainnet') => pf.checkOracleAndSecrets({ ...goodMainnetEnv(), ...extra }, t);
    const st = (list, id) => list.find((c) => c.id === id).status;
    assert.equal(st(run({}), 'zero_custody_no_seeds'), 'pass');
    const seeded = run({ VENDOR_SEED: 'sEdSEEDSENTINELxxxxxxxxxxxxxxxxx' });
    assert.equal(st(seeded, 'zero_custody_no_seeds'), 'fail');
    assert.ok(!JSON.stringify(seeded).includes('SEEDSENTINEL'));
    assert.equal(st(run({ EMAIL_PROVIDER: 'log' }), 'delivery_providers'), 'fail');
    assert.equal(st(run({ SMS_PROVIDER: 'twilio' }), 'delivery_providers'), 'fail');
    assert.equal(st(run({ SMS_PROVIDER: 'disabled' }), 'delivery_providers'), 'pass');
    assert.equal(st(run({ ACCOUNT_SECURITY_ENFORCED: 'false' }), 'account_security_enforced'), 'fail');
    assert.equal(st(run({ RATE_LIMIT_DISABLED: 'true' }), 'account_security_enforced'), 'fail');
    assert.equal(st(run({ RATE_LIMIT_DISABLED: 'true' }, 'testnet'), 'account_security_enforced'), 'skip');
  });

  it('validates oracle JSON config and controlled addresses', () => {
    const st = (extra, id) => pf.checkOracleAndSecrets({ ...goodMainnetEnv(), ...extra }, 'mainnet').find((c) => c.id === id).status;
    assert.equal(st({ VENDOR_ORACLE_REGISTRY_JSON: '[]' }, 'vendor_oracle_registry_json'), 'fail');
    assert.equal(st({ VENDOR_ORACLE_REGISTRY_JSON: '{' }, 'vendor_oracle_registry_json'), 'fail');
    assert.equal(st({ VENDOR_POD_TRUSTED_RECEIVERS_JSON: '{"a":1}' }, 'vendor_pod_trusted_receivers_json'), 'fail');
    assert.equal(st({ VERICHAR_CONTROLLED_ADDRESSES_JSON: '["rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"]' }, 'verichar_controlled_addresses'), 'pass');
    assert.equal(st({ VERICHAR_CONTROLLED_ADDRESSES_JSON: '["nope"]' }, 'verichar_controlled_addresses'), 'fail');
    assert.equal(st({ TURNSTILE_SECRET_KEY: 'short' }, 'turnstile_secret_key'), 'fail');
    assert.equal(st({ CARRIER_WEBHOOK_SECRET: 'x'.repeat(31) }, 'carrier_webhook_secret'), 'fail');
  });
});

describe('Mainnet preflight: XRPL WebSocket URL sanity', () => {
  const url = (u, target, extra = {}) => pf.checkXrplUrl({ XRPL_WS_URL: u, ...extra }, target, fakeModules());

  it('accepts wss Mainnet hosts for the Mainnet target', () => {
    for (const u of ['wss://xrplcluster.com', 'wss://s1.ripple.com', 'wss://s2.ripple.com:51233']) assert.equal(url(u, 'mainnet').status, 'pass', u);
  });

  it('rejects Testnet, Devnet, and Altnet URLs for the Mainnet target', () => {
    for (const u of ['wss://s.altnet.rippletest.net:51233', 'wss://s.devnet.rippletest.net:51233', 'wss://testnet.xrpl-labs.com', 'wss://amm.devnet.rippletest.net:51233', 'wss://xrpl.testnet.example.com']) {
      const c = url(u, 'mainnet');
      assert.equal(c.status, 'fail', u);
      assert.match(c.detail, /testnet host/);
    }
  });

  it('rejects insecure schemes, credentials, garbage, and non-allowlisted hosts', () => {
    for (const u of ['ws://xrplcluster.com', 'https://xrplcluster.com', 'http://s1.ripple.com', 'not a url']) assert.equal(url(u, 'mainnet').status, 'fail', u);
    assert.equal(url('wss://user:pw@xrplcluster.com', 'mainnet').status, 'fail');
    assert.equal(url('wss://evil.example.com', 'mainnet').status, 'fail');
    assert.equal(url('wss://xrpl.ws', 'mainnet').status, 'fail', 'known Mainnet host but not on the backend allowlist');
    assert.equal(url('ws://s.altnet.rippletest.net:51233', 'testnet').status, 'fail');
  });

  it('accepts Testnet hosts for the Testnet target and rejects Mainnet hosts there', () => {
    assert.equal(url('wss://s.altnet.rippletest.net:51233', 'testnet').status, 'pass');
    assert.equal(url('wss://testnet.xrpl-labs.com', 'testnet').status, 'pass');
    for (const u of ['wss://xrplcluster.com', 'wss://s1.ripple.com', 'wss://s2.ripple.com', 'wss://xrpl.ws']) {
      const c = url(u, 'testnet');
      assert.equal(c.status, 'fail', u);
      assert.match(c.detail, /mainnet host/);
    }
  });

  it('accepts the dedicated Mainnet host alongside the public allowlist, and defaults to it when XRPL_WS_URL is unset', () => {
    const ded = { XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED_URL };
    const same = pf.checkXrplUrl({ ...ded, XRPL_WS_URL: 'wss://mainnet-rpc.example-provider.com/other' }, 'mainnet', fakeModules());
    assert.equal(same.status, 'pass');
    const dflt = pf.checkXrplUrl(ded, 'mainnet', fakeModules());
    assert.equal(dflt.status, 'pass');
    assert.match(dflt.detail, /XRPL_MAINNET_DEDICATED_WSS_URL/);
    assert.ok(!dflt.detail.includes(DEDICATED_TOKEN), 'the token in the URL path is never printed');
    assert.equal(url('wss://xrplcluster.com', 'mainnet', ded).status, 'pass', 'public allowlist still works');
    assert.equal(url('wss://evil.example.com', 'mainnet', ded).status, 'fail');
    // Never on Testnet: a dedicated host is not a Testnet host, and the variable is ignored for that target.
    assert.equal(url('wss://mainnet-rpc.example-provider.com', 'testnet', ded).status, 'fail');
    assert.equal(pf.checkXrplUrl(ded, 'testnet', fakeModules()).status, 'pass', 'Testnet default is untouched');
    assert.match(pf.checkXrplUrl(ded, 'testnet', fakeModules()).detail, /s\.altnet\.rippletest\.net/);
  });

  it('falls back to the target default URL when XRPL_WS_URL is unset', () => {
    assert.equal(pf.checkXrplUrl({}, 'mainnet', fakeModules()).status, 'pass');
    assert.equal(pf.checkXrplUrl({}, 'testnet', fakeModules()).status, 'pass');
  });
});

describe('Mainnet preflight: dedicated Mainnet XRPL RPC', () => {
  const rpc = (v, extra = {}, target = 'mainnet') => pf.checkDedicatedRpc({ XRPL_MAINNET_DEDICATED_WSS_URL: v, ...extra }, target, fakeModules());

  it('requires a dedicated endpoint on the Mainnet target (fail closed when unset)', () => {
    const unset = pf.checkDedicatedRpc({}, 'mainnet', fakeModules());
    assert.deepEqual([unset.status, unset.blocker], ['fail', true]);
    assert.match(unset.detail, /not set/);
    assert.equal(pf.checkDedicatedRpc({ XRPL_MAINNET_DEDICATED_WSS_URL: '   ' }, 'mainnet', fakeModules()).status, 'fail');
  });

  it('accepts a valid dedicated wss endpoint without printing its path or token', () => {
    const ok = rpc(DEDICATED_URL);
    assert.equal(ok.status, 'pass');
    assert.match(ok.detail, /mainnet-rpc\.example-provider\.com/);
    assert.ok(!ok.detail.includes(DEDICATED_TOKEN));
    assert.equal(rpc('wss://rpc-1.example-provider.io:8443').status, 'pass');
    assert.equal(rpc('wss://[2606:4700:4700::1111]:443/').status, 'pass', 'public IPv6 literal');
    assert.equal(rpc('wss://8.8.8.8').status, 'pass', 'public IPv4 literal');
  });

  it('rejects ws:, http(s):, credentials, localhost, private / loopback / link-local / unspecified IPs, internal names, and Testnet hosts', () => {
    const bad = [
      'ws://rpc.example.com', 'http://rpc.example.com', 'https://rpc.example.com', 'rpc.example.com', 'not a url', 'wss://',
      'wss://user:pw@rpc.example.com', 'wss://user@rpc.example.com',
      'wss://localhost', 'wss://LOCALHOST:6006', 'wss://foo.localhost', 'wss://127.0.0.1', 'wss://127.255.0.9:443', 'wss://0.0.0.0', 'wss://[::1]', 'wss://[::]',
      'wss://10.0.0.5', 'wss://172.16.0.1', 'wss://172.31.255.255', 'wss://192.168.1.1', 'wss://169.254.169.254', 'wss://100.64.0.1', 'wss://224.0.0.1',
      'wss://[fc00::1]', 'wss://[fd12:3456::1]', 'wss://[fe80::1]', 'wss://[::ffff:127.0.0.1]', 'wss://[::ffff:10.0.0.1]', 'wss://[ff02::1]',
      'wss://node.local', 'wss://rpc.internal', 'wss://xrpl.corp', 'wss://xrpl-node', 'wss://2130706433',
      'wss://s.altnet.rippletest.net:51233', 'wss://s.devnet.rippletest.net', 'wss://testnet.xrpl-labs.com', 'wss://amm.devnet.rippletest.net:51233', 'wss://rpc.testnet.example.com', 'wss://altnet.example.com',
    ];
    for (const v of bad) {
      const c = rpc(v);
      assert.deepEqual([c.status, c.blocker], ['fail', true], v);
      assert.ok(!c.detail.includes('pw@'), v);
    }
    for (const edge of ['wss://172.15.0.1', 'wss://172.32.0.1', 'wss://11.0.0.1']) assert.equal(rpc(edge).status, 'pass', edge + ' is public');
  });

  it('requires XRPL_WS_URL, when set, to use the dedicated host', () => {
    assert.equal(rpc(DEDICATED_URL, { XRPL_WS_URL: 'wss://mainnet-rpc.example-provider.com' }).status, 'pass');
    const other = rpc(DEDICATED_URL, { XRPL_WS_URL: 'wss://xrplcluster.com' });
    assert.deepEqual([other.status, other.blocker], ['fail', true]);
    assert.match(other.detail, /does not use the dedicated endpoint/);
    assert.equal(rpc(DEDICATED_URL, { XRPL_WS_URL: 'wss://s.altnet.rippletest.net:51233' }).status, 'fail');
  });

  it('is ignored (skip, never blocking) on the Testnet target and never loosens Testnet', () => {
    for (const v of [undefined, DEDICATED_URL, 'ws://garbage']) {
      const c = rpc(v, {}, 'testnet');
      assert.deepEqual([c.status, c.blocker], ['skip', false]);
    }
  });
});

describe('Mainnet preflight: database (injected read-only query)', () => {
  const find = (checks, id) => checks.find((c) => c.id === id);

  it('derives schema artifacts from the real migrations (015 tracking table, 016 unique index, no dropped tables)', () => {
    const a = pf.parseMigrationArtifacts();
    assert.ok(a.files.length >= 18);
    assert.ok(a.files.some((f) => f.startsWith('018_dv_tracking_encryption')), 'checks the Wave 4 tracking-encryption migration');
    for (const col of ['tracking_ciphertext', 'tracking_nonce', 'tracking_auth_tag', 'tracking_blind_index', 'tracking_last4']) {
      assert.ok(a.columns.some((c) => c.name === 'delivery_shipping_tracking.' + col && c.file.startsWith('018')), col);
    }
    assert.ok(a.indexes.some((i) => i.name === 'delivery_shipping_tracking_carrier_blind_uidx' && i.file.startsWith('018')));
    assert.equal(a.latest, a.files[a.files.length - 1]);
    assert.ok(a.tables.some((t) => t.name === 'delivery_shipping_tracking' && t.file.startsWith('015')));
    assert.ok(a.indexes.some((i) => i.name === 'delivery_shipping_tracking_carrier_tracking_uidx' && i.file.startsWith('016')));
    assert.ok(a.columns.some((c) => c.name === 'charity_need_escrows.create_ledger_index'));
    assert.ok(!a.tables.some((t) => t.name === 'release_conditions'), 'dropped by 009');
  });

  it('passes when all migrations are applied and there are zero plaintext tracking rows', async () => {
    const checks = await pf.checkDatabase({ query: mockDb().query });
    assert.equal(find(checks, 'db_migrations_applied').status, 'pass');
    assert.equal(find(checks, 'db_tracking_plaintext').status, 'pass');
    assert.match(find(checks, 'db_tracking_plaintext').detail, /0 plaintext rows of 3 total \(3 sealed/);
    assert.equal(find(checks, 'db_tracking_no_plaintext_constraint').status, 'pass');
  });

  it('queries the Wave 4 schema: ANY non-NULL tracking_number is plaintext; sealed rows have a blind index (read-only SELECTs)', async () => {
    const db = mockDb();
    await pf.checkDatabase({ query: db.query });
    const trackingSql = db.seen.find((q) => /FROM delivery_shipping_tracking/.test(q));
    assert.match(trackingSql, /tracking_number IS NOT NULL/);
    assert.match(trackingSql, /tracking_blind_index IS NOT NULL/);
    assert.doesNotMatch(trackingSql, /~ '/, 'no legacy carrier-number regex');
    assert.ok(db.seen.some((q) => /pg_constraint/.test(q) && q.includes(pf.NO_PLAINTEXT_CONSTRAINT)));
    assert.ok(db.seen.every((q) => /^SELECT /.test(q)));
  });

  it('fails when the zero-plaintext constraint is missing or still NOT VALID (migration 018)', async () => {
    const missing = find(await pf.checkDatabase({ query: mockDb({ noConstraint: true }).query }), 'db_tracking_no_plaintext_constraint');
    assert.equal(missing.status, 'fail');
    assert.match(missing.detail, /migration 018/);
    const notValid = find(await pf.checkDatabase({ query: mockDb({ convalidated: false }).query }), 'db_tracking_no_plaintext_constraint');
    assert.equal(notValid.status, 'fail');
    assert.match(notValid.detail, /NOT VALID/);
  });

  it('fails when a migration artifact is missing and names the latest migration', async () => {
    const checks = await pf.checkDatabase({ query: mockDb({ dropArtifact: 'delivery_shipping_tracking.tracking_ciphertext' }).query });
    const m = find(checks, 'db_migrations_applied');
    assert.equal(m.status, 'fail');
    assert.match(m.detail, /tracking_ciphertext/);
    const latest = find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'account_security.contact_hash' }).query }), 'db_migrations_applied');
    assert.equal(latest.status, 'fail');
    assert.match(latest.detail, /contact_hash/);
    // Mobile Companion M3 (020), M4 (021) and M5 (022) are still checked; M6's 023 is too; passkeys' 024 is now the latest migration.
    const push = find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'mobile_push_deliveries' }).query }), 'db_migrations_applied');
    assert.equal(push.status, 'fail');
    assert.match(push.detail, /mobile_push_deliveries/);
    assert.doesNotMatch(push.detail, /including latest/);
    const codes = find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'account_contact_codes' }).query }), 'db_migrations_applied');
    assert.equal(codes.status, 'fail');
    assert.match(codes.detail, /account_contact_codes/);
    assert.doesNotMatch(codes.detail, /including latest/);
    const wallet = find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'account_wallet_challenges' }).query }), 'db_migrations_applied');
    assert.equal(wallet.status, 'fail');
    assert.match(wallet.detail, /account_wallet_challenges/);
    assert.doesNotMatch(wallet.detail, /including latest/);
    const usd = find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'charity_needs.amount_usd_cents' }).query }), 'db_migrations_applied');
    assert.equal(usd.status, 'fail');
    assert.match(usd.detail, /amount_usd_cents/);
    assert.doesNotMatch(usd.detail, /including latest/);
    // Passkey step-up (024, server-side WebAuthn) and 026 (registry_sync_runs.record_counts) are still checked; 027
    // (vault hardening CHECK constraints) is now the latest migration and creates no table, column or index artifact
    // (025 is reserved for shelved ML-DSA).
    for (const artifact of ['account_webauthn_credentials', 'account_webauthn_challenges', 'account_webauthn_challenges_expiry_idx']) {
      const wa = find(await pf.checkDatabase({ query: mockDb({ dropArtifact: artifact }).query }), 'db_migrations_applied');
      assert.equal(wa.status, 'fail', artifact);
      assert.doesNotMatch(wa.detail, /including latest/);
    }
    const rc = find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'registry_sync_runs.record_counts' }).query }), 'db_migrations_applied');
    assert.equal(rc.status, 'fail');
    assert.match(rc.detail, /record_counts/);
    assert.doesNotMatch(rc.detail, /including latest/);
    const all = find(await pf.checkDatabase({ query: mockDb().query }), 'db_migrations_applied');
    assert.equal(all.status, 'pass');
    assert.match(all.detail, /latest is 029_rollover_supersede_and_evidence_uniqueness\.sql/);
    assert.equal(find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'account_wallet_challenges_expiry_idx' }).query }), 'db_migrations_applied').status, 'fail');
    assert.equal(find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'account_security.deleted_at' }).query }), 'db_migrations_applied').status, 'fail');
    assert.equal(find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'carrier_webhook_replays' }).query }), 'db_migrations_applied').status, 'fail');
    assert.equal(find(await pf.checkDatabase({ query: mockDb({ dropArtifact: 'vendor_profiles' }).query }), 'db_migrations_applied').status, 'fail');
  });

  it('fails when any plaintext tracking row exists', async () => {
    const checks = await pf.checkDatabase({ query: mockDb({ plaintext: 2, total: 5 }).query });
    const t = find(checks, 'db_tracking_plaintext');
    assert.equal(t.status, 'fail');
    assert.match(t.detail, /2 of 5/);
    assert.match(t.detail, /plaintext tracking_number/);
  });

  it('fails closed on a database error without leaking the connection string', async () => {
    const checks = await pf.checkDatabase({ query: mockDb({ fail: 'ECONNREFUSED' }).query });
    assert.equal(checks[0].status, 'fail');
    assert.ok(!JSON.stringify(checks).includes(DB_PASSWORD));
    assert.match(checks[0].detail, /ECONNREFUSED/);
    const unreadable = await pf.checkDatabase({ query: async (sql) => { if (/delivery_shipping_tracking/.test(sql)) throw Object.assign(new Error('x'), { code: '42P01' }); return mockDb().query(sql); } });
    assert.equal(find(unreadable, 'db_tracking_plaintext').status, 'fail');
  });

  it('fails closed when the connection cannot be opened and skips when offline or DATABASE_URL is unset', async () => {
    const env = goodMainnetEnv();
    const refused = await pf.runDatabaseChecks({ env, openClient: async () => { throw Object.assign(new Error('refused ' + DB_PASSWORD), { code: 'ECONNREFUSED' }); } });
    assert.equal(refused[0].status, 'fail');
    assert.ok(!JSON.stringify(refused).includes(DB_PASSWORD));
    let opened = false;
    const offline = await pf.runDatabaseChecks({ env, offline: true, openClient: async () => { opened = true; } });
    assert.equal(offline[0].status, 'skip');
    assert.equal(opened, false);
    const unset = await pf.runDatabaseChecks({ env: {}, openClient: async () => { opened = true; } });
    assert.equal(unset[0].status, 'skip');
    assert.match(unset[0].detail, /DATABASE_URL/);
    assert.equal(opened, false);
  });

  it('closes the opened client and runs through the injected client', async () => {
    let closed = false;
    const db = mockDb();
    const checks = await pf.runDatabaseChecks({ env: goodMainnetEnv(), openClient: async () => ({ query: db.query, close: async () => { closed = true; } }) });
    assert.ok(checks.every((c) => c.status === 'pass'));
    assert.equal(closed, true);
  });

  it('checks a custom migrations directory (missing artifact in the latest file)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'preflight-mig-'));
    try {
      fs.writeFileSync(path.join(dir, '001_a.sql'), '-- CREATE TABLE IF NOT EXISTS commented_out (id int);\nCREATE TABLE IF NOT EXISTS alpha (id int);\nCREATE UNIQUE INDEX IF NOT EXISTS alpha_idx ON alpha (id);\n');
      fs.writeFileSync(path.join(dir, '002_b.sql'), 'ALTER TABLE alpha ADD COLUMN IF NOT EXISTS beta int, ADD COLUMN IF NOT EXISTS gamma int;\nDROP INDEX IF EXISTS alpha_idx;\nCREATE TABLE IF NOT EXISTS temp_t (id int);\nDROP TABLE IF EXISTS temp_t;\n');
      const a = pf.parseMigrationArtifacts(dir);
      assert.deepEqual(a.tables.map((t) => t.name), ['alpha']);
      assert.deepEqual(a.columns.map((c) => c.name).sort(), ['alpha.beta', 'alpha.gamma']);
      assert.deepEqual(a.indexes, []);
      const query = async (sql) => {
        if (/pg_tables/.test(sql)) return { rows: [{ name: 'alpha' }] };
        if (/information_schema/.test(sql)) return { rows: [{ name: 'alpha.beta' }] };
        if (/pg_indexes/.test(sql)) return { rows: [] };
        return { rows: [{ plaintext: 0, encrypted: 0, total: 0 }] };
      };
      const checks = await pf.checkDatabase({ query, migrationsDirectory: dir });
      assert.equal(checks[0].status, 'fail');
      assert.match(checks[0].detail, /alpha\.gamma/);
      assert.match(checks[0].detail, /including latest 002_b\.sql/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Mainnet preflight: report and output', () => {
  it('fails the whole report when any single blocking check fails, and the Testnet target ignores open gates', async () => {
    const openGate = fakeModules({ mainnetOpened: true, gates: [gate('legal', 'pending_signoff')] });
    const mainnet = await pf.runPreflight({ env: goodMainnetEnv(), modules: openGate, query: mockDb().query });
    assert.equal(mainnet.ok, false);
    assert.equal(mainnet.gates.open, 1);
    assert.equal(mainnet.gates.core.open, 1);
    assert.equal(mainnet.gates.blockers[0].id, 'legal');
    assert.equal(byId(mainnet, 'mainnet_gates').blocker, true);
    const testnet = await pf.runPreflight({ target: 'testnet', env: goodTestnetEnv(), modules: fakeModules({ mainnetOpened: false, gates: [gate('legal', 'pending_signoff')] }), query: mockDb().query });
    assert.equal(testnet.ok, true, JSON.stringify(testnet.checks.filter((c) => c.status === 'fail')));
    assert.equal(byId(testnet, 'mainnet_gates').blocker, false);
    assert.equal(testnet.gates.blocking, false);
  });

  it('--care-vouchers makes the care counsel gates and the care door blocking; without it Goods Mainnet ignores them', async () => {
    const list = [gate('core1', 'verified_testnet'), gate('care_a', 'pending_signoff')];
    const mods = fakeModules({ gates: list, careIds: ['care_a'], mainnetOpened: true });
    const goods = await pf.runPreflight({ env: goodMainnetEnv(), modules: mods, query: mockDb().query });
    assert.equal(goods.ok, true, JSON.stringify(goods.checks.filter((c) => c.status === 'fail')));
    assert.equal(goods.care_vouchers_evaluated, false);
    assert.equal(byId(goods, 'care_voucher_gates').status, 'skip');
    assert.equal(byId(goods, 'compliance_care_vouchers_door').status, 'pass');
    const care = await pf.runPreflight({ env: goodMainnetEnv(), modules: mods, query: mockDb().query, careVouchers: true });
    assert.equal(care.ok, false);
    assert.equal(care.care_vouchers_evaluated, true);
    assert.deepEqual(care.checks.filter((c) => c.blocker).map((c) => c.id).sort(), ['care_voucher_gates', 'compliance_care_vouchers_door']);
    assert.equal(care.summary.gates.care_vouchers.blocking, true);
    assert.match(care.summary.verdict, /care-voucher gate\(s\) open/);
  });

  it('fails closed when the repo modules cannot be loaded', async () => {
    const report = await pf.runPreflight({ env: goodMainnetEnv(), loadModules: () => { throw new Error('cannot load'); }, offline: true });
    assert.equal(report.ok, false);
    assert.match(report.gates.error, /failed to load/);
  });

  it('never leaks a secret value in JSON or text output', async () => {
    const env = { ...goodMainnetEnv(), VENDOR_SEED: 'sEdVENDORSEEDSENTINEL', ALLOWED_ORIGINS: '*' };
    const report = await pf.runPreflight({ env, modules: fakeModules({ mainnetOpened: true }), query: mockDb({ fail: 'ECONNREFUSED' }).query });
    const blob = JSON.stringify(report) + pf.renderText(report);
    for (const secret of [...Object.values(SECRETS), DB_PASSWORD, 'VENDORSEEDSENTINEL', 'db.internal.example', '0a'.repeat(32)]) {
      assert.ok(!blob.includes(secret), 'leaked: ' + secret.slice(0, 6));
    }
    assert.ok(!blob.includes(DEDICATED_TOKEN), 'dedicated RPC token never printed');
    assert.match(blob, /APPLICATION_DATA_KEY/);
  });

  it('renders [PASS] / [FAIL] / [SKIP] lines, gate counts, and a verdict', async () => {
    const report = await pf.runPreflight({ env: {}, modules: fakeModules({ gates: [gate('legal', 'pending_signoff')] }), offline: true });
    const text = pf.renderText(report);
    assert.match(text, /\[FAIL\] /);
    assert.match(text, /\[SKIP\] /);
    assert.match(text, /\[PASS\] /);
    assert.match(text, /Gates: 0 of 1 closed, 1 open/);
    assert.match(text, /Goods Mainnet \(core\): 0 of 1 closed, 1 open \(blocking\)/);
    assert.match(text, /Care-Voucher Mainnet \(Phase 2 counsel\): 0 of 0 closed, 0 open \(not blocking/);
    assert.match(text, /OPEN \[goods\] legal \[pending_signoff\]/);
    assert.match(text, /VERDICT: NOT READY/);
  });

  it('parses CLI arguments and rejects unknown ones', () => {
    assert.deepEqual(pf.parseArgs([]), { json: false, target: 'mainnet', offline: false, careVouchers: false, help: false, errors: [] });
    assert.equal(pf.parseArgs(['--care-vouchers']).careVouchers, true);
    assert.equal(pf.parseArgs(['--json', '--offline']).offline, true);
    assert.equal(pf.parseArgs(['--skip-db']).offline, true);
    assert.equal(pf.parseArgs(['--target=testnet']).target, 'testnet');
    assert.equal(pf.parseArgs(['--target', 'testnet']).target, 'testnet');
    assert.equal(pf.parseArgs(['--target=devnet']).errors.length, 1);
    assert.equal(pf.parseArgs(['--send']).errors.length, 1);
  });
});

describe('Mainnet preflight: CLI', () => {
  const cli = (args, env = {}) => spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: path.join(__dirname, '..'), encoding: 'utf8', timeout: 30000,
    env: { PATH: process.env.PATH, ...env },
  });

  it('--json prints a parseable report and exits 1 while gates are open', () => {
    const r = cli(['--json', '--offline'], { ...SECRETS, DATABASE_URL: 'postgres://u:' + DB_PASSWORD + '@h.example/db' });
    assert.equal(r.status, 1, r.stderr);
    const report = JSON.parse(r.stdout);
    assert.equal(report.ok, false);
    assert.equal(report.target, 'mainnet');
    assert.equal(report.gates.total, 34);
    assert.equal(report.gates.core.total, 24);
    assert.equal(report.gates.care_vouchers.total, 10);
    assert.ok(report.gates.core.open >= 1);
    assert.equal(report.gates.care_vouchers.blocking, false);
    assert.equal(byId(report, 'application_data_key').status, 'pass');
    assert.equal(byId(report, 'tracking_keys_hkdf').status, 'pass');
    assert.equal(byId(report, 'tracking_encryption_key'), undefined);
    assert.equal(byId(report, 'xrpl_mainnet_dedicated_rpc').status, 'fail');
    assert.equal(byId(report, 'compliance_care_vouchers_door').status, 'pass');
    assert.equal(report.summary.checks.total, report.checks.length);
    assert.ok(Array.isArray(report.checks) && report.timestamp);
    for (const secret of [...Object.values(SECRETS), DB_PASSWORD]) assert.ok(!r.stdout.includes(secret));
  });

  it('prints a human-readable checklist and exits 1', () => {
    const r = cli(['--offline']);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /VeriChar Mainnet preflight \(target: mainnet\)/);
    assert.match(r.stdout, /\[FAIL\]/);
    assert.match(r.stdout, /Gates: \d+ of \d+ closed, \d+ open/);
    assert.match(r.stdout, /VERDICT: NOT READY/);
  });

  it('--care-vouchers exits 1 and marks the care gates blocking; the dedicated RPC is read from the environment', () => {
    const r = cli(['--json', '--offline', '--care-vouchers'], { ...SECRETS, XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED_URL });
    assert.equal(r.status, 1, r.stderr);
    const report = JSON.parse(r.stdout);
    assert.equal(report.gates.care_vouchers.blocking, true);
    assert.equal(byId(report, 'care_voucher_gates').status, 'fail');
    assert.equal(byId(report, 'compliance_care_vouchers_door').status, 'fail');
    assert.equal(byId(report, 'xrpl_mainnet_dedicated_rpc').status, 'pass');
    assert.ok(!r.stdout.includes(DEDICATED_TOKEN));
  });

  it('exits 2 on a usage error and 0 for --help', () => {
    const bad = cli(['--target=devnet']);
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /Usage:/);
    assert.equal(cli(['--help']).status, 0);
  });

  it('a Testnet-shaped environment still fails the Mainnet target on NETWORK and URL', () => {
    const r = cli(['--json', '--offline'], { NETWORK: 'testnet', XRPL_WS_URL: 'wss://s.altnet.rippletest.net:51233' });
    assert.equal(r.status, 1);
    const report = JSON.parse(r.stdout);
    assert.equal(byId(report, 'network_alignment').status, 'fail');
    assert.equal(byId(report, 'xrpl_ws_url').status, 'fail');
  });
});
