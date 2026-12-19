'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  CLOSED,
  ComplianceClosed,
  assertMayAcceptDonation,
  assertMayMarkCharityVerified,
  assertMayIssueTaxReceipt,
  assertMaySubmitLedgerTransaction,
  assertMainnetClosed,
  applicationDataKeyProblem,
  mainnetBootEnvProblems,
  DATABASE_SSL_OFF_VALUES,
} = require('../src/compliance');

const GOOD_KEY = '3f9a1c7e5b2d8046a1e3c5f7092b4d6e8a0c2e4f61739b5d7f1a3c5e7092b4d6';
const GOOD_BOOT_ENV = Object.freeze({
  APPLICATION_DATA_KEY: GOOD_KEY,
  VAULT_VERIFIER_PEPPER: '7b2e9c4a1d6f8035b2e4d6f8103a5c7e9b1d3f507284a6c8e0f123456789abcd',
  DATABASE_URL: 'postgres://verichar:pw@db.example.com:5432/verichar',
  TURNSTILE_SECRET_KEY: 'turnstile-secret',
  CARRIER_WEBHOOK_SECRET: 'carrier-webhook-secret',
  // Wave 5 pre-QA: Mainnet boot also requires a dedicated provider RPC.
  XRPL_MAINNET_DEDICATED_WSS_URL: 'wss://mainnet-rpc.example-provider.com/v1/placeholder',
});

describe('compliance gates', () => {
  it('keeps every product door closed in source', () => {
    assert.deepEqual(CLOSED, {
      acceptDonation: false,
      markCharityVerified: false,
      issueTaxReceipt: false,
      submitLedgerTransaction: false,
      mainnet: false,
      careVouchers: false,
    });
  });

  it('care vouchers: closed in source, closed on Mainnet, Testnet only behind CARE_VOUCHERS_TESTNET=enabled; behavioral health closed everywhere', () => {
    const { careVouchersDoor, CARE_CATEGORY_DOORS, assertMayOperateCareVouchers } = require('../src/compliance');
    assert.throws(() => assertMayOperateCareVouchers(), ComplianceClosed);
    assert.deepEqual(careVouchersDoor({ network: 'mainnet', env: { CARE_VOUCHERS_TESTNET: 'enabled' } }), { open: false, status: 403, error: 'compliance_closed' });
    assert.deepEqual(careVouchersDoor({ network: 'devnet', env: { CARE_VOUCHERS_TESTNET: 'enabled' } }), { open: false, status: 403, error: 'compliance_closed' });
    assert.deepEqual(careVouchersDoor({ network: 'testnet', env: {} }), { open: false, status: 503, error: 'care_vouchers_disabled' });
    assert.deepEqual(careVouchersDoor({ network: 'testnet', env: { CARE_VOUCHERS_TESTNET: 'true' } }).open, false, 'only the exact value opens it');
    assert.deepEqual(careVouchersDoor({ network: 'testnet', env: { CARE_VOUCHERS_TESTNET: 'enabled' } }), { open: true });
    assert.deepEqual(CARE_CATEGORY_DOORS, { behavioral_health_session: false });
    assert.ok(Object.isFrozen(CARE_CATEGORY_DOORS));
  });

  it('applicationDataKeyProblem: accepts a random 64-hex key and rejects missing, malformed and low-entropy keys (never echoing the value)', () => {
    assert.equal(applicationDataKeyProblem(GOOD_KEY), null);
    assert.equal(applicationDataKeyProblem(GOOD_KEY.toUpperCase()), null);
    assert.equal(applicationDataKeyProblem('  ' + GOOD_KEY + ' '), null);
    for (const missing of [undefined, null, '', '   ', 42, {}]) assert.match(applicationDataKeyProblem(missing), /not set/);
    for (const bad of [GOOD_KEY.slice(0, 62), GOOD_KEY + 'aa', 'g'.repeat(64), 'short', '0x' + GOOD_KEY.slice(2)]) {
      assert.match(applicationDataKeyProblem(bad), /64 hexadecimal/, bad);
    }
    const hexSeq = (n, f) => Array.from({ length: n }, (_, i) => f(i).toString(16).padStart(2, '0')).join('');
    const weak = {
      zeros: '0'.repeat(64), ones: 'f'.repeat(64), 'repeated byte': 'a5'.repeat(32), 'two-byte repeat': 'abcd'.repeat(16),
      'four-byte repeat': 'deadbeef'.repeat(8), 'eight-byte repeat': '0123456789abcdef'.repeat(4),
      'sixteen-byte repeat': '3f9a1c7e5b2d8046a1e3c5f7092b4d6e'.repeat(2),
      ascending: hexSeq(32, (i) => i), descending: hexSeq(32, (i) => 255 - i), 'step 7': hexSeq(32, (i) => (i * 7) % 256),
      'few distinct bytes': hexSeq(32, (i) => i % 9),
      'few distinct digits': ('0123456' + '0123456').repeat(5).slice(0, 64),
    };
    for (const [name, key] of Object.entries(weak)) {
      const problem = applicationDataKeyProblem(key);
      assert.match(problem, /low-entropy/, name);
      assert.ok(!problem.includes(key), name);
    }
  });

  it('mainnetBootEnvProblems: a complete, safe environment has no problems (unset DATABASE_SSL means TLS on)', () => {
    assert.deepEqual(mainnetBootEnvProblems(GOOD_BOOT_ENV), []);
    assert.deepEqual(mainnetBootEnvProblems({ ...GOOD_BOOT_ENV, DATABASE_SSL: 'true' }), []);
    assert.deepEqual(mainnetBootEnvProblems({ ...GOOD_BOOT_ENV, DATABASE_URL: 'postgresql://u:p@h.example/db?sslmode=require' }), []);
    assert.deepEqual(mainnetBootEnvProblems({ ...GOOD_BOOT_ENV, DATABASE_SSL: undefined }), []);
  });

  it('mainnetBootEnvProblems: every missing or invalid variable is reported by name, never by value', () => {
    const only = (patch, pattern) => {
      const problems = mainnetBootEnvProblems({ ...GOOD_BOOT_ENV, ...patch });
      assert.equal(problems.length, 1, JSON.stringify([patch, problems]));
      assert.match(problems[0], pattern);
      assert.ok(!JSON.stringify(problems).includes('sentinel-secret-value'));
    };
    for (const v of [undefined, '', '  ']) {
      only({ APPLICATION_DATA_KEY: v }, /APPLICATION_DATA_KEY is not set/);
      only({ VAULT_VERIFIER_PEPPER: v }, /VAULT_VERIFIER_PEPPER is not set/);
      only({ DATABASE_URL: v }, /DATABASE_URL is not set/);
      only({ TURNSTILE_SECRET_KEY: v }, /TURNSTILE_SECRET_KEY is not set/);
      only({ CARRIER_WEBHOOK_SECRET: v }, /CARRIER_WEBHOOK_SECRET is not set/);
    }
    only({ APPLICATION_DATA_KEY: 'abc' }, /APPLICATION_DATA_KEY must be 32 bytes/);
    only({ APPLICATION_DATA_KEY: '0'.repeat(64) }, /APPLICATION_DATA_KEY looks low-entropy/);
    only({ VAULT_VERIFIER_PEPPER: 'abc' }, /VAULT_VERIFIER_PEPPER must be 32 bytes/);
    only({ VAULT_VERIFIER_PEPPER: '0'.repeat(64) }, /VAULT_VERIFIER_PEPPER looks low-entropy/);
    only({ APPLICATION_DATA_KEY: '0123456789abcdef'.repeat(4) }, /low-entropy/);
    only({ DATABASE_URL: 'mysql://u:sentinel-secret-value@h/db' }, /DATABASE_URL must be a postgres/);
    only({ DATABASE_URL: 'http://h.example/db' }, /DATABASE_URL must be a postgres/);
    only({ DATABASE_URL: 'not a url sentinel-secret-value' }, /DATABASE_URL must be a postgres/);
    only({ DATABASE_URL: 'postgres:///db' }, /DATABASE_URL must be a postgres/);
    only({ DATABASE_URL: 'postgres://u:p@h.example/db?sslmode=disable' }, /sslmode=disable/);
    only({ DATABASE_URL: 'postgres://u:p@h.example/db?sslmode=DISABLE' }, /sslmode=disable/);
    for (const off of ['false', 'FALSE', '0', 'off', 'no', 'disable', 'disabled', ' Off ']) only({ DATABASE_SSL: off }, /DATABASE_SSL must not disable/);
    assert.deepEqual([...DATABASE_SSL_OFF_VALUES].sort(), ['0', 'disable', 'disabled', 'false', 'no', 'off']);
    assert.equal(mainnetBootEnvProblems({}).length, 6);
    assert.equal(mainnetBootEnvProblems().length >= 0, true, 'defaults to process.env without throwing');
  });

  it('refuses donations, verification, tax receipts, ledger writes, and Mainnet', () => {
    const doors = [
      ['acceptDonation', assertMayAcceptDonation],
      ['markCharityVerified', assertMayMarkCharityVerified],
      ['issueTaxReceipt', assertMayIssueTaxReceipt],
      ['submitLedgerTransaction', assertMaySubmitLedgerTransaction],
      ['mainnet', assertMainnetClosed],
    ];

    for (const [action, assertClosed] of doors) {
      assert.throws(assertClosed, (error) => {
        assert.ok(error instanceof ComplianceClosed);
        assert.equal(error.code, 'compliance_closed');
        assert.equal(error.action, action);
        return true;
      });
    }
  });
});

describe('compliance: dedicated Mainnet RPC at Mainnet boot (Wave 5 pre-QA)', () => {
  const DEDICATED = GOOD_BOOT_ENV.XRPL_MAINNET_DEDICATED_WSS_URL;
  it('requires a valid XRPL_MAINNET_DEDICATED_WSS_URL and reports it by name, never by value', () => {
    for (const v of [undefined, '', '   ']) {
      const problems = mainnetBootEnvProblems({ ...GOOD_BOOT_ENV, XRPL_MAINNET_DEDICATED_WSS_URL: v });
      assert.equal(problems.length, 1);
      assert.match(problems[0], /XRPL_MAINNET_DEDICATED_WSS_URL is not set/);
    }
    for (const v of ['ws://mainnet-rpc.example-provider.com', 'wss://user:tok-sentinel@mainnet-rpc.example-provider.com', 'wss://127.0.0.1:6006/tok-sentinel', 'wss://localhost', 'wss://s.altnet.rippletest.net:51233', 'not a url tok-sentinel']) {
      const problems = mainnetBootEnvProblems({ ...GOOD_BOOT_ENV, XRPL_MAINNET_DEDICATED_WSS_URL: v });
      assert.equal(problems.length, 1, v);
      assert.match(problems[0], /^XRPL_MAINNET_DEDICATED_WSS_URL /);
      assert.ok(!problems.join(' ').includes('tok-sentinel'), v);
    }
  });
  it('XRPL_WS_URL, when set, must be wss: without credentials on the dedicated host (no public-cluster fallback)', () => {
    assert.deepEqual(mainnetBootEnvProblems({ ...GOOD_BOOT_ENV, XRPL_WS_URL: DEDICATED }), []);
    assert.deepEqual(mainnetBootEnvProblems({ ...GOOD_BOOT_ENV, XRPL_WS_URL: 'wss://mainnet-rpc.example-provider.com/other' }), []);
    for (const v of ['wss://xrplcluster.com', 'wss://s1.ripple.com', 'wss://s.altnet.rippletest.net:51233', 'ws://mainnet-rpc.example-provider.com', 'wss://u:p@mainnet-rpc.example-provider.com', 'garbage']) {
      const problems = mainnetBootEnvProblems({ ...GOOD_BOOT_ENV, XRPL_WS_URL: v });
      assert.equal(problems.length, 1, v);
      assert.match(problems[0], /^XRPL_WS_URL must be wss:/);
    }
  });
});
