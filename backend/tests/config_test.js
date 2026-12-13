'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const {
  assertTestnetUrl,
  assertNetworkUrl,
  readApiTokens,
  readApiCorsOrigins,
  readDedicatedMainnetEndpoint,
  resolveXrplWsUrl,
  XRPL_MAINNET_DEDICATED,
} = require('../src/config');
const { validateDedicatedMainnetWssUrl, assertDedicatedMainnetWssUrl } = require('../src/xrplEndpoint');

const MAINNET = { NETWORK: 'mainnet', MAINNET_ENABLED: 'true' };
const DEDICATED = 'wss://mainnet-rpc.example-provider.com/v1/token-sentinel';

describe('config assertTestnetUrl', () => {
  it('accepts official Altnet WebSocket URL', () => {
    assert.equal(
      assertTestnetUrl('wss://s.altnet.rippletest.net:51233'),
      'wss://s.altnet.rippletest.net:51233'
    );
  });

  describe('config readApiTokens', () => {
    it('accepts hashed tenant tokens with supported scopes', () => {
      assert.deepEqual(
        readApiTokens(JSON.stringify([{
          keyHash: 'a'.repeat(64),
          tenantId: 'tenant-1',
          scopes: ['tenant:read', 'ledger:read'],
        }])),
        [{
          keyHash: 'a'.repeat(64),
          tenantId: 'tenant-1',
          scopes: ['tenant:read', 'ledger:read'],
        }]
      );
    });

    it('accepts the restricted application-review scope', () => {
      assert.deepEqual(
        readApiTokens(JSON.stringify([{
          keyHash: 'b'.repeat(64),
          tenantId: 'internal-reviewer',
          scopes: ['applications:review'],
        }])),
        [{
          keyHash: 'b'.repeat(64),
          tenantId: 'internal-reviewer',
          scopes: ['applications:review'],
        }]
      );
    });

    describe('config readApiCorsOrigins', () => {
      it('accepts exact HTTPS origins and localhost development origins', () => {
        assert.deepEqual(
          readApiCorsOrigins('["https://verichar.net","http://localhost:8080"]'),
          ['https://verichar.net', 'http://localhost:8080']
        );
      });

      it('rejects wildcard, insecure remote, and malformed origins', () => {
        assert.throws(() => readApiCorsOrigins('["*"]'), /API_CORS_ORIGINS/);
        assert.throws(
          () => readApiCorsOrigins('["http://verichar.net"]'),
          /API_CORS_ORIGINS/
        );
        assert.throws(() => readApiCorsOrigins('{'), /API_CORS_ORIGINS/);
      });
    });

    it('rejects malformed token configuration and unsupported scopes', () => {
      assert.throws(() => readApiTokens('{'), /API_TOKENS_JSON/);
      assert.throws(() => readApiTokens('{"tenantId":"tenant-1"}'), /API_TOKENS_JSON/);
      assert.throws(
        () => readApiTokens(JSON.stringify([{
          keyHash: 'a'.repeat(64),
          tenantId: 'tenant-1',
          scopes: ['network:mainnet'],
        }])),
        /API_TOKENS_JSON/
      );
    });
  });

  it('rejects hostname that only contains the substring altnet', () => {
    assert.throws(
      () => assertTestnetUrl('wss://evil.example.com/altnet'),
      /SECURITY/
    );
  });

  it('rejects lookalike mainnet-proxy hostname', () => {
    assert.throws(
      () => assertTestnetUrl('wss://altnet-proxy.mainnet-node.com'),
      /SECURITY/
    );
  });

  it('rejects non-wss protocol', () => {
    assert.throws(
      () => assertTestnetUrl('https://s.altnet.rippletest.net:51233'),
      /SECURITY/
    );
  });
});

describe('config XRPL_MAINNET_DEDICATED_WSS_URL (Wave 5)', () => {
  const BAD = [
    ['ws://rpc.example.com', /must use wss:/],
    ['http://rpc.example.com', /must use wss:/],
    ['https://rpc.example.com', /must use wss:/],
    ['rpc.example.com', /not a valid URL/],
    ['wss://user:pass@rpc.example.com', /credentials/],
    ['wss://user@rpc.example.com', /credentials/],
    ['wss://localhost', /localhost/],
    ['wss://LocalHost:6006', /localhost/],
    ['wss://127.0.0.1', /IP address/],
    ['wss://127.1', /IP address/],
    ['wss://[::1]', /IP address/],
    ['wss://[::]', /IP address/],
    ['wss://0.0.0.0', /localhost|IP address/],
    ['wss://10.1.2.3', /IP address/],
    ['wss://172.16.0.1', /IP address/],
    ['wss://172.31.9.9', /IP address/],
    ['wss://192.168.0.1', /IP address/],
    ['wss://169.254.1.1', /IP address/],
    ['wss://[fc00::1]', /IP address/],
    ['wss://[fd00::1]', /IP address/],
    ['wss://[fe80::1]', /IP address/],
    ['wss://[::ffff:192.168.1.1]', /IP address/],
    ['wss://printer.local', /localhost|private/],
    ['wss://db.internal', /localhost|private/],
    ['wss://s.altnet.rippletest.net:51233', /Testnet/],
    ['wss://s.devnet.rippletest.net', /Testnet/],
    ['wss://testnet.xrpl-labs.com', /Testnet/],
    ['wss://xrpl.altnet.example.com', /Testnet/],
    ['wss://rippletest.net', /Testnet/],
    ['', /empty/],
    [undefined, /empty/],
  ];

  it('validateDedicatedMainnetWssUrl accepts a public wss endpoint and rejects every unsafe form', () => {
    const ok = validateDedicatedMainnetWssUrl('  ' + DEDICATED + '  ');
    assert.deepEqual(ok, { ok: true, url: DEDICATED, host: 'mainnet-rpc.example-provider.com' });
    assert.equal(validateDedicatedMainnetWssUrl('wss://rpc.example.com:443').ok, true);
    assert.equal(validateDedicatedMainnetWssUrl('wss://1.2.3.4').ok, true);
    for (const [value, pattern] of BAD) {
      const result = validateDedicatedMainnetWssUrl(value);
      assert.equal(result.ok, false, String(value));
      assert.match(result.reason, pattern, String(value));
    }
  });

  it('assertDedicatedMainnetWssUrl throws SECURITY errors that never echo the URL', () => {
    for (const [value] of BAD) assert.throws(() => assertDedicatedMainnetWssUrl(value), /^Error: SECURITY: XRPL_MAINNET_DEDICATED_WSS_URL .*Refusing to start\.$/);
    assert.throws(() => assertDedicatedMainnetWssUrl('wss://user:hunter2@rpc.example.com/tok-sentinel'), (e) => !/hunter2|tok-sentinel/.test(e.message));
    assert.equal(assertDedicatedMainnetWssUrl(DEDICATED).host, 'mainnet-rpc.example-provider.com');
  });

  it('readDedicatedMainnetEndpoint: only on Mainnet; unset is null; invalid refuses to start; Testnet ignores the variable entirely', () => {
    assert.equal(readDedicatedMainnetEndpoint({ ...MAINNET }), null);
    assert.equal(readDedicatedMainnetEndpoint({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: '   ' }), null);
    assert.deepEqual(readDedicatedMainnetEndpoint({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED }), { url: DEDICATED, host: 'mainnet-rpc.example-provider.com' });
    for (const [value] of BAD.filter(([v]) => v)) {
      assert.throws(() => readDedicatedMainnetEndpoint({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: value }), /SECURITY/, String(value));
    }
    assert.equal(readDedicatedMainnetEndpoint({ XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED }), null, 'unset NETWORK is Testnet');
    assert.equal(readDedicatedMainnetEndpoint({ NETWORK: 'testnet', XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED }), null);
    assert.equal(readDedicatedMainnetEndpoint({ NETWORK: 'testnet', XRPL_MAINNET_DEDICATED_WSS_URL: 'ws://garbage' }), null, 'ignored on Testnet, even when invalid');
    assert.throws(() => readDedicatedMainnetEndpoint({ NETWORK: 'mainnet', XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED }), /Mainnet is closed/);
    assert.equal(XRPL_MAINNET_DEDICATED, null, 'the test process runs on Testnet');
  });

  it('assertNetworkUrl: the dedicated host joins the Mainnet allowlist only; the public allowlist and Testnet are unchanged', () => {
    const dedicated = { host: 'mainnet-rpc.example-provider.com' };
    assert.equal(assertNetworkUrl(DEDICATED, 'mainnet', dedicated), DEDICATED);
    assert.equal(assertNetworkUrl('wss://xrplcluster.com', 'mainnet', dedicated), 'wss://xrplcluster.com');
    assert.equal(assertNetworkUrl('wss://s1.ripple.com', 'mainnet', null), 'wss://s1.ripple.com');
    assert.throws(() => assertNetworkUrl(DEDICATED, 'mainnet', null), /not an allowed Mainnet host/);
    assert.throws(() => assertNetworkUrl(DEDICATED, 'mainnet'), /not an allowed Mainnet host/, 'no dedicated endpoint is configured in this process');
    assert.throws(() => assertNetworkUrl('wss://evil.example.com', 'mainnet', dedicated), /not an allowed Mainnet host/);
    assert.throws(() => assertNetworkUrl('ws://mainnet-rpc.example-provider.com', 'mainnet', dedicated), /must use wss:/);
    // Never loosens Testnet: passing a dedicated host for the Testnet network changes nothing.
    assert.throws(() => assertNetworkUrl(DEDICATED, 'testnet', dedicated), /not an allowed Testnet host/);
    assert.throws(() => assertTestnetUrl(DEDICATED), /not an allowed Testnet host/);
    assert.throws(() => assertTestnetUrl('wss://xrplcluster.com'), /not an allowed Testnet host/);
    assert.equal(assertNetworkUrl('wss://s.altnet.rippletest.net:51233', 'testnet', dedicated), 'wss://s.altnet.rippletest.net:51233');
  });

  it('resolveXrplWsUrl: Testnet default is untouched; Mainnet defaults to the dedicated endpoint, or to the public default without one', () => {
    assert.equal(resolveXrplWsUrl({}), 'wss://s.altnet.rippletest.net:51233');
    assert.equal(resolveXrplWsUrl({ XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED }), 'wss://s.altnet.rippletest.net:51233');
    assert.throws(() => resolveXrplWsUrl({ XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED, XRPL_WS_URL: DEDICATED }), /not an allowed Testnet host/);
    assert.equal(resolveXrplWsUrl({ ...MAINNET }), 'wss://xrplcluster.com');
    assert.equal(resolveXrplWsUrl({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED }), DEDICATED);
    assert.equal(resolveXrplWsUrl({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED, XRPL_WS_URL: 'wss://xrplcluster.com' }), 'wss://xrplcluster.com');
    assert.equal(resolveXrplWsUrl({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED, XRPL_WS_URL: 'wss://mainnet-rpc.example-provider.com/other' }), 'wss://mainnet-rpc.example-provider.com/other');
    assert.throws(() => resolveXrplWsUrl({ ...MAINNET, XRPL_WS_URL: DEDICATED }), /not an allowed Mainnet host/, 'no dedicated endpoint configured: the host is not allowlisted');
    assert.throws(() => resolveXrplWsUrl({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: 'ws://rpc.example.com' }), /must use wss:/);
    assert.throws(() => resolveXrplWsUrl({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED, XRPL_WS_URL: 'wss://s.altnet.rippletest.net:51233' }), /not an allowed Mainnet host/);
  });

  it('config.js at require time: a Mainnet process uses the dedicated URL; an invalid value refuses to start; Testnet ignores it', () => {
    const run = (env) => spawnSync(process.execPath, ['-e', 'const c = require("./src/config"); console.log(JSON.stringify({ n: c.NETWORK, u: c.XRPL_WS_URL, d: c.XRPL_MAINNET_DEDICATED && c.XRPL_MAINNET_DEDICATED.host }));'], {
      cwd: path.join(__dirname, '..'), encoding: 'utf8', timeout: 30000, env: { PATH: process.env.PATH, ...env },
    });
    const good = run({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED });
    assert.equal(good.status, 0, good.stderr);
    assert.deepEqual(JSON.parse(good.stdout), { n: 'mainnet', u: DEDICATED, d: 'mainnet-rpc.example-provider.com' });
    const bad = run({ ...MAINNET, XRPL_MAINNET_DEDICATED_WSS_URL: 'wss://127.0.0.1:6006/tok-sentinel' });
    assert.notEqual(bad.status, 0);
    assert.match(bad.stderr, /XRPL_MAINNET_DEDICATED_WSS_URL/);
    assert.ok(!bad.stderr.includes('tok-sentinel'));
    const testnet = run({ XRPL_MAINNET_DEDICATED_WSS_URL: 'ws://garbage' });
    assert.equal(testnet.status, 0, testnet.stderr);
    assert.deepEqual(JSON.parse(testnet.stdout), { n: 'testnet', u: 'wss://s.altnet.rippletest.net:51233', d: null });
    const testnetWs = run({ XRPL_WS_URL: DEDICATED, XRPL_MAINNET_DEDICATED_WSS_URL: DEDICATED });
    assert.notEqual(testnetWs.status, 0, 'a Testnet process never accepts the dedicated Mainnet host');
    assert.match(testnetWs.stderr, /not an allowed Testnet host/);
    const publicMainnet = run({ ...MAINNET });
    assert.equal(JSON.parse(publicMainnet.stdout).u, 'wss://xrplcluster.com');
  });
});
