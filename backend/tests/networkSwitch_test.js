'use strict';

/**
 * The single fail-closed NETWORK switch (config.js). Default testnet; unknown values and a
 * closed Mainnet refuse to start; the host allowlist, explorer URL, Xaman force_network and
 * the network label all come from one place and cannot disagree.
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const config = require('../src/config');

const SRC = path.join(__dirname, '..', 'src');
const bootWith = (env) => spawnSync(process.execPath, ['-e', "const c=require('./src/config');console.log(c.NETWORK+' '+c.XRPL_WS_URL)"], {
  cwd: path.join(__dirname, '..'), env: { PATH: process.env.PATH, ...env }, encoding: 'utf8',
});

describe('NETWORK switch (fail closed)', () => {
  it('defaults to testnet', () => {
    assert.equal(config.resolveNetwork({}).name, 'testnet');
    assert.equal(config.resolveNetwork({ NETWORK: '' }).name, 'testnet');
    assert.equal(config.NETWORK, 'testnet', 'the test process runs on Testnet');
    assert.equal(config.NETWORK_CONFIG.xamanNetwork, 'TESTNET');
  });

  it('rejects unknown networks, including near misses', () => {
    for (const bad of ['devnet', 'main', 'Mainnet', 'TESTNET', 'testnet ', 'prod', '1']) {
      assert.throws(() => config.resolveNetwork({ NETWORK: bad, MAINNET_ENABLED: 'true' }), /NETWORK must be "testnet" or "mainnet"/, bad);
    }
  });

  it('keeps Mainnet closed unless MAINNET_ENABLED=true is also set', () => {
    for (const env of [{ NETWORK: 'mainnet' }, { NETWORK: 'mainnet', MAINNET_ENABLED: '1' }, { NETWORK: 'mainnet', MAINNET_ENABLED: 'yes' }, { NETWORK: 'mainnet', MAINNET_ENABLED: 'false' }]) {
      assert.throws(() => config.resolveNetwork(env), /Mainnet is closed/);
    }
    assert.equal(config.resolveNetwork({ NETWORK: 'mainnet', MAINNET_ENABLED: 'true' }).name, 'mainnet');
    assert.equal(config.resolveNetwork({ MAINNET_ENABLED: 'true' }).name, 'testnet', 'the flag alone never switches networks');
  });

  it('refuses to boot the process on a bad NETWORK, a closed Mainnet, or a host of the other network', () => {
    const ok = bootWith({});
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal(ok.stdout.trim(), 'testnet wss://s.altnet.rippletest.net:51233');
    assert.notEqual(bootWith({ NETWORK: 'devnet' }).status, 0);
    const closed = bootWith({ NETWORK: 'mainnet' });
    assert.notEqual(closed.status, 0);
    assert.match(closed.stderr, /Mainnet is closed/);
    assert.notEqual(bootWith({ XRPL_WS_URL: 'wss://xrplcluster.com' }).status, 0, 'Testnet process refuses a Mainnet host');
    assert.notEqual(bootWith({ NETWORK: 'mainnet', MAINNET_ENABLED: 'true', XRPL_WS_URL: 'wss://s.altnet.rippletest.net:51233' }).status, 0, 'Mainnet process refuses a Testnet host');
    const open = bootWith({ NETWORK: 'mainnet', MAINNET_ENABLED: 'true' });
    assert.equal(open.status, 0, open.stderr);
    assert.equal(open.stdout.trim(), 'mainnet wss://xrplcluster.com');
  });

  it('keeps one allowlist per network (xrpl.org public servers) with no overlap', () => {
    assert.deepEqual([...config.NETWORKS.mainnet.hosts], ['xrplcluster.com', 's1.ripple.com', 's2.ripple.com']);
    for (const host of config.NETWORKS.testnet.hosts) assert.ok(!config.NETWORKS.mainnet.hosts.includes(host), host);
    for (const [name, spec] of Object.entries(config.NETWORKS)) {
      const other = name === 'testnet' ? 'mainnet' : 'testnet';
      for (const host of spec.hosts) {
        assert.equal(config.assertNetworkUrl(`wss://${host}`, name), `wss://${host}`);
        assert.throws(() => config.assertNetworkUrl(`wss://${host}`, other), /not an allowed/);
        assert.throws(() => config.assertNetworkUrl(`ws://${host}`, name), /must use wss:/);
      }
      assert.ok(spec.hosts.includes(new URL(spec.defaultWsUrl).hostname), `${name}: default host is on its own allowlist`);
    }
    assert.throws(() => config.assertNetworkUrl('wss://s.altnet.rippletest.net', 'devnet'), /unknown network/);
    assert.throws(() => config.assertNetworkUrl('wss://evil.example.com/xrplcluster.com'), /not an allowed/);
    assert.throws(() => config.assertTestnetUrl('wss://s1.ripple.com'), /not an allowed Testnet host/);
  });

  it('explorer URL, Xaman force_network and host allowlist agree for each network', () => {
    assert.deepEqual(Object.keys(config.NETWORKS), ['testnet', 'mainnet']);
    assert.deepEqual([config.NETWORKS.testnet.xamanNetwork, config.NETWORKS.testnet.explorer, config.NETWORKS.testnet.networkId], ['TESTNET', 'https://testnet.xrpl.org/', 1]);
    assert.deepEqual([config.NETWORKS.mainnet.xamanNetwork, config.NETWORKS.mainnet.explorer, config.NETWORKS.mainnet.networkId], ['MAINNET', 'https://livenet.xrpl.org/', 0]);
    for (const spec of Object.values(config.NETWORKS)) assert.ok(Object.isFrozen(spec) && Object.isFrozen(spec.hosts));
  });

  it('the modules take the label, explorer and force_network from config (nothing hardcoded)', () => {
    const modules = ['api', 'donorApi', 'deliveryApi', 'charityPortalApi', 'releaseEscrow', 'donorGifts', 'deliveryConfirmation', 'xamanSignIn', 'donationRails', 'partyKeys'];
    for (const m of modules) {
      const text = fs.readFileSync(path.join(SRC, `${m}.js`), 'utf8');
      assert.doesNotMatch(text, /network: 'testnet'|!== 'testnet'|force_network: 'TESTNET'|testnet\.xrpl\.org/, m);
    }
    const donorGifts = require('../src/donorGifts');
    const rails = require('../src/donationRails');
    const signIn = require('../src/xamanSignIn');
    assert.equal(signIn.signInPayloadBody({ message: 'm' }).options.force_network, undefined, 'off-ledger SignIn does not force_network');
    assert.equal(donorGifts.xamanTxPayloadBody({ TransactionType: 'EscrowCreate' }, { instruction: 'i', kind: 'gift' }).options.force_network, config.NETWORK_CONFIG.xamanNetwork);
    assert.equal(typeof donorGifts, 'object');
    assert.equal(typeof rails.buildXamanEscrowPayload, 'function');
  });
});
