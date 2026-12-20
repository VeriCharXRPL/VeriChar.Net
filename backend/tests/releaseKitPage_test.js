'use strict';

/**
 * The donate page runs the release kit in the donor's browser. These checks make sure the
 * browser runs exactly the file CI tests (backend/src/releaseKit.js, pinned by Subresource
 * Integrity) and that the page sends only public parts of the lock.
 */

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createHash, webcrypto } = require('node:crypto');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const { isPreimageSha256Condition } = require('../src/condition');

const ROOT = path.join(__dirname, '..', '..');
const read = (f) => fs.readFileSync(repoFile(f), 'utf8');

describe('donate page and the release kit it runs', () => {
  const html = read('donate.html');
  const kitSource = fs.readFileSync(path.join(ROOT, 'backend', 'src', 'releaseKit.js'));

  it('pins the published release kit with Subresource Integrity', () => {
    const m = html.match(/<script src="\/assets\/verichar-release-kit\.js" integrity="(sha384-[A-Za-z0-9+/=]+)"><\/script>/);
    assert.ok(m, 'donate.html loads the release kit from this site');
    assert.equal(m[1], `sha384-${createHash('sha384').update(kitSource).digest('base64')}`, 'update the integrity hash when releaseKit.js changes');
    assert.ok(html.indexOf('verichar-release-kit.js') < html.indexOf('<script id="vc-donate">'), 'the kit loads before the page script');
    assert.match(read('scripts/publish-static-site.sh'), /cp "\$root\/backend\/src\/releaseKit\.js" "\$dest\/assets\/verichar-release-kit\.js"/);
  });

  it('runs as a plain browser script (no require, no module) and makes a valid lock', async () => {
    const sandbox = { crypto: webcrypto, TextEncoder, TextDecoder };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(kitSource.toString('utf8'), sandbox, { filename: 'verichar-release-kit.js' });
    const kitLib = sandbox.VeriCharReleaseKit;
    assert.equal(typeof kitLib.createReleaseKit, 'function');
    const a = await kitLib.generatePartyKeyPair();
    const b = await kitLib.generatePartyKeyPair();
    const kit = await kitLib.createReleaseKit({
      need: { id: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90', vendorAddress: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', destinationTag: 7, totalDrops: '1000000' },
      keys: { vendor: { publicKeyJwk: a.publicKeyJwk }, charity: { publicKeyJwk: b.publicKeyJwk } },
    });
    assert.ok(isPreimageSha256Condition(kit.condition));
    assert.equal(kit.oracleShares.map((s) => s.role).join(','), 'vendor,charity');
  });

  it('sends only the condition, the sealed envelope, and the shares locked to the need\'s vendor and charity keys', () => {
    const script = html.slice(html.indexOf('<script id="vc-donate">'));
    // H2: the donor's device verifies both wallet signatures before it makes the lock.
    assert.match(script, /window\.VeriCharReleaseKit\.createVerifiedReleaseKit/);
    assert.match(script, /network,\n\s+requirePostQuantum: Boolean\(giving\.postQuantumRequired\)/);
    assert.match(script, /release_key_unverified/);
    assert.match(script, /const body = \{ method, condition: kit\.condition, sealedEnvelope: kit\.sealedEnvelope, oracleShares: kit\.oracleShares \};/);
    assert.doesNotMatch(script, /fulfillment|preimage|sealingKey|privateKeyJwk/i, 'the page never handles a secret by name');
    assert.doesNotMatch(script, /no_release_conditions|release_condition_pool|oracles_not_configured/, 'the removed pool and global oracles are gone from the page');
    assert.match(script, /const keys = current\.releaseKeys/, 'the kit is locked to this need\'s registered keys');
    assert.match(script, /keys: \{ vendor: keys\.vendor, charity: keys\.charity \}/);
    // The page checks the prepared transaction against its own lock before showing it.
    assert.match(script, /t\.Condition !== kit\.condition/);
  });
  it('the charity portal loads the same pinned kit and keeps the charity key on the device (no raw keys)', () => {
    const html = fs.readFileSync(repoFile('charity.html'), 'utf8');
    const m = html.match(/<script src="\/assets\/verichar-release-kit\.js" integrity="(sha384-[A-Za-z0-9+/=]+)"><\/script>/);
    assert.ok(m, 'charity.html pins the kit with Subresource Integrity');
    assert.equal(m[1], `sha384-${createHash('sha384').update(fs.readFileSync(path.join(__dirname, '..', 'src', 'releaseKit.js'))).digest('base64')}`);
    assert.match(html, /Vault\.unlockWithPasscode\(/, 'the account key vault is unlocked (passcode, Face ID or fingerprint) before re-locking');
    assert.match(html, /keyProtection: 'zk_vault'/);
    assert.doesNotMatch(html, /private-key\.jwk|PARTY_SEED|oracle:keys/, 'charities never handle a raw key or a command-line tool');
  });
});
