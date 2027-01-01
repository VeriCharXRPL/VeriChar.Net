'use strict';

/**
 * Quantum and ledger-upgrade readiness (December 2026):
 * amendment capabilities, the XRPL-epoch time helper, key ids on sealed records, algorithm
 * labels on release keys, hybrid release keys required on Testnet, token escrow prep, and the
 * Mainnet Credentials policy switch.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createCipheriv, randomBytes } = require('node:crypto');
const xrpl = require('xrpl');

const epoch = require('../src/xrplEpoch');
const { parseFeatureResponse, createAmendmentCapabilities } = require('../src/amendments');
const sealedKey = require('../src/sealedRecordKey');
const appData = require('../src/applicationData');
const shipping = require('../src/shippingTracking');
const push = require('../src/mobilePushStore');
const partyKeys = require('../src/partyKeys');
const kitLib = require('../src/releaseKit');
const { resolveRequirePostQuantum } = require('../src/config');
const tokenEscrow = require('../src/tokenEscrow');
const credentialsPolicy = require('../src/credentialsPolicy');

const featureMap = (entries) => ({
  result: {
    status: 'success',
    features: Object.fromEntries(entries.map(([name, enabled, supported = true], i) => [
      i.toString(16).toUpperCase().padStart(64, '0'), { name, enabled, supported },
    ])),
  },
});

describe('amendment capabilities', () => {
  it('reads the feature map, by name, and treats unsupported as not enabled', () => {
    const m = parseFeatureResponse(featureMap([['TokenEscrow', true], ['Credentials', false], ['Batch', true, false]]));
    assert.equal(m.get('TokenEscrow'), true);
    assert.equal(m.get('Credentials'), false);
    assert.equal(m.get('Batch'), false);
    const flat = parseFeatureResponse({ result: { ['A'.repeat(64)]: { name: 'TokenEscrow', enabled: true, supported: true }, status: 'success' } });
    assert.equal(flat.get('TokenEscrow'), true);
    assert.equal(parseFeatureResponse({ result: { status: 'error' } }), null);
    assert.equal(parseFeatureResponse(null), null);
  });

  it('caches for the TTL and asks again after it', async () => {
    let calls = 0;
    let clock = 0;
    const client = { request: async (req) => { calls += 1; assert.equal(req.command, 'feature'); return featureMap([['TokenEscrow', calls > 1]]); } };
    const caps = createAmendmentCapabilities(client, { network: 'testnet', ttlMs: 1000, now: () => clock });
    assert.equal(await caps.isEnabled('TokenEscrow'), false);
    clock = 999;
    assert.equal(await caps.isEnabled('TokenEscrow'), false);
    assert.equal(calls, 1);
    clock = 1000;
    assert.equal(await caps.isEnabled('TokenEscrow'), true);
    assert.equal(calls, 2);
    assert.equal(caps.network, 'testnet');
  });

  it('fails closed when the amendment is unknown, the server errors, or the request throws', async () => {
    const known = createAmendmentCapabilities({ request: async () => featureMap([['Credentials', true]]) });
    assert.equal(await known.isEnabled('TokenEscrow'), false);
    assert.equal(await known.isEnabled(''), false);
    let calls = 0;
    const broken = createAmendmentCapabilities({ request: async () => { calls += 1; throw new Error('down'); } });
    assert.equal(await broken.isEnabled('Credentials'), false);
    assert.equal(await broken.isEnabled('Credentials'), false);
    assert.equal(calls, 2, 'a failed read is not cached');
    const errored = createAmendmentCapabilities({ request: async () => ({ result: { status: 'error', error: 'unknownCmd' } }) });
    assert.equal(await errored.isEnabled('Credentials'), false);
  });

  it('shares one request between concurrent callers', async () => {
    let calls = 0;
    const caps = createAmendmentCapabilities({ request: async () => { calls += 1; return featureMap([['TokenEscrow', true]]); } });
    const out = await Promise.all([caps.isEnabled('TokenEscrow'), caps.isEnabled('TokenEscrow'), caps.isEnabled('Credentials')]);
    assert.deepEqual(out, [true, true, false]);
    assert.equal(calls, 1);
  });
});

describe('XRPL-epoch time helper', () => {
  it('matches the xrpl.js time functions exactly', () => {
    assert.equal(epoch.XRPL_EPOCH_OFFSET_SECONDS, 946684800);
    for (const ms of [0, 946684800000, Date.UTC(2026, 11, 29, 9, 2, 15), Date.UTC(2026, 11, 29, 9, 2, 15) + 499, Date.UTC(2026, 11, 29, 9, 2, 15) + 500, 4102444800000]) {
      assert.equal(epoch.toXrplTime(ms), xrpl.unixTimeToRippleTime(ms));
    }
    for (const s of [0, 1, 852076800, 0xFFFFFFFF]) assert.equal(epoch.fromXrplTime(s), xrpl.rippleTimeToUnixTime(s));
    for (const iso of ['2000-01-01T00:00:00.000Z', '2026-12-31T20:28:00Z', '2030-06-01T12:00:00.499Z']) {
      assert.equal(epoch.isoToXrplTime(iso), xrpl.isoTimeToRippleTime(iso));
    }
    assert.equal(epoch.xrplTimeToIso(852076800), new Date(xrpl.rippleTimeToUnixTime(852076800)).toISOString());
    assert.equal(epoch.xrplTimeToIso(null), null);
  });

  it('keeps the public rippleEpochUnix field and value', () => {
    assert.equal(require('../src/charityPortal').RIPPLE_EPOCH_UNIX, 946684800);
    assert.equal(require('../src/monitoring').RIPPLE_EPOCH_UNIX, 946684800);
  });
});

// Legacy seal: the pre-header format, AES-256-GCM with the given AAD and no key id.
function legacySeal(key, plaintext, aad) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  if (aad) cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return { ciphertext, nonce, authTag: cipher.getAuthTag() };
}

describe('key ids on server-sealed records', () => {
  const A = randomBytes(32);
  const B = randomBytes(32);
  const hex = (b) => b.toString('hex');

  it('key id is 8 bytes, stable per key, different per key, and carries a version', () => {
    assert.equal(sealedKey.sealedKeyId(A).length, 8);
    assert.equal(hex(sealedKey.sealedKeyId(A)), hex(sealedKey.sealedKeyId(A)));
    assert.notEqual(hex(sealedKey.sealedKeyId(A)), hex(sealedKey.sealedKeyId(B)));
    const h = sealedKey.readKeyHeader(sealedKey.withKeyHeader(A, Buffer.from('xyz')));
    assert.equal(h.version, 1);
    assert.equal(h.body.toString(), 'xyz');
    assert.equal(sealedKey.readKeyHeader(Buffer.from('legacy bytes here')), null);
  });

  it('application data: new records carry the key id; rotation reads current then previous; legacy records still open', (t) => {
    t.mock.method(Date, 'now', () => Date.parse('2027-03-30T00:00:00Z'));
    const sealed = appData.encryptPrivateData({ note: 'hello' }, B);
    // New records are format version 2: key id of the HKDF subkey, not of the raw key.
    const header = sealedKey.readKeyHeader(sealed.data);
    assert.equal(header, null, 'version 2 is not the version 1 header');
    assert.equal(sealed.data.subarray(0, 3).toString('ascii'), 'VCK');
    assert.equal(sealed.data[3], 2, 'new record has a version 2 key id header');
    const subB = Buffer.from(require('node:crypto').hkdfSync('sha256', B, Buffer.alloc(0), 'verichar application private data v1 unbound', 32));
    assert.equal(hex(sealed.data.subarray(4, 12)), hex(sealedKey.sealedKeyId(subB)));
    const rec = { private_data: sealed.data, private_nonce: sealed.nonce, private_auth_tag: sealed.authTag };
    assert.deepEqual(appData.decryptPrivateDataWithKeyInfo(rec, B, hex(A)), { value: { note: 'hello' }, usedPrevious: false });
    assert.deepEqual(appData.decryptPrivateDataWithKeyInfo(rec, A, hex(B)), { value: { note: 'hello' }, usedPrevious: true });
    assert.throws(() => appData.decryptPrivateData(rec, A, null));
    const tampered = { ...rec, private_data: Buffer.from(sealed.data) };
    tampered.private_data[5] ^= 1;
    assert.throws(() => appData.decryptPrivateData(tampered, B, hex(A)), 'a changed key id fails authentication');

    const old = legacySeal(A, JSON.stringify({ note: 'before' }));
    const oldRec = { private_data: old.ciphertext, private_nonce: old.nonce, private_auth_tag: old.authTag };
    assert.deepEqual(appData.decryptPrivateDataWithKeyInfo(oldRec, A, null), { value: { note: 'before' }, usedPrevious: false });
    assert.deepEqual(appData.decryptPrivateDataWithKeyInfo(oldRec, B, hex(A)), { value: { note: 'before' }, usedPrevious: true });
  });

  it('tracking numbers: key id header, rotation, and legacy rows', () => {
    const keysB = shipping.deriveTrackingKeys(hex(B), hex(A));
    const keysA = shipping.deriveTrackingKeys(hex(A), null);
    const s = shipping.sealTrackingNumber(keysB, { escrowId: 'e-1', carrier: 'ups', trackingNumber: '1Z999AA10123456784' });
    const header = sealedKey.readKeyHeader(s.ciphertext);
    assert.ok(header);
    assert.equal(hex(header.keyId), hex(sealedKey.sealedKeyId(keysB.encKey)));
    assert.equal(s.ciphertext.length, 18 + 12);
    const row = { escrowId: 'e-1', carrier: 'ups', ciphertext: s.ciphertext, nonce: s.nonce, authTag: s.authTag };
    assert.deepEqual(shipping.openTrackingNumberWithKeyInfo(keysB, row), { trackingNumber: '1Z999AA10123456784', usedPrevious: false });
    const rotated = shipping.deriveTrackingKeys(hex(randomBytes(32)), hex(B));
    assert.deepEqual(shipping.openTrackingNumberWithKeyInfo(rotated, row), { trackingNumber: '1Z999AA10123456784', usedPrevious: true });

    const aad = Buffer.from('verichar shipping tracking v1|e-1|ups', 'utf8');
    void aad;
    // A legacy row sealed by the old code path under key A: build it with the same AAD the module uses.
    const legacy = legacyTrackingRow(keysA, 'e-1', 'ups', '1Z999AA10123456784');
    assert.equal(shipping.openTrackingNumber(keysA, legacy), '1Z999AA10123456784');
    assert.deepEqual(shipping.openTrackingNumberWithKeyInfo(shipping.deriveTrackingKeys(hex(B), hex(A)), legacy), { trackingNumber: '1Z999AA10123456784', usedPrevious: true });
  });

  it('push tokens: key id header, rotation, and legacy tokens', () => {
    const keys = push.deriveMobilePushKeys(hex(B), hex(A));
    const binding = { deviceId: 'd1', provider: 'fcm', platform: 'android' };
    const s = push.sealPushToken(keys, binding, 'token-123');
    assert.ok(sealedKey.readKeyHeader(s.ciphertext));
    assert.equal(push.openPushToken(keys, binding, s), 'token-123');
    const rotated = push.deriveMobilePushKeys(hex(randomBytes(32)), hex(B));
    assert.equal(push.openPushToken(rotated, binding, s), 'token-123');
    assert.throws(() => push.openPushToken(rotated, { ...binding, deviceId: 'd2' }, s), /push_token_unreadable/);
    const legacy = { ...legacySeal(keys.previous.encKey, 'token-old', Buffer.from('d1:fcm:android', 'utf8')) };
    assert.equal(push.openPushToken(keys, binding, legacy), 'token-old');
  });
});

// Legacy tracking seal, built the way shippingTracking.js sealed before key ids.
function legacyTrackingRow(keys, escrowId, carrier, trackingNumber) {
  const aad = Buffer.from(`${trackingAadPrefix()}|${escrowId}|${carrier}`, 'utf8');
  return { escrowId, carrier, ...legacySeal(keys.encKey, trackingNumber, aad) };
}
function trackingAadPrefix() {
  const fs = require('node:fs');
  const src = fs.readFileSync(require.resolve('../src/shippingTracking.js'), 'utf8');
  const m = /TRACKING_AAD_PREFIX = '([^']+)'/.exec(src);
  return m[1];
}

describe('algorithm labels on release keys', () => {
  it('labels hybrid and classical registrations without changing the signed statement', async () => {
    const hybrid = await kitLib.generateHybridPartyKeyPair();
    const classical = await kitLib.generatePartyKeyPair();
    assert.deepEqual(partyKeys.releaseKeyAlgorithms({ mlKemPublicKey: hybrid.mlKemPublicKey, attestation: 'xaman_signin_memo' }), {
      statementVersion: 1, shareVersion: 3, keyAlg: 'ECDH-ES-P256+ML-KEM-768+HKDF-SHA256+A256GCM', signatureAlg: 'xrpl-account-signature',
    });
    assert.deepEqual(partyKeys.releaseKeyAlgorithms({ attestation: 'wallet_signature' }), {
      statementVersion: 1, shareVersion: 2, keyAlg: 'ECDH-ES-P256+HKDF-SHA256+A256GCM', signatureAlg: 'xrpl-account-signature',
    });
    assert.equal(partyKeys.releaseKeyAlgorithms({ attestation: 'charity_wallet_session' }).signatureAlg, null);
    const wallet = xrpl.Wallet.generate();
    const statement = partyKeys.keyStatement({ needId: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90', role: 'vendor', address: wallet.classicAddress, publicKeyJwk: hybrid.publicKeyJwk, mlKemPublicKey: hybrid.mlKemPublicKey });
    assert.deepEqual(Object.keys(statement).sort(), ['address', 'keyId', 'kind', 'needId', 'network', 'role', 'v']);
    assert.equal(statement.v, 1);
    assert.deepEqual(statement, kitLib.releaseKeyStatement({ needId: statement.needId, role: 'vendor', address: wallet.classicAddress, keyId: statement.keyId, network: statement.network }));
  });
});

describe('hybrid release keys required on Testnet too', () => {
  it('Testnet requires hybrid keys and cannot turn it off', () => {
    assert.equal(resolveRequirePostQuantum({}, 'testnet'), true);
    assert.throws(() => resolveRequirePostQuantum({ REQUIRE_POST_QUANTUM: 'false' }, 'testnet'), /cannot be disabled on Testnet/);
    assert.throws(() => resolveRequirePostQuantum({ REQUIRE_POST_QUANTUM: 'false' }, 'mainnet'), /cannot be disabled on Mainnet/);
  });

  it('a gift already locked to classical keys still opens and releases (compatibility path)', async () => {
    const vendor = await kitLib.generatePartyKeyPair();
    const charity = await kitLib.generatePartyKeyPair();
    const need = { id: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90', vendorAddress: xrpl.Wallet.generate().classicAddress, destinationTag: 7, totalDrops: '1000000' };
    const keys = { vendor: { publicKeyJwk: vendor.publicKeyJwk }, charity: { publicKeyJwk: charity.publicKeyJwk } };
    const kit = await kitLib.createReleaseKit({ need, keys });
    assert.equal(kit.oracleShares[0].v, 2, 'classical share');
    const binding = { condition: kit.condition, needId: need.id, destination: need.vendorAddress, destinationTag: 7, amountDrops: '1000000' };
    // Shape checks without the requirement still accept the old kit, so release paths keep working.
    assert.equal(await kitLib.checkReleaseKitShape(kit, binding, keys), null);
    // New gifts are refused when hybrid keys are required.
    await assert.rejects(kitLib.createReleaseKit({ need, keys, requirePostQuantum: true }), /release_key_not_post_quantum/);
    const half = await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk: charity.privateKeyJwk, vendorKey: keys.vendor });
    const fulfillment = await kitLib.recoverFulfillmentAsVendor({ kit, charityHalf: half, vendorPrivateKeyJwk: vendor.privateKeyJwk, expectedBinding: binding });
    assert.equal(await kitLib.fulfillmentMatchesCondition(fulfillment, kit.condition), true);
  });
});

describe('token escrow prep (off by default)', () => {
  const donor = xrpl.Wallet.generate().classicAddress;
  const vendor = xrpl.Wallet.generate().classicAddress;
  const issuer = 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De';
  const RLUSD = '524C555344000000000000000000000000000000';
  const condition = 'A0258020' + 'AB'.repeat(32) + '810120';
  const nowMs = Date.UTC(2026, 11, 29);
  const params = () => ({ account: donor, destination: vendor, destinationTag: 12, amount: { currency: RLUSD, issuer, value: '25.50' }, condition, cancelAfter: epoch.toXrplTime(nowMs) + 86400, nowMs, controlledAddresses: new Set() });
  const clientWithFlags = (flags) => ({ request: async (req) => { assert.equal(req.command, 'account_info'); return { result: { account_data: { Flags: flags } } }; } });
  const caps = (on) => ({ isEnabled: async (name) => name === 'TokenEscrow' && on });

  it('is off unless TOKEN_ESCROW_ENABLED=true', async () => {
    assert.equal(tokenEscrow.resolveTokenEscrowEnabled({}), false);
    assert.equal(tokenEscrow.resolveTokenEscrowEnabled({ TOKEN_ESCROW_ENABLED: 'false' }), false);
    assert.equal(tokenEscrow.resolveTokenEscrowEnabled({ TOKEN_ESCROW_ENABLED: 'true' }), true);
    assert.throws(() => tokenEscrow.resolveTokenEscrowEnabled({ TOKEN_ESCROW_ENABLED: 'yes' }), /must be "true" or "false"/);
    assert.deepEqual(await tokenEscrow.tokenEscrowAvailability({ client: clientWithFlags(0x40000000), amendments: caps(true), issuer, enabled: false }), { available: false, reason: 'token_escrow_off' });
    await assert.rejects(tokenEscrow.buildTokenEscrowCreate(params(), { client: clientWithFlags(0x40000000), amendments: caps(true), enabled: false }), (e) => e.code === 'token_escrow_off');
  });

  it('needs the TokenEscrow amendment and the issuer lsfAllowTrustLineLocking flag', async () => {
    assert.equal((await tokenEscrow.tokenEscrowAvailability({ client: clientWithFlags(0x40000000), amendments: caps(false), issuer, enabled: true })).reason, 'token_escrow_amendment_disabled');
    assert.equal((await tokenEscrow.tokenEscrowAvailability({ client: clientWithFlags(0x00800000), amendments: caps(true), issuer, enabled: true })).reason, 'issuer_locking_not_allowed');
    assert.equal((await tokenEscrow.tokenEscrowAvailability({ client: { request: async () => { throw new Error('down'); } }, amendments: caps(true), issuer, enabled: true })).reason, 'issuer_locking_not_allowed');
    assert.deepEqual(await tokenEscrow.tokenEscrowAvailability({ client: clientWithFlags(0x40800000), amendments: caps(true), issuer, enabled: true }), { available: true, reason: null });
    assert.equal(tokenEscrow.LSF_ALLOW_TRUST_LINE_LOCKING, 0x40000000);
  });

  it('builds an unsigned issued-currency EscrowCreate and matches the ledger entry', async () => {
    const tx = await tokenEscrow.buildTokenEscrowCreate(params(), { client: clientWithFlags(0x40000000), amendments: caps(true), enabled: true });
    assert.deepEqual(tx, { TransactionType: 'EscrowCreate', Account: donor, Destination: vendor, Amount: { currency: RLUSD, issuer, value: '25.50' }, Condition: condition, CancelAfter: params().cancelAfter, DestinationTag: 12 });
    assert.doesNotThrow(() => xrpl.validate(tx));
    const entry = { ...tx, Amount: { currency: RLUSD, issuer, value: '25.5' } };
    assert.equal(tokenEscrow.tokenEscrowMatches(entry, params()), true);
    assert.equal(tokenEscrow.tokenEscrowMatches({ ...entry, Amount: { currency: RLUSD, issuer, value: '25.51' } }, params()), false);
    assert.equal(tokenEscrow.tokenEscrowMatches({ ...entry, Amount: '25500000' }, params()), false, 'an XRP escrow is not a token gift');
    assert.equal(tokenEscrow.tokenEscrowMatches({ ...entry, DestinationTag: 13 }, params()), false);
    assert.equal(tokenEscrow.tokenEscrowMatches({ ...entry, Destination: donor }, params()), false);
  });

  it('matches only the expected FinishAfter, and no FinishAfter when none is expected', async () => {
    const deps = { client: clientWithFlags(0x40000000), amendments: caps(true), enabled: true };
    const entry = await tokenEscrow.buildTokenEscrowCreate(params(), deps);
    const finishAfter = epoch.toXrplTime(nowMs) + 3600;
    const timed = await tokenEscrow.buildTokenEscrowCreate({ ...params(), finishAfter }, deps);
    const expected = { ...params(), finishAfter };

    assert.equal(tokenEscrow.tokenEscrowMatches(entry, params()), true);
    assert.equal(tokenEscrow.tokenEscrowMatches(timed, expected), true);
    assert.equal(tokenEscrow.tokenEscrowMatches(entry, expected), false, 'expected FinishAfter is missing');
    assert.equal(tokenEscrow.tokenEscrowMatches({ ...timed, FinishAfter: finishAfter + 1 }, expected), false);
    assert.equal(tokenEscrow.tokenEscrowMatches({ ...timed, FinishAfter: finishAfter - 1 }, expected), false);
    for (const value of [0, finishAfter, params().cancelAfter, String(finishAfter), null]) {
      assert.equal(tokenEscrow.tokenEscrowMatches({ ...entry, FinishAfter: value }, params()), false, 'unexpected FinishAfter ' + value);
    }
    assert.equal(tokenEscrow.tokenEscrowMatches({ ...timed, FinishAfter: String(finishAfter) }, expected), false);
    assert.equal(tokenEscrow.tokenEscrowMatches({ ...timed, FinishAfter: null }, expected), false);
    assert.equal(tokenEscrow.tokenEscrowMatches(entry, { ...params(), finishAfter: null }), false);
    assert.equal(tokenEscrow.tokenEscrowMatches({ ...entry, FinishAfter: null }, { ...params(), finishAfter: null }), false);
  });

  it('refuses XRP amounts, bad tokens, and VeriChar-controlled addresses', async () => {
    const deps = { client: clientWithFlags(0x40000000), amendments: caps(true), enabled: true };
    await assert.rejects(tokenEscrow.buildTokenEscrowCreate({ ...params(), amount: '1000000' }, deps), (e) => e.code === 'invalid_amount');
    await assert.rejects(tokenEscrow.buildTokenEscrowCreate({ ...params(), amount: { currency: 'XRP', issuer, value: '1' } }, deps), (e) => e.code === 'invalid_currency');
    await assert.rejects(tokenEscrow.buildTokenEscrowCreate({ ...params(), controlledAddresses: new Set([vendor]) }, deps), (e) => e.code === 'custodial_address_rejected');
    await assert.rejects(tokenEscrow.buildTokenEscrowCreate({ ...params(), fee: '1' }, deps), (e) => e.code === 'unknown_field');
  });
});

describe('Mainnet Credentials policy switch', () => {
  it('Testnet unchanged; Mainnet off unless CREDENTIALS_MAINNET_ENABLED=true', () => {
    assert.equal(credentialsPolicy.credentialsAllowed('testnet', {}), true);
    assert.equal(credentialsPolicy.credentialsAllowed('mainnet', {}), false);
    assert.equal(credentialsPolicy.credentialsAllowed('mainnet', { CREDENTIALS_MAINNET_ENABLED: 'false' }), false);
    assert.equal(credentialsPolicy.credentialsAllowed('mainnet', { CREDENTIALS_MAINNET_ENABLED: 'true' }), true);
    assert.throws(() => credentialsPolicy.resolveCredentialsMainnetEnabled({ CREDENTIALS_MAINNET_ENABLED: 'on' }), /must be "true" or "false"/);
    assert.doesNotThrow(() => credentialsPolicy.assertCredentialsAllowed('testnet', {}));
  });
});

describe('feature switches are validated when the modules load', () => {
  const { spawnSync } = require('node:child_process');
  const load = (module, flag, value) => {
    const env = { ...process.env };
    delete env.TOKEN_ESCROW_ENABLED;
    delete env.CREDENTIALS_MAINNET_ENABLED;
    if (value !== undefined) env[flag] = value;
    const result = spawnSync(process.execPath, ['-e', 'require(process.argv[1]); process.exit(0);', require.resolve(module)], {
      env, encoding: 'utf8', timeout: 30000,
    });
    assert.ifError(result.error);
    return result;
  };

  for (const [module, flag] of [
    ['../src/credentialsPolicy', 'CREDENTIALS_MAINNET_ENABLED'],
    ['../src/tokenEscrow', 'TOKEN_ESCROW_ENABLED'],
  ]) {
    it(flag + ' refuses malformed values at load, including server startup', () => {
      for (const value of ['yes', 'on', '1', 'TRUE']) {
        const r = load(module, flag, value);
        assert.notEqual(r.status, 0, flag + '=' + value);
        assert.ok(r.stderr.includes('SECURITY: ' + flag + ' must be "true" or "false"'), r.stderr);
      }
      for (const value of [undefined, '', 'false', 'true']) {
        const r = load(module, flag, value);
        assert.equal(r.status, 0, r.stderr);
      }
      const boot = load('../src/server', flag, 'yes');
      assert.notEqual(boot.status, 0);
      assert.ok(boot.stderr.includes('SECURITY: ' + flag + ' must be "true" or "false"'), boot.stderr);
    });
  }
});
