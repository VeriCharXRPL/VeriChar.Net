'use strict';

/**
 * Live XRPL Testnet: the donor side end to end, checked against the validated ledger.
 * Runs only when RUN_LIVE_TESTNET=1. One faucet request (tests/helpers/testnetFaucet.js).
 *   RUN_LIVE_TESTNET=1 node --test tests/donor_testnet_test.js
 * Optional: DONOR_E2E_REPORT=/path/report.json writes the transaction hashes.
 *
 * The test signs locally as the donor's wallet, using a Testnet key held only by this
 * test; the API never sees it. The API prepares unsigned transactions only.
 *
 * 0. Own oracle (Q1, rule book R10/R35): for each need, the vendor and the charity each make
 *    their own release key pair with the party tool (npm run oracle:keys -- keygen) in their
 *    own folder and register only the public key, signed by their XRPL wallet. There is no
 *    release condition pool and no global oracle list.
 * 1. Gift tag enforcement: the vendor turns on "require destination tag" with the
 *    unsigned AccountSet from the vendor-account route; an untagged EscrowCreate to the
 *    vendor then fails on the ledger with tecDST_TAG_NEEDED.
 * 2. Release: the donor's device makes the release kit exactly as the donate page does
 *    (releaseKit.createReleaseKit: condition, fulfillment sealed, key split 2-of-2, one share
 *    encrypted to the need's vendor key and one to its charity key), starts a gift (manual),
 *    signs the unsigned EscrowCreate (gift tag, need memo, the device's own condition,
 *    LastLedgerSequence), and the API links it from the validated ledger only because its
 *    Condition is the one registered. The vendor proves delivery, the charity confirms and
 *    re-locks its half to the vendor key on its own machine (R35), and the vendor's
 *    auto-release engine (releaseEngine.js, on the vendor's machine) recovers the fulfillment
 *    and submits EscrowFinish with no manual step (R36, R37).
 * 3. Refund: a donor gift whose refund window has passed is returned with the refund
 *    package from "my gifts", signed by the donor; the API records it from the ledger.
 */

const { locationBody } = require('./helpers/locationFixture');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient, xrpl } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const { fetchValidatedTx } = require('./helpers/testnetLookup');
const kitLib = require('../src/releaseKit');
const { keygen, registrationBody, charityHalfBody } = require('../src/oracleKeys');
const { createReleaseEngine, createHttpApi } = require('../src/releaseEngine');
const { fullSession } = require('./helpers/accountSession');
const { readNeedMemo } = require('../src/needMemo');
const { signStatement } = require('../src/signStatement');
const { signOwnershipChallenge } = require('../src/walletProof');
const { createApiServer } = require('../src/api');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');

const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const DATA_KEY = Buffer.alloc(32, 5).toString('hex');
const CODE_HASH = 'f'.repeat(40);
const DAY = 86400 * 1000;
const sha = (t) => createHash('sha256').update(t).digest('hex');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function balance(client, account) {
  const r = await client.request({ command: 'account_info', account, ledger_index: 'validated' });
  return BigInt(r.result.account_data.Balance);
}

async function escrowOnLedger(client, owner, seq) {
  try {
    await client.request({ command: 'ledger_entry', escrow: { owner, seq }, ledger_index: 'validated' });
    return true;
  } catch (error) {
    if (error?.data?.error === 'entryNotFound') return false;
    throw error;
  }
}

/** What the donor's own wallet does: fill in fee and sequence, sign, submit. */
async function walletSignAndSubmit(client, wallet, unsignedTx) {
  const prepared = await client.autofill({ ...unsignedTx, Account: wallet.classicAddress });
  const signed = wallet.sign(prepared);
  const out = await client.submitAndWait(signed.tx_blob);
  return { prepared, hash: String(out.result.hash || signed.hash).toUpperCase(), result: out.result.meta?.TransactionResult };
}

describe('donor side on live Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1', timeout: 900_000 }, () => {
  let client;
  let donor;
  let charity;
  let vendor;
  let server;
  let base;
  let token;
  let tmp;
  let parties;
  const hashes = {};
  const kits = {};

  /** What the donate page does in the donor's browser: make the release kit on the device. */
  async function deviceKit(need) {
    const listed = (await call('GET', '/v1/donor/needs')).body;
    const row = listed.needs.find((n) => n.id === need.id);
    return kitLib.createReleaseKit({
      need: { id: row.id, vendorAddress: row.vendor.address, destinationTag: row.destinationTag, totalDrops: row.totalDrops },
      keys: { vendor: row.releaseKeys.vendor, charity: row.releaseKeys.charity },
    });
  }
  const kitBody = (kit) => ({ condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares });

  const call = async (method, p, { body, auth } = {}) => {
    const response = await fetch(base + p, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(auth ? { authorization: `Bearer ${auth}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };

  async function publishNeed(item) {
    const r = await call('POST', '/v1/charity/needs', {
      auth: token,
      body: {
        item, quantity: 2, unitPriceXrp: '0.6', vendorName: 'Testnet Vendor', vendorAddress: vendor.classicAddress,
        description: 'Live Testnet donor check.', listingExpiresAt: new Date(Date.now() + 5 * DAY).toISOString(), cancelAfterDays: 5,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const need = r.body.need;
    // Each party registers its own public release key for this need, signed by its wallet.
    for (const [role, wallet] of [['vendor', vendor], ['charity', charity]]) {
      const { body: signed } = registrationBody({ needId: need.id, role, publicKeyJwk: parties[role].publicKeyJwk, mlKemPublicKey: parties[role].mlKemPublicKey, wallet });
      const k = await call('POST', `/v1/custody/needs/${need.id}/release-keys`, { body: { ...signed, keyProtection: 'zk_vault' } });
      assert.equal(k.status, 201, JSON.stringify(k.body));
    }
    return need;
  }

  async function finishGift(giftId, txHash, requestSecret) {
    for (let i = 0; i < 10; i += 1) {
      const r = await call('POST', `/v1/donor/gifts/${giftId}/finish`, { body: { txHash, requestSecret } });
      if (r.status !== 202) return r;
      await sleep(3000);
    }
    throw new Error('the gift never appeared on the validated ledger');
  }

  before(async () => {
    client = await connectClient();
    [donor, charity, vendor] = await fundTestWallets(client, 3);
    // 0. The vendor and the charity each make their own release key pair in their own folder.
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-donor-live-'));
    parties = {
      vendor: await keygen({ out: path.join(tmp, 'vendor') }),
      charity: await keygen({ out: path.join(tmp, 'charity') }),
    };
    const privateKey = (role) => JSON.parse(fs.readFileSync(path.join(tmp, role, 'private-key.jwk.json'), 'utf8'));
    parties.vendor.privateKeyJwk = privateKey('vendor');
    parties.charity.privateKeyJwk = privateKey('charity');
    const apps = createFakeApplicationStore();
    server = createApiServer({
      tokenRecords: [],
      applicationStore: apps,
      applicationDataKey: DATA_KEY,
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) }),
      resolveCharity: (id) => apps.getForReview(id),
      deliveryStore: createMemoryDeliveryStore(),
      donorStore: createMemoryDonorStore(),
      xamanClient: null,
      codeHash: CODE_HASH,
      rateLimiter: null,
      railsEnv: {},
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;
    const applied = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Testnet Donor Check', contactName: 'Ops', contactEmail: 'ops@example.org', taxId: '12-3456789',
        xrplAccount: charity.classicAddress, publicListing: true, publicSummary: 'Testnet check.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(applied.status, 201);
    Object.assign(apps.rows.get(applied.body.application.id), { status: 'verified', public_name: 'Testnet Donor Check' });
    const c = await call('POST', '/v1/wallet-proof/challenge', { body: { address: charity.classicAddress, ein: '123456789' } });
    const session = await call('POST', '/v1/charity/session', { body: { challenge: c.body.challenge, ...signOwnershipChallenge(c.body.challenge, charity) } });
    assert.equal(session.status, 201);
    token = session.body.session.token;

  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (client?.isConnected()) await client.disconnect();
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
    const report = { network: 'testnet', explorer: 'https://testnet.xrpl.org/transactions/', accounts: {
      donor: donor?.classicAddress, charity: charity?.classicAddress, vendor: vendor?.classicAddress,
    }, conditions: kits, transactions: hashes };
    console.log(`donor e2e: ${JSON.stringify(report)}`);
    if (process.env.DONOR_E2E_REPORT) fs.writeFileSync(process.env.DONOR_E2E_REPORT, `${JSON.stringify(report, null, 2)}\n`);
  });

  it('gift tags: with "require destination tag" on, the ledger refuses an untagged gift to the vendor', async () => {
    const need = await publishNeed('Testnet need: socks');
    const before = await call('GET', `/v1/deliveries/needs/${need.id}/vendor-account`);
    assert.equal(before.status, 200, JSON.stringify(before.body));
    assert.equal(before.body.requireDestTag, false);
    assert.deepEqual(before.body.requireDestTx, { TransactionType: 'AccountSet', Account: vendor.classicAddress, SetFlag: 1 });
    const set = await walletSignAndSubmit(client, vendor, before.body.requireDestTx); // the vendor's own wallet
    assert.equal(set.result, 'tesSUCCESS');
    hashes.vendor_require_dest_account_set = set.hash;
    const info = await client.request({ command: 'account_info', account: vendor.classicAddress, ledger_index: 'validated' });
    assert.equal(info.result.account_data.Flags & 0x00020000, 0x00020000, 'lsfRequireDestTag is set');
    const after = await call('GET', `/v1/deliveries/needs/${need.id}/vendor-account`);
    assert.deepEqual([after.body.requireDestTag, after.body.requireDestTx], [true, null]);

    const untagged = await walletSignAndSubmit(client, donor, {
      TransactionType: 'EscrowCreate', Destination: vendor.classicAddress, Amount: String(need.totalDrops),
      CancelAfter: xrpl.unixTimeToRippleTime(Date.now()) + 3600,
      Condition: (await deviceKit(need)).condition,
    });
    assert.equal(untagged.result, 'tecDST_TAG_NEEDED');
    hashes.untagged_escrow_create_refused = untagged.hash;
  });

  it('release: the donor device makes the lock, the gift is linked by its tag and condition, and the vendor engine releases it automatically once the charity half arrives', async () => {
    const need = await publishNeed('Testnet need: blankets');
    const listed = await call('GET', '/v1/donor/needs');
    assert.equal(listed.body.giving.available, true);
    assert.equal(listed.body.giving.releaseLock, 'made_on_donor_device');
    assert.equal(listed.body.needs.find((n) => n.id === need.id).destinationTag, need.destinationTag);

    const kit = await deviceKit(need);
    kits.release = kit.condition;
    const start = await call('POST', `/v1/donor/needs/${need.id}/gifts`, { body: { method: 'manual', account: donor.classicAddress, ...kitBody(kit) } });
    assert.equal(start.status, 201, JSON.stringify(start.body));
    const tx = start.body.unsignedTx;
    assert.equal(tx.Condition, kit.condition, 'the donor device condition');
    assert.equal(tx.DestinationTag, need.destinationTag);
    assert.ok(Number.isInteger(tx.LastLedgerSequence));
    const sent = await walletSignAndSubmit(client, donor, tx);
    assert.equal(sent.result, 'tesSUCCESS');
    assert.equal(sent.prepared.LastLedgerSequence, tx.LastLedgerSequence, 'the wallet kept the deadline');
    hashes.release_escrow_create = sent.hash;

    const onLedger = await fetchValidatedTx(client, { command: 'tx', transaction: sent.hash });
    assert.equal(onLedger.result.validated, true);
    const created = onLedger.result.tx_json || onLedger.result;
    assert.equal(created.DestinationTag, need.destinationTag);
    assert.deepEqual(readNeedMemo(created.Memos), { needId: need.id });
    assert.equal(created.Condition, kit.condition, 'the validated EscrowCreate carries the device condition');

    const linked = await finishGift(start.body.gift.id, sent.hash, start.body.requestSecret);
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    assert.equal(linked.body.escrow.matchMethod, 'destination_tag');
    const escrowId = linked.body.gift.escrowId;
    const sequence = linked.body.escrow.sequence;

    const p = await call('POST', `/v1/deliveries/escrows/${escrowId}/proofs`, {
      body: { evidence: [{ kind: 'invoice', sha256: sha('Invoice 2001: 2 blankets') }, { kind: 'photo', sha256: sha('blankets photo') }], deliveredAt: new Date(Date.now() - 3600_000).toISOString(), location: locationBody() },
    });
    assert.equal(p.status, 201, JSON.stringify(p.body));
    const pf = await call('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { body: { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) } });
    assert.equal(pf.status, 200, JSON.stringify(pf.body));
    const s = await call('POST', `/v1/charity/deliveries/${pf.body.proof.id}/decision`, { auth: token, body: { decision: 'confirm', location: locationBody() } });
    assert.equal(s.status, 201, JSON.stringify(s.body));
    const confirmed = await call('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, {
      auth: token, body: { requestSecret: s.body.requestSecret, signature: signStatement(s.body.statement, charity.seed) },
    });
    assert.equal(confirmed.status, 200, JSON.stringify(confirmed.body));
    const pkg = confirmed.body.proof.releasePackage;
    assert.equal(pkg.escrow.destination_tag, need.destinationTag);

    assert.equal(pkg.escrow.amount_drops, String(need.totalDrops));

    // The charity re-locks its half to the vendor key on its own machine and signs it (R35).
    const kitUrl = `/v1/custody/release-kits/${tx.Condition}`;
    const published = await call('GET', kitUrl);
    assert.equal(published.status, 200, JSON.stringify(published.body));
    assert.deepEqual(published.body.sealedEnvelope, kit.sealedEnvelope);
    assert.equal(published.body.release.state, 'waiting_for_charity_half');
    const half = await charityHalfBody({
      kit: published.body, vendorKey: { publicKeyJwk: parties.vendor.publicKeyJwk, mlKemPublicKey: parties.vendor.mlKemPublicKey }, charityPrivateKeyJwk: parties.charity.privateKeyJwk, wallet: charity,
    });
    const relocked = await call('POST', `${kitUrl}/charity-half`, { body: half.body });
    assert.equal(relocked.status, 201, JSON.stringify(relocked.body));

    // The vendor's auto-release engine (its own machine, its own wallet and release key)
    // sees the gift ready and releases it: no manual step, VeriChar never sees the fulfillment.
    const vendorBefore = await balance(client, vendor.classicAddress);
    const vendorSession = (await fullSession(base, 'vendor', vendor, () => Date.now())).token;
    const engine = createReleaseEngine({ api: createHttpApi(base, undefined, { accountSession: vendorSession }), client, wallet: vendor, vendorPrivateKeyJwk: parties.vendor.privateKeyJwk, log: () => {} });
    const results = await engine.runOnce();
    const released = results.find((r) => r.condition === tx.Condition);
    assert.equal(released?.outcome, 'released', JSON.stringify(results));
    hashes.release_escrow_finish = released.txHash;
    assert.equal(await escrowOnLedger(client, donor.classicAddress, sequence), false);
    const finishTx = await fetchValidatedTx(client, { command: 'tx', transaction: released.txHash });
    assert.equal(finishTx.result.validated, true);
    const finishJson = finishTx.result.tx_json || finishTx.result;
    assert.equal(finishJson.TransactionType, 'EscrowFinish');
    assert.equal(finishJson.Condition, kit.condition);
    const fee = BigInt(finishJson.Fee);
    assert.equal(await balance(client, vendor.classicAddress) - vendorBefore, BigInt(need.totalDrops) - fee, 'vendor paid exactly the listed drops, less its own finish fee');
    assert.equal((await call('GET', kitUrl)).body.release.state, 'released');
    assert.deepEqual((await engine.runOnce()).filter((r) => r.condition === tx.Condition && r.outcome === 'released'), [], 'idempotent: never submitted twice');

    const check = await call('POST', `/v1/deliveries/escrows/${escrowId}/check`, { body: { txHash: released.txHash } });
    assert.equal(check.body.escrow.status, 'released', JSON.stringify(check.body));
    const mine = await call('GET', `/v1/donor/gifts?account=${donor.classicAddress}`);
    const gift = mine.body.gifts.find((g) => g.escrow.id === escrowId);
    assert.equal(gift.escrow.status, 'released');
    assert.equal(gift.timeline.find((t) => t.key === 'released').explorerUrl, `https://testnet.xrpl.org/transactions/${released.txHash}`);
    assert.equal(gift.refund.available, false);
  });

  it('refund: after the refund window, the donor signs the refund package from "my gifts"', async () => {
    const need = await publishNeed('Testnet need: lanterns');
    const kit = await deviceKit(need);
    kits.refund = kit.condition;
    const start = await call('POST', `/v1/donor/needs/${need.id}/gifts`, { body: { method: 'manual', account: donor.classicAddress, ...kitBody(kit) } });
    assert.equal(start.status, 201, JSON.stringify(start.body));
    // The donor's wallet may choose a shorter refund window than the need allows (never a
    // longer one); here 20 seconds so the test can watch it open.
    const shortWindow = { ...start.body.unsignedTx, CancelAfter: xrpl.unixTimeToRippleTime(Date.now()) + 20 };
    const sent = await walletSignAndSubmit(client, donor, shortWindow);
    assert.equal(sent.result, 'tesSUCCESS');
    hashes.refund_escrow_create = sent.hash;
    const linked = await finishGift(start.body.gift.id, sent.hash, start.body.requestSecret);
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    const escrowId = linked.body.gift.escrowId;

    let refund = (await call('GET', `/v1/donor/gifts?account=${donor.classicAddress}`)).body.gifts.find((g) => g.escrow.id === escrowId).refund;
    assert.equal(refund.available, false);
    for (let i = 0; i < 30; i += 1) {
      const l = await client.request({ command: 'ledger', ledger_index: 'validated' });
      if (l.result.ledger.close_time > shortWindow.CancelAfter) break;
      await sleep(4000);
    }
    // Pad by 2s so local wall clock never trails the validated Testnet ledger close_time (~0.4s skew).
    await sleep(2000);
    refund = (await call('GET', `/v1/donor/gifts?account=${donor.classicAddress}`)).body.gifts.find((g) => g.escrow.id === escrowId).refund;
    assert.equal(refund.available, true, JSON.stringify(refund));
    const donorBefore = await balance(client, donor.classicAddress);
    const cancelled = await walletSignAndSubmit(client, donor, refund.unsigned_escrow_cancel);
    assert.equal(cancelled.result, 'tesSUCCESS');
    hashes.refund_escrow_cancel = cancelled.hash;
    const fee = BigInt(cancelled.prepared.Fee);
    assert.equal(await balance(client, donor.classicAddress) - donorBefore, BigInt(need.totalDrops) - fee, 'donor refunded in full (less the network fee)');
    const check = await call('POST', `/v1/deliveries/escrows/${escrowId}/check`, { body: { txHash: cancelled.hash } });
    assert.equal(check.body.escrow.status, 'refunded', JSON.stringify(check.body));
    const mine = (await call('GET', `/v1/donor/gifts?account=${donor.classicAddress}`)).body.gifts.find((g) => g.escrow.id === escrowId);
    assert.equal(mine.timeline.at(-1).key, 'refunded');
  });
});
