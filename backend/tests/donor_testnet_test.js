'use strict';

/**
 * Live XRPL Testnet: the donor side end to end, checked against the validated ledger.
 * Runs only when RUN_LIVE_TESTNET=1. One faucet request (tests/helpers/testnetFaucet.js).
 *   RUN_LIVE_TESTNET=1 node --test tests/donor_testnet_test.js
 * Optional: DONOR_E2E_REPORT=/path/report.json writes the transaction hashes.
 *
 * The donor's wallet is simulated by signing locally with a Testnet key held only by this
 * test; the API never sees it. The API prepares unsigned transactions only.
 *
 * 0. Oracles: two stand-in oracles each make their own key pair with the oracle tool
 *    (npm run oracle:keys -- keygen) in their own folder; the API is given only the two
 *    public keys. (Real independent oracle operators are not engaged yet.)
 * 1. Gift tag enforcement: the vendor turns on "require destination tag" with the
 *    unsigned AccountSet from the vendor-account route; an untagged EscrowCreate to the
 *    vendor then fails on the ledger with tecDST_TAG_NEEDED.
 * 2. Release: the donor's device makes the release kit exactly as the donate page does
 *    (releaseKit.createReleaseKit: condition, fulfillment sealed, key split 2-of-2, each
 *    share encrypted to one oracle), starts a gift (manual), signs the unsigned EscrowCreate
 *    (gift tag, need memo, the device's own condition, LastLedgerSequence), and the API links
 *    it from the validated ledger only because its Condition is the one registered. The
 *    vendor proves delivery, the charity confirms, each oracle fetches the public kit and
 *    opens only its own share (checking the escrow on the validated ledger first), and the
 *    release recovers the fulfillment from the kit and both shares and submits EscrowFinish.
 * 3. Refund: a donor gift whose refund window has passed is returned with the refund
 *    package from "my gifts", signed by the donor; the API records it from the ledger.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient, xrpl } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const kitLib = require('../src/releaseKit');
const { parseOracleConfig } = require('../src/oracleConfig');
const { keygen, openShare } = require('../src/oracleKeys');
const { fulfillmentFromEnv, releaseFromPackage } = require('../src/releaseEscrow');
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
  let custodian;
  let server;
  let base;
  let token;
  let tmp;
  let oracles;
  const hashes = {};
  const kits = {};

  /** What the donate page does in the donor's browser: make the release kit on the device. */
  async function deviceKit(need) {
    const listed = (await call('GET', '/v1/donor/needs')).body;
    const row = listed.needs.find((n) => n.id === need.id);
    return kitLib.createReleaseKit({
      need: { id: row.id, vendorAddress: row.vendor.address, destinationTag: row.destinationTag, totalDrops: row.totalDrops },
      oracles: listed.giving.oracles,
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
        description: 'Live Testnet donor check.', listingExpiresAt: new Date(Date.now() + 2 * DAY).toISOString(), cancelAfterDays: 1,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    return r.body.need;
  }

  async function finishGift(giftId, txHash) {
    for (let i = 0; i < 10; i += 1) {
      const r = await call('POST', `/v1/donor/gifts/${giftId}/finish`, { body: { txHash } });
      if (r.status !== 202) return r;
      await sleep(3000);
    }
    throw new Error('the gift never appeared on the validated ledger');
  }

  before(async () => {
    client = await connectClient();
    [donor, charity, vendor, custodian] = await fundTestWallets(client, 4);
    // 0. Two stand-in oracles, each with its own key pair in its own folder.
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-donor-live-'));
    const a = await keygen({ out: path.join(tmp, 'oracle-a') });
    const b = await keygen({ out: path.join(tmp, 'oracle-b') });
    oracles = parseOracleConfig(JSON.stringify([
      { id: 'oracle-a', name: 'Testnet oracle A', publicKeyJwk: a.publicKeyJwk },
      { id: 'oracle-b', name: 'Testnet oracle B', publicKeyJwk: b.publicKeyJwk },
    ]));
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
      oracles,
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
      donor: donor?.classicAddress, charity: charity?.classicAddress, vendor: vendor?.classicAddress, custodian: custodian?.classicAddress,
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

  it('release: the donor device makes the lock, the gift is linked by its tag and condition, and both oracles release it', async () => {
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

    const onLedger = await client.request({ command: 'tx', transaction: sent.hash });
    const created = onLedger.result.tx_json || onLedger.result;
    assert.equal(created.DestinationTag, need.destinationTag);
    assert.deepEqual(readNeedMemo(created.Memos), { needId: need.id });
    assert.equal(created.Condition, kit.condition, 'the validated EscrowCreate carries the device condition');

    const linked = await finishGift(start.body.gift.id, sent.hash);
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    assert.equal(linked.body.escrow.matchMethod, 'destination_tag');
    const escrowId = linked.body.gift.escrowId;
    const sequence = linked.body.escrow.sequence;

    const p = await call('POST', `/v1/deliveries/escrows/${escrowId}/proofs`, {
      body: { evidence: [{ kind: 'invoice', sha256: sha('Invoice 2001: 2 blankets') }, { kind: 'photo', sha256: sha('blankets photo') }], deliveredAt: new Date(Date.now() - 3600_000).toISOString() },
    });
    assert.equal(p.status, 201, JSON.stringify(p.body));
    const pf = await call('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { body: { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) } });
    assert.equal(pf.status, 200, JSON.stringify(pf.body));
    const s = await call('POST', `/v1/charity/deliveries/${pf.body.proof.id}/decision`, { auth: token, body: { decision: 'confirm' } });
    assert.equal(s.status, 201, JSON.stringify(s.body));
    const confirmed = await call('POST', `/v1/charity/deliveries/signatures/${s.body.requestId}/finish`, {
      auth: token, body: { requestSecret: s.body.requestSecret, signature: signStatement(s.body.statement, charity.seed) },
    });
    assert.equal(confirmed.status, 200, JSON.stringify(confirmed.body));
    const pkg = confirmed.body.proof.releasePackage;
    assert.equal(pkg.escrow.destination_tag, need.destinationTag);

    assert.equal(pkg.escrow.amount_drops, String(need.totalDrops));

    // Each oracle fetches the public kit and opens only its own share, on its own machine,
    // after checking the kit, the release package, and the escrow on the validated ledger.
    const published = await call('GET', `/v1/custody/release-kits/${tx.Condition}`);
    assert.equal(published.status, 200, JSON.stringify(published.body));
    assert.deepEqual(published.body.sealedEnvelope, kit.sealedEnvelope);
    const kitFile = path.join(tmp, 'release-kit.json');
    fs.writeFileSync(kitFile, JSON.stringify(published.body));
    const shareFiles = [];
    for (const id of ['oracle-a', 'oracle-b']) {
      const out = path.join(tmp, `${id}-share.json`);
      await openShare({ keyFile: path.join(tmp, id, 'private-key.jwk.json'), oracleId: id, kit: published.body, releasePackage: pkg, out, client });
      shareFiles.push(out);
    }
    const fulfillment = fulfillmentFromEnv({ ESCROW_ENVELOPE_FILE: kitFile, ESCROW_KEY_SHARE_FILES: shareFiles.join(',') }, pkg.unsigned_escrow_finish, pkg);
    const vendorBefore = await balance(client, vendor.classicAddress);
    const released = await releaseFromPackage({ client, wallet: custodian, releasePackage: JSON.parse(JSON.stringify(pkg)), fulfillment });
    assert.equal(released.result, 'tesSUCCESS');
    hashes.release_escrow_finish = released.hash;
    assert.equal(await escrowOnLedger(client, donor.classicAddress, sequence), false);
    assert.equal(await balance(client, vendor.classicAddress) - vendorBefore, BigInt(need.totalDrops), 'vendor paid exactly the listed drops');

    const check = await call('POST', `/v1/deliveries/escrows/${escrowId}/check`, { body: { txHash: released.hash } });
    assert.equal(check.body.escrow.status, 'released', JSON.stringify(check.body));
    const mine = await call('GET', `/v1/donor/gifts?account=${donor.classicAddress}`);
    const gift = mine.body.gifts.find((g) => g.escrow.id === escrowId);
    assert.equal(gift.escrow.status, 'released');
    assert.equal(gift.timeline.find((t) => t.key === 'released').explorerUrl, `https://testnet.xrpl.org/transactions/${released.hash}`);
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
    const linked = await finishGift(start.body.gift.id, sent.hash);
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    const escrowId = linked.body.gift.escrowId;

    let refund = (await call('GET', `/v1/donor/gifts?account=${donor.classicAddress}`)).body.gifts.find((g) => g.escrow.id === escrowId).refund;
    assert.equal(refund.available, false);
    for (let i = 0; i < 30; i += 1) {
      const l = await client.request({ command: 'ledger', ledger_index: 'validated' });
      if (l.result.ledger.close_time > shortWindow.CancelAfter) break;
      await sleep(4000);
    }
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
