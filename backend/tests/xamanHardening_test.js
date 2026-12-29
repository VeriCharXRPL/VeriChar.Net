'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const xrpl = require('xrpl');
const { verifySignedSignIn, verifySignedTxPayload } = require('../src/xamanSignIn');
const { inspectEscrowCreateTx, readEscrowCreateTx } = require('../src/deliveryLedger');
const { matchEscrow } = require('../src/deliveryConfirmation');
const { createMemoryDonorStore } = require('../src/donorStore');

const UUID = '11111111-2222-4333-8444-555555555555';
const HASH = 'A'.repeat(64);
const DONOR = xrpl.Wallet.generate().address;
const OTHER = xrpl.Wallet.generate().address;
const VENDOR = xrpl.Wallet.generate().address;

describe('Xaman payload hardening (verifySignedSignIn & verifySignedTxPayload)', () => {
  it('verifySignedSignIn treats meta.cancelled as rejected and bounds opened-expired by server TTL', () => {
    const base = {
      meta: { exists: true, uuid: UUID, resolved: false, signed: false, expired: false, app_opened: true },
      payload: { tx_type: 'SignIn' },
      response: {},
    };
    const cancelled = verifySignedSignIn({ ...base, meta: { ...base.meta, cancelled: true } }, { payloadUuid: UUID, message: 'hi' });
    assert.equal(cancelled.state, 'rejected');

    const nowMs = Date.UTC(2026, 11, 29, 8, 0, 0);
    const openedExpiredBeforeTtl = verifySignedSignIn(
      { ...base, meta: { ...base.meta, expired: true, app_opened: true } },
      { payloadUuid: UUID, message: 'hi', expiresAtMs: nowMs + 60_000, nowMs }
    );
    assert.equal(openedExpiredBeforeTtl.state, 'pending');

    const openedExpiredAfterTtl = verifySignedSignIn(
      { ...base, meta: { ...base.meta, expired: true, app_opened: true } },
      { payloadUuid: UUID, message: 'hi', expiresAtMs: nowMs - 1, nowMs }
    );
    assert.equal(openedExpiredAfterTtl.state, 'expired');

    const unopenedExpired = verifySignedSignIn(
      { ...base, meta: { ...base.meta, expired: true, app_opened: false } },
      { payloadUuid: UUID, message: 'hi', expiresAtMs: nowMs + 60_000, nowMs }
    );
    assert.equal(unopenedExpired.state, 'expired');
  });

  it('verifySignedTxPayload catches cancelled, wrong network, wrong account, and XRPL dispatch failures', () => {
    const mk = (meta = {}, response = {}) => ({
      meta: { exists: true, uuid: UUID, resolved: true, signed: true, expired: false, app_opened: true, ...meta },
      payload: { tx_type: 'EscrowCreate' },
      response: { txid: HASH, account: DONOR, dispatched_nodetype: 'TESTNET', dispatched_result: 'tesSUCCESS', ...response },
    });

    assert.deepEqual(
      verifySignedTxPayload(mk({ resolved: false, signed: false, cancelled: true }), { payloadUuid: UUID }),
      { state: 'declined' }
    );
    assert.deepEqual(
      verifySignedTxPayload(mk({}, { dispatched_nodetype: 'MAINNET' }), { payloadUuid: UUID, expectedNetwork: 'TESTNET' }),
      { state: 'wrong_network', dispatchedNetwork: 'MAINNET' }
    );
    assert.deepEqual(
      verifySignedTxPayload(mk({}, { account: OTHER }), { payloadUuid: UUID, expectedAccount: DONOR, expectedNetwork: 'TESTNET' }),
      { state: 'wrong_account', account: OTHER }
    );
    assert.deepEqual(
      verifySignedTxPayload(mk({}, { dispatched_result: 'tecINSUFFICIENT_RESERVE' }), { payloadUuid: UUID, expectedNetwork: 'TESTNET' }),
      { state: 'tx_failed', txResult: 'tecINSUFFICIENT_RESERVE', hash: HASH }
    );
    assert.deepEqual(
      verifySignedTxPayload(mk({}, { dispatched_result: 'tefPAST_SEQ', txid: '' }), { payloadUuid: UUID, expectedNetwork: 'TESTNET' }),
      { state: 'tx_failed', txResult: 'tefPAST_SEQ', hash: null }
    );
    // terQUEUED is temporary and may still validate on ledger
    assert.deepEqual(
      verifySignedTxPayload(mk({}, { dispatched_result: 'terQUEUED' }), { payloadUuid: UUID, expectedNetwork: 'TESTNET' }),
      { hash: HASH }
    );
    assert.deepEqual(
      verifySignedTxPayload(mk(), { payloadUuid: UUID, expectedAccount: DONOR, expectedNetwork: 'TESTNET' }),
      { hash: HASH }
    );
  });
});

describe('Ledger EscrowCreate inspection and FinishAfter guard', () => {
  it('inspectEscrowCreateTx distinguishes pending, validated tec failure, wrong tx type, and tesSUCCESS', async () => {
    const fakeClient = (result, err) => ({
      async request() {
        if (err) throw err;
        return { result };
      },
    });

    assert.deepEqual(await inspectEscrowCreateTx(fakeClient(null, { data: { error: 'txnNotFound' } }), HASH), { status: 'pending' });
    assert.deepEqual(await inspectEscrowCreateTx(fakeClient({ validated: false, tx_json: { TransactionType: 'EscrowCreate' }, meta: {} }), HASH), { status: 'pending' });
    assert.deepEqual(
      await inspectEscrowCreateTx(fakeClient({
        validated: true, hash: HASH,
        tx_json: { TransactionType: 'EscrowCreate', Account: DONOR, Sequence: 42 },
        meta: { TransactionResult: 'tecINSUFFICIENT_RESERVE' },
      }), HASH),
      { status: 'failed', result: 'tecINSUFFICIENT_RESERVE', hash: HASH, owner: DONOR, destination: undefined, destinationTag: null, condition: null }
    );
    assert.equal(
      await readEscrowCreateTx(fakeClient({
        validated: true, hash: HASH,
        tx_json: { TransactionType: 'EscrowCreate', Account: DONOR, Sequence: 42 },
        meta: { TransactionResult: 'tecINSUFFICIENT_RESERVE' },
      }), HASH),
      null
    );
    assert.deepEqual(
      await inspectEscrowCreateTx(fakeClient({
        validated: true, hash: HASH,
        tx_json: { TransactionType: 'Payment', Account: DONOR, Sequence: 42 },
        meta: { TransactionResult: 'tesSUCCESS' },
      }), HASH),
      { status: 'not_escrow_create', hash: HASH }
    );
    assert.deepEqual(
      await inspectEscrowCreateTx(fakeClient({
        validated: true, hash: HASH,
        tx_json: { TransactionType: 'EscrowCreate', Account: DONOR, Sequence: 42 },
        meta: { TransactionResult: 'tesSUCCESS' },
      }), HASH),
      { status: 'ok', owner: DONOR, destination: undefined, destinationTag: null, condition: null, sequence: 42, hash: HASH }
    );
  });

  it('matchEscrow rejects an EscrowCreate with an unexpected FinishAfter', () => {
    const now = Date.UTC(2026, 11, 29, 8, 0, 0);
    const need = {
      id: 'need-1',
      vendorAddress: VENDOR,
      destinationTag: 1001,
      totalDrops: '10000000',
      cancelAfterDays: 30,
      listingExpiresAt: new Date(now + 7 * 86400 * 1000).toISOString(),
      publishedAt: new Date(now - 3600 * 1000).toISOString(),
    };
    const facts = {
      owner: DONOR,
      sequence: 7,
      destination: VENDOR,
      destinationTag: 1001,
      amount: '10000000',
      condition: 'A0258020' + 'AB'.repeat(32) + '810120',
      cancelAfter: xrpl.unixTimeToRippleTime(now) + 15 * 86400,
      finishAfter: xrpl.unixTimeToRippleTime(now) + 86400,
      createdAt: new Date(now).toISOString(),
      needMemo: { needId: 'need-1' },
    };
    assert.equal(matchEscrow(facts, need).reason, 'escrow_has_finish_after');
    assert.equal(matchEscrow({ ...facts, finishAfter: null }, need).reason, null);
  });
});

describe('Reservation release prevents 15-minute lockout on failed/declined Xaman starts', () => {
  it('releaseReservation immediately frees the need for retry', async () => {
    let clock = Date.UTC(2026, 11, 29, 8, 0, 0);
    const store = createMemoryDonorStore({ now: () => clock });
    const req1 = await store.startRequest({
      id: UUID,
      needId: 'need-lock',
      condition: 'A0258020' + '11'.repeat(32) + '810120',
      sealedEnvelope: { v: 1 },
      oracleShares: [],
      destination: VENDOR,
      destinationTag: 1001,
      amountDrops: '10000000',
      cancelAfter: 900000000,
      method: 'xaman',
      donorAccount: DONOR,
      expiresAt: clock + 15 * 60_000,
    }, clock);
    assert.equal(req1.status, 'started');

    // Second start while active is blocked
    const blocked = await store.startRequest({
      id: '22222222-2222-4333-8444-555555555555',
      needId: 'need-lock',
      condition: 'A0258020' + '22'.repeat(32) + '810120',
      sealedEnvelope: { v: 1 },
      oracleShares: [],
      destination: VENDOR,
      destinationTag: 1001,
      amountDrops: '10000000',
      cancelAfter: 900000000,
      method: 'xaman',
      donorAccount: DONOR,
      expiresAt: clock + 15 * 60_000,
    }, clock + 1000);
    assert.equal(blocked.conflict, 'need_reserved');

    // Release reservation and retry immediately
    clock += 2000;
    await store.releaseReservation(UUID, clock);
    const retried = await store.startRequest({
      id: '33333333-2222-4333-8444-555555555555',
      needId: 'need-lock',
      condition: 'A0258020' + '33'.repeat(32) + '810120',
      sealedEnvelope: { v: 1 },
      oracleShares: [],
      destination: VENDOR,
      destinationTag: 1001,
      amountDrops: '10000000',
      cancelAfter: 900000000,
      method: 'xaman',
      donorAccount: DONOR,
      expiresAt: clock + 15 * 60_000,
    }, clock + 50);
    assert.equal(retried.status, 'started');
  });
});

describe('Web Xaman flows have single-flight guards and socket/error hardening', () => {
  const repoRoot = path.resolve(__dirname, '../..');
  it('donate page shows the existing wrong-wallet message for donor_account_mismatch', () => {
    const vm = require('node:vm');
    const donate = fs.readFileSync(path.join(repoRoot, 'web/donate.html'), 'utf8');
    const start = donate.indexOf('  const ERRORS = {');
    const end = donate.indexOf('  function showMsg(', start);
    assert.ok(start >= 0 && end > start);
    const errorText = vm.runInNewContext(donate.slice(start, end) + '\nerrorText;');
    const expected = errorText({ error: 'wrong_wallet' }, 409);
    assert.equal(expected, 'That gift was signed by a different wallet than your linked wallet. Prepare the gift again with your linked wallet.');
    assert.equal(errorText({ error: 'donor_account_mismatch' }, 409), expected);

    const donorApi = fs.readFileSync(path.join(repoRoot, 'backend/src/donorApi.js'), 'utf8');
    // Both the donor mismatch and the rollover mismatch go through the same guarded release.
    assert.equal((donorApi.match(/return rejectWrongOwner[(]/g) || []).length, 2, 'both donor and rollover mismatches check the reservation');
    const guardStart = donorApi.indexOf('async function rejectWrongOwner(extra) {');
    const guard = donorApi.slice(guardStart, donorApi.indexOf("return sendJson(response, 409, { error: 'donor_account_mismatch', ...extra });", guardStart));
    assert.ok(guardStart > 0);
    assert.ok(guard.includes('if (escrowBelongsToRequest(created, reqRecord, { checkOwner: false })) {'));
    assert.ok(guard.includes('await releaseIfSupported(reqRecord.id);'));
  });

  it('donate, enterprise, charity, vendor, and account JS include single-flight guards and error codes', () => {
    const donate = fs.readFileSync(path.join(repoRoot, 'web/donate.html'), 'utf8');
    assert.match(donate, /let finishingGift = false/);
    assert.match(donate, /wrong_network:/);
    assert.match(donate, /escrow_tx_failed:/);
    assert.match(donate, /visibilitychange/);

    const enterprise = fs.readFileSync(path.join(repoRoot, 'web/enterprise.html'), 'utf8');
    assert.match(enterprise, /var finishingLink = false/);
    assert.match(enterprise, /var preparingGrant = false/);
    assert.match(enterprise, /wrong_network:/);
    assert.match(enterprise, /escrow_tx_failed:/);

    const charity = fs.readFileSync(path.join(repoRoot, 'web/charity.html'), 'utf8');
    assert.match(charity, /let finishingDecision = false/);
    assert.match(charity, /d.xaman.websocketUrl/);

    const vendor = fs.readFileSync(path.join(repoRoot, 'web/vendor.html'), 'utf8');
    assert.match(vendor, /let finishingKey = false/);
    assert.match(vendor, /let finishingProof = false/);
    assert.match(vendor, /p.xaman.websocketUrl/);

    const account = fs.readFileSync(path.join(repoRoot, 'assets/verichar-account.js'), 'utf8');
    assert.match(account, /let finishingSignin = false/);
    assert.match(account, /let finishingLink = false/);
    assert.match(account, /watchAccountXaman/);
  });
});
