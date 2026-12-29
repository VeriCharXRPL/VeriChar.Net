'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const xrpl = require('xrpl');

const { verifySignedMemoBlob, signInPayloadBody } = require('../src/xamanSignIn');
const { formatXamanReturnUrl } = require('../src/mobileReturn');
const { xamanTxPayloadBody } = require('../src/donorGifts');
const { verifyStatementSignature, buildVendorStatement, FORMAT_XAMAN } = require('../src/deliveryStatements');
const kit = require('../src/releaseKit');
const { signInBlob } = require('./helpers/xamanFake');

const BRIANNE_UUID = '2500693e-9dc5-469a-b7d3-82997dd06e3e';
const BRIANNE_ADDR = 'r4GSgeMUoFkmVad7UZJFTXm61V2WJpi86y';
const OTHER_UUID = '00000000-0000-4000-8000-000000000000';

describe('Xaman audit fixes regression suite (Items 1, 4, 5)', () => {
  it('memo order and format: one VeriChar challenge and one bound xaman-signin memo without MemoFormat, in either order', async () => {
    const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));
    const mobileKit = require('../../mobile/src/crypto/shared/releaseKit.js');
    const kit = require('../src/releaseKit');
    const h = (s) => Buffer.from(s, 'utf8').toString('hex').toUpperCase();
    const realHex = fs.readFileSync(path.join(__dirname, 'fixtures', 'xaman-signin-brianne-2memo.hex'), 'utf8').trim();
    const real = xrpl.decode(realHex);
    assert.deepEqual(real.Memos.map((m) => Buffer.from(m.Memo.MemoType, 'hex').toString('utf8')), ['verichar/account-link', 'xaman-signin']);
    assert.equal('MemoFormat' in real.Memos[1].Memo, false);
    const realMessage = Buffer.from(real.Memos[0].Memo.MemoData, 'hex').toString('utf8');
    const realOpts = { message: realMessage, address: BRIANNE_ADDR, payloadUuid: BRIANNE_UUID };
    assert.equal(verifySignedMemoBlob(realHex, realOpts).valid, true);
    for (const lib of [kit, mobileKit]) assert.equal((await lib.verifySignInMemoBlob(realHex, realOpts)).valid, true);
    const upper = { ...realOpts, payloadUuid: BRIANNE_UUID.toUpperCase() };
    assert.equal(verifySignedMemoBlob(realHex, upper).valid, true);
    for (const lib of [kit, mobileKit]) {
      assert.equal((await lib.verifySignInMemoBlob(realHex, upper)).valid, true);
      assert.equal((await lib.verifySignInMemoBlob(realHex, { ...upper, payloadUuid: 'not-a-uuid' })).valid, false);
    }

    const wallet = xrpl.Wallet.generate();
    const message = 'VeriChar release key statement';
    const first = { ...real.Memos[0].Memo, MemoData: h(message) };
    const second = { ...real.Memos[1].Memo };
    const sign = (memos) => {
      const tx = { Account: wallet.classicAddress, SigningPubKey: wallet.publicKey, Memos: memos.map((Memo) => ({ Memo })) };
      return xrpl.encode({ ...tx, TxnSignature: keypairs.sign(xrpl.encodeForSigning(tx), wallet.privateKey) });
    };
    const cases = [
      ['original order', [first, second], true],
      ['single memo', [first], true],
      ['reversed', [second, first], true],
      ['two challenges', [first, first], false],
      ['two xaman memos', [second, second], false],
      ['third memo', [first, second, second], false],
      ['reversed formatted memo', [{ ...second, MemoFormat: h('text/plain') }, first], false],
      ['unexpected second memo', [first, { ...second, MemoType: h('other') }], false],
      ['xaman memo alone', [second], false],
      ['reversed wrong UUID', [{ ...second, MemoData: h(OTHER_UUID) }, first], false],
      ['UUID with different letter case', [{ ...second, MemoData: h(BRIANNE_UUID.toUpperCase()) }, first], true],
      ['UUID with trailing whitespace', [first, { ...second, MemoData: h(BRIANNE_UUID + ' ') }], false],
      ['formatted second memo', [first, { ...second, MemoFormat: h('text/plain') }], false],
      ['empty MemoFormat', [first, { ...second, MemoFormat: '' }], false],
      ['wrong UUID', [first, { ...second, MemoData: h(OTHER_UUID) }], false],
    ];
    for (const [name, memos, valid] of cases) {
      const blob = sign(memos);
      const opts = { message, address: wallet.classicAddress, payloadUuid: BRIANNE_UUID };
      assert.equal(verifySignedMemoBlob(blob, opts).valid, valid, name + ' (server)');
      assert.equal((await kit.verifySignInMemoBlob(blob, opts)).valid, valid, name + ' (releaseKit)');
      assert.equal((await mobileKit.verifySignInMemoBlob(blob, opts)).valid, valid, name + ' (mobile releaseKit)');
    }
  });

  it('Item 1: real Xaman 2-memo SignIn fixture (2500693e) passes ONLY when bound to exact payloadUuid', async () => {
    const hex = fs.readFileSync(path.join(__dirname, 'fixtures', 'xaman-signin-brianne-2memo.hex'), 'utf8').trim();
    const tx = xrpl.decode(hex);
    assert.equal(tx.Memos.length, 2);
    const statement = Buffer.from(tx.Memos[0].Memo.MemoData, 'hex').toString('utf8');

    // Server verifier
    const ok = verifySignedMemoBlob(hex, { message: statement, address: BRIANNE_ADDR, payloadUuid: BRIANNE_UUID });
    assert.equal(ok.valid, true, JSON.stringify(ok));
    assert.equal(ok.address, BRIANNE_ADDR);
    assert.equal(verifySignedMemoBlob(hex, { message: statement, address: BRIANNE_ADDR, payloadUuid: OTHER_UUID }).reason, 'challenge_mismatch');
    assert.equal(verifySignedMemoBlob(hex, { message: statement, address: BRIANNE_ADDR }).reason, 'challenge_mismatch', 'omitting payloadUuid must reject the extra xaman-signin memo');

    // ReleaseKit verifier (client/mobile copy shares identical logic)
    const rkOk = await kit.verifySignInMemoBlob(hex, { message: statement, address: BRIANNE_ADDR, payloadUuid: BRIANNE_UUID });
    assert.equal(rkOk.valid, true, JSON.stringify(rkOk));
    assert.equal((await kit.verifySignInMemoBlob(hex, { message: statement, address: BRIANNE_ADDR, payloadUuid: OTHER_UUID })).reason, 'challenge_mismatch');
    assert.equal((await kit.verifySignInMemoBlob(hex, { message: statement, address: BRIANNE_ADDR })).reason, 'challenge_mismatch', 'releaseKit must reject extra memo when payloadUuid is absent');
  });

  it('Item 1: deliveryStatements.verifyStatementSignature binds payloadUuid and rejects unbound 2-memo blobs', () => {
    const wallet = xrpl.Wallet.generate();
    const statement = buildVendorStatement({
      need_id: '11111111-2222-4333-8444-555555555555',
      escrow_owner: xrpl.Wallet.generate().classicAddress,
      escrow_sequence: 42,
      bundle_hash: 'a'.repeat(64),
      vendor_address: wallet.classicAddress,
      issued_at: '2026-12-29T10:00:00.000Z',
      nonce: 'b'.repeat(64),
    });
    const blob2 = signInBlob(wallet, statement, { memoType: 'verichar/statement', xamanSignInUuid: BRIANNE_UUID });
    const sig = { format: FORMAT_XAMAN, statement, signed_tx: blob2 };

    // Without payloadUuid anywhere -> rejected
    assert.equal(verifyStatementSignature(sig, { statement, address: wallet.classicAddress }).valid, false);
    // With wrong payloadUuid -> rejected
    assert.equal(verifyStatementSignature(sig, { statement, address: wallet.classicAddress, payloadUuid: OTHER_UUID }).valid, false);
    // With matching payloadUuid option -> accepted
    assert.equal(verifyStatementSignature(sig, { statement, address: wallet.classicAddress, payloadUuid: BRIANNE_UUID }).valid, true);
    // With stored payload_uuid on signature -> accepted, and mismatch with option rejected
    const sigWithUuid = { ...sig, payload_uuid: BRIANNE_UUID };
    assert.equal(verifyStatementSignature(sigWithUuid, { statement, address: wallet.classicAddress }).valid, true);
    assert.equal(verifyStatementSignature(sigWithUuid, { statement, address: wallet.classicAddress, payloadUuid: OTHER_UUID }).valid, false);
  });

  it('Item 4: mobile return_url is app-only (no web key); web return_url sets both app and web', () => {
    const appLink = 'verichar://xaman/return?k=link&r=' + BRIANNE_UUID;
    const vpLink = 'veripro://xaman/return?k=portal&r=' + BRIANNE_UUID;
    const webLink = 'https://verichar.net/account?xaman=link';

    assert.deepEqual(formatXamanReturnUrl(appLink), { app: appLink });
    assert.equal(formatXamanReturnUrl(appLink).web, undefined);
    assert.deepEqual(formatXamanReturnUrl(vpLink), { app: vpLink });
    assert.deepEqual(formatXamanReturnUrl(webLink), { app: webLink, web: webLink });

    const signInMob = signInPayloadBody({ message: 'm', returnUrl: appLink });
    assert.deepEqual(signInMob.options.return_url, { app: appLink });
    assert.equal(signInMob.options.return_url.web, undefined);

    const giftMob = xamanTxPayloadBody({ TransactionType: 'EscrowCreate' }, { returnUrl: appLink, instruction: 'i', kind: 'gift' });
    assert.deepEqual(giftMob.options.return_url, { app: appLink });
    assert.equal(giftMob.options.return_url.web, undefined);
  });

  it('Item 5: off-ledger SignIn omits force_network while on-ledger transactions keep force_network', () => {
    const signInBody = signInPayloadBody({ message: 'hello' });
    assert.equal(signInBody.options.submit, false);
    assert.equal(signInBody.options.force_network, undefined);

    const txBody = xamanTxPayloadBody({ TransactionType: 'EscrowCreate' }, { instruction: 'lock gift', kind: 'gift' });
    assert.equal(txBody.options.submit, true);
    assert.equal(txBody.options.force_network, 'TESTNET');
  });
});
