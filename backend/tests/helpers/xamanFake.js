'use strict';

/**
 * Test helpers for Xaman sign-in: produce SignIn blobs shaped like the ones Xaman returns
 * (Account, SigningPubKey, TxnSignature, Memos; no TransactionType) and a fake Xaman
 * platform client that answers like GET /api/v1/platform/payload/{uuid}.
 */

const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');

const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));
const hex = (text) => Buffer.from(text, 'utf8').toString('hex').toUpperCase();

/** Sign `memoText` the way Xaman signs a SignIn pseudo transaction. */
function signInBlob(wallet, memoText, { account = wallet.classicAddress, memoType = 'verichar/signin', extraMemo = false, xamanSignInUuid = null } = {}) {
  const memos = [{ Memo: { MemoType: hex(memoType), MemoFormat: hex('text/plain'), MemoData: hex(memoText) } }];
  if (xamanSignInUuid) memos.push({ Memo: { MemoType: hex('xaman-signin'), MemoData: hex(xamanSignInUuid) } });
  if (extraMemo) memos.push({ Memo: { MemoType: hex('extra'), MemoData: hex('extra') } });
  const tx = { Account: account, SigningPubKey: wallet.publicKey, Memos: memos };
  const signature = keypairs.sign(xrpl.encodeForSigning(tx), wallet.privateKey);
  return xrpl.encode({ ...tx, TxnSignature: signature });
}

function memoFrom(body) {
  return Buffer.from(body.txjson.Memos[0].Memo.MemoData, 'hex').toString('utf8');
}

/**
 * Fake platform client. Tests drive outcomes with sign(), reject(), expire(), tamper().
 * Records every created payload body so tests can assert no EIN or PII leaves VeriChar.
 */
function createFakeXamanClient() {
  const payloads = new Map();
  const created = [];
  return {
    created,
    payloads,
    async createSignIn({ message, returnUrl, instruction, memoType }) {
      const uuid = randomUUID();
      const { signInPayloadBody } = require('../../src/xamanSignIn');
      const body = signInPayloadBody({ message, returnUrl, instruction, memoType });
      created.push({ uuid, body });
      payloads.set(uuid, {
        meta: { exists: true, uuid, resolved: false, signed: false, cancelled: false, expired: false, app_opened: false },
        payload: { tx_type: 'SignIn', request_json: body.txjson },
        response: { hex: null, account: null },
        message,
      });
      return {
        uuid,
        signUrl: `https://xumm.app/sign/${uuid}`,
        qrUrl: `https://xumm.app/sign/${uuid}_q.png`,
        websocketUrl: `wss://xumm.app/sign/${uuid}`,
      };
    },
    /** Transaction sign request (xamanSignIn.createPayload). Nothing is signed here. */
    async createPayload(body) {
      const uuid = randomUUID();
      created.push({ uuid, body });
      payloads.set(uuid, {
        meta: { exists: true, uuid, resolved: false, signed: false, cancelled: false, expired: false, app_opened: false },
        payload: { tx_type: body.txjson.TransactionType, request_json: body.txjson },
        response: { hex: null, account: null, txid: null },
      });
      return {
        uuid,
        signUrl: `https://xumm.app/sign/${uuid}`,
        qrUrl: `https://xumm.app/sign/${uuid}_q.png`,
        websocketUrl: `wss://xumm.app/sign/${uuid}`,
      };
    },
    /** The donor signed in Xaman and Xaman submitted it: Xaman reports a txid and account. */
    signTx(uuid, { txid, account, dispatched = 'tesSUCCESS' }) {
      const p = payloads.get(uuid);
      Object.assign(p.meta, { resolved: true, signed: true, app_opened: true });
      p.response = { hex: null, account, txid, dispatched_result: dispatched };
    },
    async getPayload(uuid) {
      const p = payloads.get(uuid);
      if (!p) throw Object.assign(new Error('xaman_error'), { code: 'xaman_error' });
      return JSON.parse(JSON.stringify({ meta: p.meta, payload: p.payload, response: p.response }));
    },
    async cancelPayload() {
      return null;
    },
    last() {
      return created[created.length - 1];
    },
    sign(uuid, wallet, { memoText, account } = {}) {
      const p = payloads.get(uuid);
      const memoType = Buffer.from(p.payload.request_json.Memos[0].Memo.MemoType, 'hex').toString('utf8');
      const blob = signInBlob(wallet, memoText ?? p.message, { account: account ?? wallet.classicAddress, memoType, xamanSignInUuid: uuid });
      Object.assign(p.meta, { resolved: true, signed: true, app_opened: true });
      p.response = { hex: blob, account: account ?? wallet.classicAddress, txid: null };
    },
    reject(uuid) {
      Object.assign(payloads.get(uuid).meta, { resolved: true, signed: false, app_opened: true });
    },
    expire(uuid) {
      Object.assign(payloads.get(uuid).meta, { expired: true });
    },
  };
}

module.exports = { signInBlob, memoFrom, createFakeXamanClient };
