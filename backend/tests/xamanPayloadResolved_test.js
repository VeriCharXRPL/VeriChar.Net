'use strict';

// Xaman shows "This payload has already been signed or rejected" when a resolved request is opened
// again. The app's "Open Xaman" button checks status first, so every pending finish answer says
// whether Xaman has already resolved the request (payloadResolved).
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { verifySignedSignIn, verifySignedTxPayload } = require('../src/xamanSignIn');

const UUID = '11111111-2222-4333-8444-555555555555';

describe('payloadResolved on pending Xaman requests', () => {
  it('an unsigned, unresolved SignIn request is still openable', () => {
    const p = { meta: { exists: true, uuid: UUID, resolved: false, signed: false, expired: false, app_opened: true }, payload: { tx_type: 'SignIn' }, response: {} };
    assert.deepEqual(verifySignedSignIn(p, { payloadUuid: UUID, message: 'link' }), { state: 'pending', payloadResolved: false });
  });

  it('a signed SignIn request whose blob is not readable yet is pending but resolved (vendor wallet link)', () => {
    const p = { meta: { exists: true, uuid: UUID, resolved: true, signed: true, expired: false, app_opened: true }, payload: { tx_type: 'SignIn' }, response: { hex: '' } };
    assert.deepEqual(verifySignedSignIn(p, { payloadUuid: UUID, message: 'link' }), { state: 'pending', payloadResolved: true });
  });

  it('an unresolved transaction request is openable; a signed one with no txid yet is resolved', () => {
    const open = { meta: { exists: true, uuid: UUID, resolved: false, signed: false, expired: false, app_opened: false }, payload: { tx_type: 'EscrowCreate' }, response: {} };
    assert.deepEqual(verifySignedTxPayload(open, { payloadUuid: UUID }), { state: 'waiting_for_signature', payloadResolved: false });
    const signedNoTxid = { meta: { exists: true, uuid: UUID, resolved: true, signed: true, expired: false, app_opened: true }, payload: { tx_type: 'EscrowCreate' }, response: {} };
    assert.deepEqual(verifySignedTxPayload(signedNoTxid, { payloadUuid: UUID }), { state: 'waiting_for_ledger', payloadResolved: true });
  });
});
