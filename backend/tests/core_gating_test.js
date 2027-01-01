'use strict';

/**
 * Offline tests: wallet-ownership proof, DepositAuth / credential DepositPreauth builders,
 * Permissioned Domain gate check, and expired-escrow sweep (mock client, no network).
 */

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const proof = require('../src/walletProof');
const gating = require('../src/depositGating');
const autoCancel = require('../src/escrowAutoCancel');
const { verifyAuditMemo, decodeAuditMemo, hashCanonical, ALLOWED_EVENTS } = require('../src/auditMemo');
const { CREDENTIAL_TYPE, LSF_ACCEPTED } = require('../src/organizationCredential');

const CODE_HASH = 'e'.repeat(40);
const ISSUER = 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx';
const ORG = 'r3kmLJN5D28dHuH8vZNUZpMC43pEHpaocV';
const TESTNET = 'wss://s.altnet.rippletest.net:51233';
const NOW = Date.UTC(2026, 10, 30, 18, 0, 0);
const NONCE = 'ab'.repeat(32);

const ed = xrpl.Wallet.generate(xrpl.ECDSA.ed25519);
const k1 = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
const other = xrpl.Wallet.generate();

const challengeFor = (wallet, extra = {}) => proof.createOwnershipChallenge({
  address: wallet.address, ein: '12-3456789', nonce: NONCE, nowMs: NOW, ...extra,
});

describe('wallet-ownership proof', () => {
  test('challenge is deterministic, domain-separated, and bound to every field', () => {
    const c = challengeFor(ed);
    assert.deepEqual(c, {
      v: 1,
      domain: 'verichar.net',
      address: ed.address,
      ein: '123456789',
      nonce: NONCE,
      issuedAt: '2026-11-30T18:00:00.000Z',
      expiresAt: '2026-11-30T18:05:00.000Z',
    });
    assert.deepEqual(challengeFor(ed), c);
    const lines = proof.challengeMessage(c).split('\n');
    assert.equal(lines[0], 'VeriChar wallet-ownership proof v1');
    assert.deepEqual(lines.slice(1), [
      'domain: verichar.net', `address: ${ed.address}`, 'ein: 123456789', `nonce: ${NONCE}`,
      'issuedAt: 2026-11-30T18:00:00.000Z', 'expiresAt: 2026-11-30T18:05:00.000Z',
    ]);
    assert.match(proof.challengeHash(c), /^[0-9a-f]{64}$/);
    assert.notEqual(proof.challengeHash(c), proof.challengeHash({ ...c, domain: 'evil.example' }));
    const fresh = proof.createOwnershipChallenge({ address: ed.address, ein: '123456789' });
    assert.match(fresh.nonce, /^[0-9a-f]{64}$/);
    assert.notEqual(fresh.nonce, proof.createOwnershipChallenge({ address: ed.address, ein: '123456789' }).nonce);
  });

  test('challenge creation rejects bad input', () => {
    assert.throws(() => challengeFor(ed, { address: 'rNotAnAddress' }), /classic XRPL address/);
    assert.throws(() => challengeFor(ed, { address: xrpl.classicAddressToXAddress(ed.address, false, true) }), /classic/);
    assert.throws(() => challengeFor(ed, { ein: '12345' }), /invalid_ein/);
    assert.throws(() => challengeFor(ed, { nonce: 'xyz' }), /nonce/);
    assert.throws(() => challengeFor(ed, { nonce: 'ab' }), /nonce/);
    assert.throws(() => challengeFor(ed, { domain: 'verichar.net\nein: 999999999' }), /hostname/);
    assert.throws(() => challengeFor(ed, { ttlSeconds: 5 }), /ttlSeconds/);
    assert.throws(() => challengeFor(ed, { ttlSeconds: 86400 }), /ttlSeconds/);
  });

  for (const [name, wallet] of [['Ed25519', ed], ['secp256k1', k1]]) {
    test(`${name}: sign and verify the exact challenge bytes`, () => {
      const c = challengeFor(wallet);
      const signed = proof.signOwnershipChallenge(c, wallet);
      assert.equal(signed.publicKey, wallet.publicKey.toUpperCase());
      const result = proof.verifyOwnershipProof({ challenge: c, ...signed, nowMs: NOW + 1000 });
      assert.deepEqual(Object.keys(result).sort(), ['address', 'challengeHash', 'publicKeyHash', 'reason', 'valid']);
      assert.equal(result.valid, true);
      assert.equal(result.reason, null);
      assert.equal(result.address, wallet.address);
      assert.equal(result.challengeHash, proof.challengeHash(c));
      assert.match(result.publicKeyHash, /^[0-9a-f]{64}$/);
      // Lowercase hex encodings verify the same way.
      assert.equal(proof.verifyOwnershipProof({
        challenge: c, publicKey: signed.publicKey.toLowerCase(), signature: signed.signature.toLowerCase(), nowMs: NOW,
      }).valid, true);
    });
  }

  test('tampered message, nonce, EIN, or domain is rejected', () => {
    const c = challengeFor(ed);
    const signed = proof.signOwnershipChallenge(c, ed);
    for (const tampered of [
      { ...c, ein: '987654321' },
      { ...c, nonce: 'cd'.repeat(32) },
      { ...c, domain: 'phish.example' },
      { ...c, expiresAt: '2026-11-30T18:10:00.000Z' },
    ]) {
      const r = proof.verifyOwnershipProof({ challenge: tampered, ...signed, nowMs: NOW });
      assert.equal(r.valid, false);
      assert.equal(r.reason, 'bad_signature');
    }
    const flipped = signed.signature.slice(0, -2) + (signed.signature.endsWith('00') ? '01' : '00');
    assert.equal(proof.verifyOwnershipProof({ challenge: c, publicKey: signed.publicKey, signature: flipped, nowMs: NOW }).reason, 'bad_signature');
    assert.equal(proof.verifyOwnershipProof({ challenge: { ...c, extra: 1 }, ...signed, nowMs: NOW }).reason, 'malformed_challenge');
    assert.equal(proof.verifyOwnershipProof({ challenge: { ...c, v: 2 }, ...signed, nowMs: NOW }).reason, 'malformed_challenge');
  });

  test('wrong key or wrong address is rejected', () => {
    const c = challengeFor(ed);
    // Another wallet signs the same challenge: its key does not derive to the address.
    const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));
    const forged = keypairs.sign(proof.challengeMessageHex(c), other.privateKey);
    const r1 = proof.verifyOwnershipProof({ challenge: c, publicKey: other.publicKey, signature: forged, nowMs: NOW });
    assert.equal(r1.valid, false);
    assert.equal(r1.reason, 'address_mismatch');
    // Right public key, signature made by another key.
    const r2 = proof.verifyOwnershipProof({ challenge: c, publicKey: ed.publicKey, signature: forged, nowMs: NOW });
    assert.equal(r2.reason, 'bad_signature');
    // A challenge for another address cannot be satisfied by this wallet.
    assert.throws(() => proof.signOwnershipChallenge(challengeFor(other), ed), /does not derive/);
    assert.equal(proof.verifyOwnershipProof({ challenge: c, publicKey: 'ZZ', signature: forged, nowMs: NOW }).reason, 'malformed_public_key');
    assert.equal(proof.verifyOwnershipProof({ challenge: c, publicKey: ed.publicKey, signature: 'nothex', nowMs: NOW }).reason, 'malformed_signature');
  });

  test('expired and not-yet-valid challenges are rejected at the exact boundary', () => {
    const c = challengeFor(ed, { ttlSeconds: 60 });
    const signed = proof.signOwnershipChallenge(c, ed);
    const at = (ms) => proof.verifyOwnershipProof({ challenge: c, ...signed, nowMs: ms });
    assert.equal(at(NOW + 60_000).valid, true);
    assert.equal(at(NOW + 60_001).reason, 'expired');
    assert.equal(at(NOW - 60_000).valid, true); // 60 s clock-skew allowance
    assert.equal(at(NOW - 60_001).reason, 'not_yet_valid');
  });

  test('audit output carries zero PII or secrets', () => {
    const c = challengeFor(ed);
    const r = proof.verifyOwnershipProof({ challenge: c, ...proof.signOwnershipChallenge(c, ed), nowMs: NOW });
    const data = proof.ownershipProofAuditData(r);
    const text = JSON.stringify(data);
    for (const secretish of ['123456789', ed.address, ed.publicKey, ed.privateKey, ed.seed, NONCE]) {
      assert.equal(text.includes(secretish), false);
      assert.equal(text.toLowerCase().includes(secretish.toLowerCase()), false);
    }
    assert.equal(JSON.stringify(r).includes('123456789'), false);
    assert.equal(JSON.stringify(r).includes(ed.privateKey), false);
    assert.throws(() => proof.ownershipProofAuditData({ ...r, valid: false }), /valid proof/);
    assert.ok(ALLOWED_EVENTS.includes('proof'));
  });
});

describe('DepositAuth and credential DepositPreauth builders', () => {
  const creds = [{ issuer: ISSUER, credentialType: CREDENTIAL_TYPE.toLowerCase() }];

  test('AccountSet enables asfDepositAuth (9) with an account-set memo', () => {
    assert.equal(gating.ASF_DEPOSIT_AUTH, xrpl.AccountSetAsfFlags.asfDepositAuth);
    assert.equal(gating.LSF_DEPOSIT_AUTH, 0x01000000);
    const tx = gating.buildEnableDepositAuthTx({ account: ORG, audit: { codeHash: CODE_HASH } });
    assert.equal(tx.TransactionType, 'AccountSet');
    assert.equal(tx.SetFlag, 9);
    const decoded = decodeAuditMemo(tx.Memos[0]);
    assert.equal(decoded.memoType, 'verichar/account-set');
    assert.equal(verifyAuditMemo(tx.Memos, {
      event: 'account-set', codeHash: CODE_HASH, data: { account: ORG, setFlag: 'asfDepositAuth' },
    }).valid, true);
    assert.equal(gating.buildEnableDepositAuthTx({ account: ORG }).Memos, undefined);
    assert.throws(() => gating.buildEnableDepositAuthTx({ account: 'bad' }), /classic/);
  });

  test('DepositPreauth AuthorizeCredentials / UnauthorizeCredentials', () => {
    const auth = gating.buildDepositPreauthByCredentialTx({ account: ORG, credentials: creds, audit: { codeHash: CODE_HASH } });
    assert.deepEqual(auth.AuthorizeCredentials, [{ Credential: { Issuer: ISSUER, CredentialType: CREDENTIAL_TYPE } }]);
    for (const f of ['Authorize', 'Unauthorize', 'UnauthorizeCredentials']) assert.equal(auth[f], undefined);
    assert.equal(decodeAuditMemo(auth.Memos[0]).memoType, 'verichar/deposit-preauth');
    assert.equal(verifyAuditMemo(auth.Memos, {
      event: 'deposit-preauth',
      data: { account: ORG, action: 'authorize', credentials: [{ issuer: ISSUER, credentialType: CREDENTIAL_TYPE }] },
    }).valid, true);

    const un = gating.buildDepositPreauthByCredentialTx({ account: ORG, credentials: creds, unauthorize: true });
    assert.deepEqual(un.UnauthorizeCredentials, auth.AuthorizeCredentials);
    assert.equal(un.AuthorizeCredentials, undefined);
    assert.equal(un.Memos, undefined);
  });

  test('DepositPreauth validation', () => {
    const build = (credentials) => gating.buildDepositPreauthByCredentialTx({ account: ORG, credentials });
    assert.throws(() => build([]), /1-8/);
    assert.throws(() => build(Array.from({ length: 9 }, (_, i) => ({ issuer: ISSUER, credentialType: `0${i}` }))), /1-8/);
    assert.throws(() => build([creds[0], { issuer: ISSUER, credentialType: CREDENTIAL_TYPE }]), /duplicates/);
    assert.throws(() => build([{ issuer: 'nope', credentialType: 'AB' }]), /issuer/);
    assert.throws(() => build([{ issuer: ISSUER, credentialType: 'ABC' }]), /1-64 bytes/);
    assert.throws(() => build([{ issuer: ISSUER, credentialType: 'AB'.repeat(65) }]), /1-64 bytes/);
    assert.equal(build(Array.from({ length: 8 }, (_, i) => ({ issuer: ISSUER, credentialType: `0${i}` }))).AuthorizeCredentials.length, 8);
  });

  test('submitting helpers refuse a non-Testnet client', async () => {
    const wallet = xrpl.Wallet.generate();
    const mainnet = { url: 'wss://xrplcluster.com', submitAndWait: async () => { throw new Error('must not submit'); } };
    await assert.rejects(gating.enableDepositAuth(mainnet, wallet), /SECURITY/);
    await assert.rejects(gating.authorizeCredentialDeposit(mainnet, wallet, { credentials: creds }), /SECURITY/);
    await assert.rejects(gating.unauthorizeCredentialDeposit(mainnet, wallet, { credentials: creds }), /SECURITY/);
    await assert.rejects(autoCancel.cancelExpiredEscrow(mainnet, wallet, { owner: ORG, offerSequence: 1 }), /SECURITY/);
    await assert.rejects(autoCancel.sweepExpiredEscrows(mainnet, ORG, wallet), /SECURITY/);
  });
});

describe('Permissioned Domain + Credential gate (mock validated ledger)', () => {
  const DOMAIN_ID = 'A'.repeat(64);
  const CRED_ID = 'B'.repeat(64);
  const CLOSE = 800_000_000;
  const notFound = () => Object.assign(new Error('entryNotFound'), { data: { error: 'entryNotFound' } });

  function mockClient({ domain, credential }) {
    const calls = [];
    return {
      url: TESTNET,
      calls,
      async request(req) {
        calls.push(req);
        if (req.command === 'ledger') return { result: { ledger_index: 99, ledger: { close_time: CLOSE } } };
        if (req.command !== 'ledger_entry') throw new Error(`unexpected ${req.command}`);
        assert.equal(req.ledger_index, 99); // every read pinned to the same validated ledger
        if (req.permissioned_domain) { if (!domain) throw notFound(); return { result: { node: domain } }; }
        if (req.credential) { if (!credential) throw notFound(); return { result: { node: credential } }; }
        throw new Error('unexpected ledger_entry');
      },
    };
  }
  const domain = {
    LedgerEntryType: 'PermissionedDomain',
    Owner: ISSUER,
    AcceptedCredentials: [{ Credential: { Issuer: ISSUER, CredentialType: CREDENTIAL_TYPE } }],
  };
  const cred = (extra = {}) => ({ LedgerEntryType: 'Credential', Flags: LSF_ACCEPTED, index: CRED_ID, ...extra });
  const gate = (client, extra = {}) => gating.verifyDomainAndCredentialGate(client, {
    domainId: DOMAIN_ID, account: ORG, issuer: ISSUER, credentialType: CREDENTIAL_TYPE, ...extra,
  });

  test('accepted, unexpired, matching credential passes', async () => {
    const r = await gate(mockClient({ domain, credential: cred({ Expiration: CLOSE }) }));
    assert.equal(r.allowed, true);
    assert.equal(r.reason, 'credential_valid');
    assert.equal(r.matched.credentialId, CRED_ID);
    assert.equal(r.ledgerIndex, 99);
    // Any-credential mode gives the same answer.
    assert.equal((await gate(mockClient({ domain, credential: cred() }), { issuer: undefined, credentialType: undefined })).allowed, true);
  });

  test('expired (close_time > Expiration), unaccepted, missing, or foreign credential fails', async () => {
    assert.equal((await gate(mockClient({ domain, credential: cred({ Expiration: CLOSE - 1 }) }))).reason, 'credential_expired');
    assert.equal((await gate(mockClient({ domain, credential: cred({ Flags: 0 }) }))).reason, 'credential_not_accepted');
    assert.equal((await gate(mockClient({ domain, credential: null }))).reason, 'credential_missing');
    assert.equal((await gate(mockClient({ domain, credential: cred() }), { credentialType: 'ABCD' })).reason, 'credential_not_in_domain');
    assert.equal((await gate(mockClient({ domain: null }))).reason, 'domain_not_found');
  });

  test('domain owner is in its own domain (rippled accountInDomain)', async () => {
    const r = await gate(mockClient({ domain, credential: null }), { account: ISSUER });
    assert.equal(r.allowed, true);
    assert.equal(r.reason, 'domain_owner');
  });

  test('input validation', async () => {
    const client = mockClient({ domain });
    await assert.rejects(gate(client, { domainId: 'xyz' }), /256-bit/);
    await assert.rejects(gate(client, { issuer: undefined }), /both issuer and credentialType/);
    assert.equal(gating.isCredentialLive(cred({ Expiration: 10 }), 10), true);
    assert.equal(gating.isCredentialLive(cred({ Expiration: 10 }), 11), false);
  });
});

describe('expired escrow discovery and permissionless sweep (mock validated ledger)', () => {
  const OWNER = xrpl.Wallet.generate().address;
  const SWEEPER = xrpl.Wallet.generate();
  const CLOSE = 800_000_000;
  const escrowEntry = (seq, extra = {}) => ({
    LedgerEntryType: 'Escrow',
    Account: OWNER,
    Destination: ORG,
    Amount: '1000000',
    PreviousTxnID: `${String(seq).padStart(4, '0')}${'C'.repeat(60)}`,
    index: xrpl.hashes.hashEscrow(OWNER, seq),
    ...extra,
  });

  function mockLedger(entries, { txOverrides = {} } = {}) {
    const live = new Map(entries.map((e) => [e.index, e]));
    const submitted = [];
    return {
      url: TESTNET,
      submitted,
      live,
      async request(req) {
        if (req.command === 'ledger') return { result: { ledger_index: 500, ledger: { close_time: CLOSE } } };
        if (req.command === 'account_objects') {
          assert.equal(req.type, 'escrow');
          assert.equal(req.ledger_index, 500);
          const all = [...live.values()];
          // Two pages, to exercise the marker loop.
          if (req.marker === undefined) return { result: { account_objects: all.slice(0, 2), ...(all.length > 2 ? { marker: 'm1' } : {}) } };
          return { result: { account_objects: all.slice(2) } };
        }
        if (req.command === 'tx') {
          const seq = Number(req.transaction.slice(0, 4));
          const tx = { TransactionType: 'EscrowCreate', Account: OWNER, Sequence: seq, ...(txOverrides[seq] || {}) };
          return { result: { hash: req.transaction, tx_json: tx, validated: true, meta: { TransactionResult: 'tesSUCCESS' } } };
        }
        throw new Error(`unexpected ${req.command}`);
      },
      async submitAndWait(tx, { wallet }) {
        assert.equal(wallet.address, tx.Account);
        submitted.push(tx);
        const id = xrpl.hashes.hashEscrow(tx.Owner, tx.OfferSequence);
        const entry = live.get(id);
        if (!entry) return { result: { hash: `H${submitted.length}`, meta: { TransactionResult: 'tecNO_TARGET' } } };
        if (!autoCancel.isEscrowCancellable(entry, CLOSE)) return { result: { hash: 'X', meta: { TransactionResult: 'tecNO_PERMISSION' } } };
        live.delete(id);
        return { result: { hash: `H${submitted.length}`, meta: { TransactionResult: 'tesSUCCESS' } } };
      },
    };
  }

  test('isEscrowCancellable matches the ledger rule exactly (strictly after)', () => {
    assert.equal(autoCancel.isEscrowCancellable({ CancelAfter: CLOSE - 1 }, CLOSE), true);
    assert.equal(autoCancel.isEscrowCancellable({ CancelAfter: CLOSE }, CLOSE), false);
    assert.equal(autoCancel.isEscrowCancellable({ CancelAfter: CLOSE + 1 }, CLOSE), false);
    assert.equal(autoCancel.isEscrowCancellable({}, CLOSE), false);
  });

  test('EscrowCancel builder: fields, memo, validation', () => {
    const tx = autoCancel.buildEscrowCancelTx({
      account: SWEEPER.address, owner: OWNER, offerSequence: 7, audit: { codeHash: CODE_HASH },
    });
    assert.equal(tx.TransactionType, 'EscrowCancel');
    assert.equal(tx.Account, SWEEPER.address);
    assert.equal(tx.Owner, OWNER);
    assert.equal(tx.OfferSequence, 7);
    assert.equal(decodeAuditMemo(tx.Memos[0]).memoType, 'verichar/escrow-cancel');
    assert.equal(verifyAuditMemo(tx.Memos, { event: 'escrow-cancel', data: { offerSequence: 7, owner: OWNER } }).valid, true);
    assert.throws(() => autoCancel.buildEscrowCancelTx({ account: SWEEPER.address, owner: OWNER, offerSequence: -1 }), /UInt32/);
    assert.throws(() => autoCancel.buildEscrowCancelTx({ account: SWEEPER.address, owner: OWNER, offerSequence: 2 ** 32 }), /UInt32/);
    assert.throws(() => autoCancel.buildEscrowCancelTx({ account: SWEEPER.address, owner: 'x', offerSequence: 1 }), /owner/);
  });

  test('findExpiredEscrows: boundary, owner filter, no CancelAfter, Ticket, ID check', async () => {
    const client = mockLedger([
      escrowEntry(11, { CancelAfter: CLOSE - 1 }),            // expired
      escrowEntry(12, { CancelAfter: CLOSE }),                // equal: not yet
      escrowEntry(13),                                        // no CancelAfter
      escrowEntry(14, { CancelAfter: CLOSE - 100, Account: ORG }), // owner is only the destination
      escrowEntry(15, { CancelAfter: 1 }),                    // created with a Ticket
      escrowEntry(16, { CancelAfter: 2 }),                    // tx does not reproduce the ID
    ], { txOverrides: { 15: { Sequence: 0, TicketSequence: 15 }, 16: { Sequence: 99 } } });
    const found = await autoCancel.findExpiredEscrows(client, OWNER);
    assert.equal(found.ledgerIndex, 500);
    assert.equal(found.closeTime, CLOSE);
    assert.deepEqual(found.expired.map((e) => e.offerSequence), [11, 15]);
    assert.equal(found.expired[0].escrowId, xrpl.hashes.hashEscrow(OWNER, 11).toUpperCase());
    assert.equal(found.pending, 1);
    assert.equal(found.noCancelAfter, 1);
    assert.equal(found.unresolved.length, 1);
    assert.match(found.unresolved[0].error, /Escrow ID/);
  });

  test('sweepExpiredEscrows cancels each expired escrow once, with memos; second run is a no-op', async () => {
    const client = mockLedger([
      escrowEntry(21, { CancelAfter: CLOSE - 10 }),
      escrowEntry(22, { CancelAfter: CLOSE + 10 }),
      escrowEntry(23, { CancelAfter: CLOSE - 5 }),
    ]);
    const first = await autoCancel.sweepExpiredEscrows(client, OWNER, SWEEPER, { audit: { codeHash: CODE_HASH } });
    assert.equal(first.cancelledCount, 2);
    assert.equal(first.submitter, SWEEPER.address);
    assert.deepEqual(first.cancelled.map((c) => c.offerSequence), [21, 23]);
    assert.equal(first.failed.length, 0);
    assert.equal(first.pending, 1);
    for (const tx of client.submitted) {
      assert.equal(tx.Account, SWEEPER.address); // a third party submits...
      assert.equal(tx.Owner, OWNER);             // ...but funds return to the owner
      const memo = decodeAuditMemo(tx.Memos[0]);
      assert.equal(memo.memoType, 'verichar/escrow-cancel');
      assert.equal(memo.payload.codeHash, CODE_HASH);
      assert.equal(memo.payload.dataHash, hashCanonical({
        cancelAfter: tx.OfferSequence === 21 ? CLOSE - 10 : CLOSE - 5,
        escrowId: xrpl.hashes.hashEscrow(OWNER, tx.OfferSequence).toUpperCase(),
        offerSequence: tx.OfferSequence,
        owner: OWNER,
      }));
    }
    const second = await autoCancel.sweepExpiredEscrows(client, OWNER, SWEEPER);
    assert.equal(second.expiredFound, 0);
    assert.equal(second.cancelledCount, 0);
    assert.equal(client.submitted.length, 2);
  });

  test('a lost race (tecNO_TARGET) is reported, not counted as cancelled', async () => {
    const client = mockLedger([escrowEntry(31, { CancelAfter: CLOSE - 1 })]);
    const realSubmit = client.submitAndWait;
    client.submitAndWait = async (tx, opts) => {
      client.live.clear(); // someone else cancelled first
      return realSubmit(tx, opts);
    };
    const r = await autoCancel.sweepExpiredEscrows(client, OWNER, SWEEPER);
    assert.equal(r.cancelledCount, 0);
    assert.deepEqual(r.failed.map((f) => f.result), ['tecNO_TARGET']);
  });
});
