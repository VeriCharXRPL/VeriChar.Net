'use strict';

/**
 * Two-tier vendor verification (vendorVerification.js) and its API route.
 * Unit and API tests run offline. The live XRPL Testnet test runs only when
 * RUN_LIVE_TESTNET=1, with one faucet request (tests/helpers/testnetFaucet.js):
 *   RUN_LIVE_TESTNET=1 node --test tests/vendorVerification_test.js
 */

const { createHash } = require('node:crypto');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { generateConditionPair } = require('../src/condition');
const { decodeAuditMemo, verifyAuditMemo, hashCanonical, ALLOWED_EVENTS } = require('../src/auditMemo');
const { createApiServer } = require('../src/api');
const vv = require('../src/vendorVerification');

const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const CODE_HASH = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const NOW = Date.parse('2026-11-30T20:00:00.000Z');
const sha = (text) => createHash('sha256').update(text).digest('hex');

const donor = xrpl.Wallet.generate();
const vendor = xrpl.Wallet.generate();
const charity = xrpl.Wallet.generate('ed25519');
const stranger = xrpl.Wallet.generate();
const finisher = xrpl.Wallet.generate();
const vendorOracle = xrpl.Wallet.generate('ed25519');
const carrierOracle = xrpl.Wallet.generate();
const rogueOracle = xrpl.Wallet.generate('ed25519');
const { condition, fulfillment } = generateConditionPair();
const SEQ = 42;

const escrow = {
  owner: donor.address,
  sequence: SEQ,
  condition,
  destination: vendor.address,
  cancel_after: xrpl.unixTimeToRippleTime(NOW) + 3600,
};

const registry = [
  { oracle_id: 'vendor-feed.example', role: 'vendor_fulfillment', public_key: vendorOracle.publicKey, independent_of_verichar: true },
  { oracle_id: 'carrier-feed.example', role: 'delivery_confirmation', public_key: carrierOracle.publicKey, independent_of_verichar: true },
];
const trust = { oracleRegistry: registry, trustedReceivers: [charity.address] };
const orderRefHash = sha('vendor order #A-1001');

function attestation(oracleId, role, keypair, overrides = {}) {
  const a = vv.createOracleAttestation({
    oracleId, role, escrowOwner: donor.address, escrowSequence: SEQ, condition, orderRefHash,
    nowMs: NOW, deliveredAt: '2026-11-30T19:30:00.000Z', ...overrides,
  });
  return vv.signOracleAttestation(a, keypair);
}

function bothAttestations() {
  return [
    attestation('vendor-feed.example', 'vendor_fulfillment', vendorOracle),
    attestation('carrier-feed.example', 'delivery_confirmation', carrierOracle),
  ];
}

function podProof(overrides = {}, { vendorWallet = vendor, receiverWallet = charity } = {}) {
  const bundle = vv.createPodBundle({
    escrowOwner: donor.address,
    escrowSequence: SEQ,
    condition,
    vendorAddress: vendor.address,
    receiverAddress: charity.address,
    evidenceHashes: [
      { kind: 'receipt', sha256: sha('receipt.pdf bytes') },
      { kind: 'photo', sha256: sha('photo.jpg bytes') },
      { kind: 'carrier_tracking', sha256: sha('1Z999 tracking') },
    ],
    deliveredAt: '2026-11-30T19:00:00.000Z',
    nowMs: NOW,
    ...overrides,
  });
  const vendorSignature = vv.signPodBundleAsVendor(bundle, vendorWallet);
  const receiverSignature = vv.countersignPodBundle(bundle, vendorSignature, receiverWallet);
  return { bundle, vendor_signature: vendorSignature, receiver_signature: receiverSignature };
}

function gate(tier, proof, extra = {}) {
  return vv.evaluateVendorReleaseGate({
    tier, proof, escrow, finisher: finisher.address, codeHash: CODE_HASH, trust, nowMs: NOW, ...extra,
  });
}

describe('vendor verification: audit memo events', () => {
  it('registers the two hash-only vendor events', () => {
    assert.ok(ALLOWED_EVENTS.includes('vendor-oracle-attestation'));
    assert.ok(ALLOWED_EVENTS.includes('vendor-pod-verified'));
  });
});

describe('vendor verification: Tier 1 oracle_integrated', () => {
  it('signs a domain-separated payload bound to the escrow', () => {
    const { attestation: a } = bothAttestations()[0];
    const message = vv.oracleAttestationMessage(a);
    assert.ok(message.startsWith(`${vv.ORACLE_HEADER}\n`));
    for (const value of [donor.address, `escrow_sequence: ${SEQ}`, condition, orderRefHash, 'oracle_id: vendor-feed.example']) {
      assert.ok(message.includes(value));
    }
  });

  it('authorizes release with both registered oracle keys and returns an unsigned EscrowFinish', () => {
    const result = gate('oracle_integrated', { attestations: bothAttestations() });
    assert.equal(result.release_authorized, true, result.reason);
    const tx = result.unsigned_escrow_finish;
    assert.equal(tx.TransactionType, 'EscrowFinish');
    assert.equal(tx.Account, finisher.address);
    assert.equal(tx.Owner, donor.address);
    assert.equal(tx.OfferSequence, SEQ);
    assert.equal(tx.Condition, condition);
    assert.equal(tx.Fulfillment, undefined);
    assert.equal(tx.SigningPubKey, undefined);
    assert.equal(tx.TxnSignature, undefined);
    assert.equal(tx.Fee, '350');
    assert.equal(result.fulfillment_required, true);
    const decoded = decodeAuditMemo(tx.Memos[0]);
    assert.equal(decoded.memoType, 'verichar/vendor-oracle-attestation');
    assert.equal(decoded.payload.dataHash, hashCanonical(result.audit_data));
    assert.equal(verifyAuditMemo(tx.Memos, { event: 'vendor-oracle-attestation', data: result.audit_data, codeHash: CODE_HASH }).valid, true);
    assert.doesNotMatch(JSON.stringify(result.audit_data), /A-1001/);
  });

  it('accepts a locally supplied fulfillment only if it matches the condition', () => {
    const ok = gate('oracle_integrated', { attestations: bothAttestations() }, { fulfillment });
    assert.equal(ok.release_authorized, true);
    assert.equal(ok.unsigned_escrow_finish.Fulfillment, fulfillment);
    assert.equal(ok.fulfillment_required, false);
    const other = generateConditionPair();
    assert.equal(gate('oracle_integrated', { attestations: bothAttestations() }, { fulfillment: other.fulfillment }).reason,
      'fulfillment_condition_mismatch');
  });

  it('fails closed when only one registered oracle key confirms', () => {
    const result = gate('oracle_integrated', { attestations: [bothAttestations()[0]] });
    assert.equal(result.release_authorized, false);
    assert.equal(result.reason, 'missing_required_oracle_role');
    assert.equal(result.unsigned_escrow_finish, null);
    assert.equal(result.audit_memo, null);
  });

  it('rejects a tampered payload', () => {
    const [a, b] = bothAttestations();
    const tampered = { ...a, attestation: { ...a.attestation, order_ref_hash: sha('other order') } };
    assert.equal(gate('oracle_integrated', { attestations: [tampered, b] }).reason, 'bad_signature');
  });

  it('rejects the wrong signer and unregistered oracle keys', () => {
    const forged = attestation('vendor-feed.example', 'vendor_fulfillment', rogueOracle);
    assert.equal(gate('oracle_integrated', { attestations: [forged, bothAttestations()[1]] }).reason, 'oracle_key_mismatch');
    const unknown = attestation('rogue.example', 'vendor_fulfillment', rogueOracle);
    assert.equal(gate('oracle_integrated', { attestations: [unknown, bothAttestations()[1]] }).reason, 'oracle_not_registered');
    const wrongRole = attestation('carrier-feed.example', 'vendor_fulfillment', carrierOracle);
    assert.equal(vv.verifyOracleAttestation(wrongRole, { registry, nowMs: NOW }).reason, 'oracle_role_mismatch');
  });

  it('rejects expired, not-yet-valid, and replayed attestations', () => {
    const atts = bothAttestations();
    const longEscrow = { ...escrow, cancel_after: escrow.cancel_after + 86400 };
    assert.equal(gate('oracle_integrated', { attestations: atts }, { nowMs: NOW + 2 * 3600 * 1000, escrow: longEscrow }).reason, 'expired');
    const future = attestation('vendor-feed.example', 'vendor_fulfillment', vendorOracle, { nowMs: NOW + 3600 * 1000, deliveredAt: undefined });
    assert.equal(vv.verifyOracleAttestation(future, { registry, nowMs: NOW }).reason, 'not_yet_valid');
    const seen = new Set([vv.oracleAttestationHash(atts[0].attestation)]);
    assert.equal(gate('oracle_integrated', { attestations: atts }, { seen }).reason, 'replayed');
  });

  it('rejects attestations for another escrow, condition, or order', () => {
    const other = generateConditionPair();
    const wrongCondition = attestation('vendor-feed.example', 'vendor_fulfillment', vendorOracle, { condition: other.condition });
    assert.equal(gate('oracle_integrated', { attestations: [wrongCondition, bothAttestations()[1]] }).reason, 'escrow_mismatch');
    const wrongSeq = attestation('vendor-feed.example', 'vendor_fulfillment', vendorOracle, { escrowSequence: SEQ + 1 });
    assert.equal(gate('oracle_integrated', { attestations: [wrongSeq, bothAttestations()[1]] }).reason, 'escrow_mismatch');
    const otherOrder = attestation('carrier-feed.example', 'delivery_confirmation', carrierOracle, { orderRefHash: sha('x') });
    assert.equal(gate('oracle_integrated', { attestations: [bothAttestations()[0], otherOrder] }).reason, 'order_ref_mismatch');
  });

  it('rejects the same oracle key counted twice and extra fields', () => {
    const a = bothAttestations()[0];
    assert.equal(gate('oracle_integrated', { attestations: [a, a] }).reason, 'duplicate_oracle');
    const extra = { ...a, attestation: { ...a.attestation, customer_name: 'Jane' } };
    assert.equal(vv.verifyOracleAttestation(extra, { registry, nowMs: NOW }).reason, 'unexpected_attestation_fields');
  });

  it('requires every registry entry to be independent of VeriChar', () => {
    assert.throws(() => vv.normalizeOracleRegistry([{ ...registry[0], independent_of_verichar: false }]), /independent_of_verichar/);
    assert.throws(() => vv.normalizeOracleRegistry([registry[0], registry[0]]), /duplicate/);
    assert.equal(gate('oracle_integrated', { attestations: bothAttestations() }, { trust: { oracleRegistry: [] } }).reason,
      'oracle_not_registered');
  });
});

describe('vendor verification: Tier 2 proof_of_delivery', () => {
  it('authorizes release with vendor signature and charity countersignature', () => {
    const result = gate('proof_of_delivery', podProof());
    assert.equal(result.release_authorized, true, result.reason);
    const memo = decodeAuditMemo(result.unsigned_escrow_finish.Memos[0]);
    assert.equal(memo.memoType, 'verichar/vendor-pod-verified');
    assert.equal(memo.payload.dataHash, hashCanonical(result.audit_data));
    const serialized = JSON.stringify(result.unsigned_escrow_finish);
    assert.doesNotMatch(serialized, /receipt\.pdf|photo\.jpg|1Z999/);
  });

  it('is independent of evidence order', () => {
    const p = podProof();
    const reordered = { ...p.bundle, evidence_hashes: [...p.bundle.evidence_hashes].reverse() };
    assert.equal(vv.podBundleHash(reordered), vv.podBundleHash(p.bundle));
  });

  it('accepts an independent verifier as the countersigner when trusted', () => {
    const verifier = xrpl.Wallet.generate();
    const p = podProof({ receiverAddress: verifier.address, receiverRole: 'independent_verifier' }, { receiverWallet: verifier });
    assert.equal(gate('proof_of_delivery', p).reason, 'receiver_not_trusted');
    assert.equal(gate('proof_of_delivery', p, { trust: { trustedReceivers: [verifier.address] } }).release_authorized, true);
  });

  it('fails closed without the charity countersignature', () => {
    const { bundle, vendor_signature: vendorSignature } = podProof();
    const result = gate('proof_of_delivery', { bundle, vendor_signature: vendorSignature });
    assert.equal(result.release_authorized, false);
    assert.equal(result.reason, 'missing_receiver_countersignature');
    assert.equal(result.unsigned_escrow_finish, null);
  });

  it('rejects tampered evidence and swapped signatures', () => {
    const p = podProof();
    const tampered = { ...p, bundle: { ...p.bundle, evidence_hashes: [{ kind: 'photo', sha256: sha('different photo') }] } };
    assert.equal(gate('proof_of_delivery', tampered).reason, 'bad_vendor_signature');
    const swapped = { ...p, receiver_signature: { ...p.receiver_signature, signature: p.vendor_signature.signature } };
    assert.equal(gate('proof_of_delivery', swapped).reason, 'bad_receiver_signature');
  });

  it('rejects the wrong signer for vendor or receiver', () => {
    const p = podProof();
    const strangerSig = vv.signPodBundleAsVendor({ ...p.bundle, vendor_address: stranger.address }, stranger);
    assert.equal(gate('proof_of_delivery', { ...p, vendor_signature: strangerSig }).reason, 'vendor_key_mismatch');
    const strangerCounter = { public_key: stranger.publicKey, signature: p.receiver_signature.signature };
    assert.equal(gate('proof_of_delivery', { ...p, receiver_signature: strangerCounter }).reason, 'receiver_key_mismatch');
  });

  it('requires the vendor to be the escrow Destination', () => {
    const p = podProof({ vendorAddress: stranger.address }, { vendorWallet: stranger });
    assert.equal(gate('proof_of_delivery', p).reason, 'vendor_not_escrow_destination');
  });

  it('rejects expired, replayed, and mismatched-condition bundles', () => {
    const p = podProof();
    const longEscrow = { ...escrow, cancel_after: escrow.cancel_after + 86400 };
    assert.equal(gate('proof_of_delivery', p, { nowMs: NOW + 2 * 3600 * 1000, escrow: longEscrow }).reason, 'expired');
    assert.equal(gate('proof_of_delivery', p, { seen: new Set([vv.podBundleHash(p.bundle)]) }).reason, 'replayed');
    const other = generateConditionPair();
    assert.equal(gate('proof_of_delivery', podProof({ condition: other.condition })).reason, 'escrow_mismatch');
  });

  it('refuses self-countersigning and malformed evidence', () => {
    assert.throws(() => vv.createPodBundle({
      escrowOwner: donor.address, escrowSequence: SEQ, condition, vendorAddress: vendor.address,
      receiverAddress: vendor.address, evidenceHashes: [{ kind: 'receipt', sha256: sha('r') }], nowMs: NOW,
    }), /receiver_not_independent/);
    assert.throws(() => podProof({ evidenceHashes: [{ kind: 'receipt', sha256: 'Jane Doe, 1 Main St' }] }), /invalid_evidence_hash/);
    assert.throws(() => podProof({ evidenceHashes: [] }), /missing_evidence/);
  });
});

describe('vendor verification: unified gate fails closed', () => {
  it('rejects unknown tiers, missing proofs, and bad finisher', () => {
    assert.equal(gate('cash_on_delivery', {}).reason, 'invalid_vendor_tier');
    assert.equal(gate('oracle_integrated', undefined).reason, 'missing_attestations');
    assert.equal(gate('proof_of_delivery', undefined).reason, 'malformed_bundle');
    assert.equal(gate('proof_of_delivery', podProof(), { finisher: 'not-an-address' }).reason, 'invalid_finisher');
  });

  it('refuses an expired, unfinishable, or uncapped escrow', () => {
    const p = podProof();
    const nowRipple = xrpl.unixTimeToRippleTime(NOW);
    assert.equal(gate('proof_of_delivery', p, { escrow: { ...escrow, cancel_after: nowRipple + 10 } }).reason, 'escrow_expired');
    assert.equal(gate('proof_of_delivery', p, { escrow: { ...escrow, finish_after: nowRipple + 600 } }).reason, 'escrow_not_yet_finishable');
    const { cancel_after: _ignored, ...noCancel } = escrow;
    assert.equal(gate('proof_of_delivery', p, { escrow: noCancel }).reason, 'escrow_missing_cancel_after');
    assert.equal(gate('proof_of_delivery', p, { escrow: { ...escrow, condition: 'A0028000' } }).reason, 'invalid_condition');
  });

  it('refuses to build a memo without a real code hash', () => {
    assert.equal(gate('proof_of_delivery', podProof(), { codeHash: 'main' }).reason, 'invalid_code_hash');
  });
});

describe('vendor verification: trust config', () => {
  it('defaults to empty trust anchors so releases fail closed', () => {
    const t = vv.readVendorTrustConfig({});
    assert.equal(t.oracleRegistry.size, 0);
    assert.equal(t.trustedReceivers.size, 0);
  });

  it('rejects invalid trust JSON', () => {
    assert.throws(() => vv.readVendorTrustConfig({ VENDOR_ORACLE_REGISTRY_JSON: '{' }), /valid JSON/);
    assert.throws(() => vv.readVendorTrustConfig({ VENDOR_POD_TRUSTED_RECEIVERS_JSON: '["nope"]' }), /classic XRPL/);
  });
});

describe('vendor verification API', () => {
  let server;
  let baseUrl;
  let ledgerRequests;
  const token = 'test-token-ledger-reader-0123456789abcdef';

  before(async () => {
    ledgerRequests = [];
    server = createApiServer({
      tokenRecords: [{ keyHash: sha(token), tenantId: 'tenant-a', scopes: ['ledger:read'] }],
      vendorTrust: { oracleRegistry: vv.normalizeOracleRegistry(registry), trustedReceivers: new Set([charity.address]) },
      codeHash: CODE_HASH,
      now: () => NOW,
      openTestnetClient: async () => ({
        request: async (request) => {
          ledgerRequests.push(request);
          if (request.escrow.seq !== SEQ) {
            const error = new Error('entryNotFound');
            error.data = { error: 'entryNotFound' };
            throw error;
          }
          return {
            result: {
              node: {
                LedgerEntryType: 'Escrow',
                Account: donor.address,
                Destination: vendor.address,
                Condition: condition,
                CancelAfter: escrow.cancel_after,
                Amount: '100000',
              },
            },
          };
        },
        isConnected: () => true,
        disconnect: async () => {},
      }),
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  const post = (path, body, headers = {}) => fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const route = '/v1/networks/testnet/vendor-verification/verify';

  it('verifies a Tier 2 bundle statelessly and prepares an unsigned EscrowFinish', async () => {
    const response = await post(route, {
      tier: 'proof_of_delivery', proof: podProof(), escrow, prepare_escrow_finish: true, finisher: finisher.address,
    });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.release_authorized, true, body.reason);
    assert.equal(body.signed_by_verichar, false);
    assert.equal(body.stored, false);
    assert.equal(body.escrow_source, 'caller_supplied');
    assert.equal(body.unsigned_escrow_finish.TransactionType, 'EscrowFinish');
    assert.equal(body.unsigned_escrow_finish.Fulfillment, undefined);
    assert.equal(body.fulfillment_required, true);
  });

  it('verifies Tier 1 without preparing a transaction unless asked', async () => {
    const response = await post(route, { tier: 'oracle_integrated', proof: { attestations: bothAttestations() }, escrow });
    const body = await response.json();
    assert.equal(body.release_authorized, true, body.reason);
    assert.equal(body.unsigned_escrow_finish, null);
    assert.equal(ledgerRequests.length, 0);
  });

  it('reports fail-closed reasons', async () => {
    const { bundle, vendor_signature: vendorSignature } = podProof();
    const body = await (await post(route, { tier: 'proof_of_delivery', proof: { bundle, vendor_signature: vendorSignature }, escrow })).json();
    assert.equal(body.release_authorized, false);
    assert.equal(body.reason, 'missing_receiver_countersignature');
  });

  it('refuses any seed, key, preimage, or fulfillment in the request', async () => {
    for (const field of ['seed', 'secret', 'fulfillment', 'preimage', 'private_key']) {
      const response = await post(route, { tier: 'proof_of_delivery', proof: podProof(), escrow, [field]: 'x' });
      assert.equal(response.status, 400);
      assert.deepEqual(await response.json(), { error: 'secret_fields_not_accepted' });
    }
    const nested = await post(route, { tier: 'proof_of_delivery', proof: { ...podProof(), fulfillment }, escrow });
    assert.equal(nested.status, 400);
  });

  it('reads the escrow from Testnet only for an authorized ledger reader', async () => {
    const body = { tier: 'proof_of_delivery', proof: podProof(), escrow: { owner: donor.address, sequence: SEQ }, verify_on_ledger: true };
    assert.equal((await post(route, body)).status, 401);
    const ok = await post(route, body, { authorization: `Bearer ${token}` });
    const result = await ok.json();
    assert.equal(result.release_authorized, true, result.reason);
    assert.equal(result.escrow_source, 'testnet_ledger');
    assert.deepEqual(ledgerRequests.at(-1).escrow, { owner: donor.address, seq: SEQ });
    const missing = await post(route, { ...body, escrow: { owner: donor.address, sequence: SEQ + 9 } }, { authorization: `Bearer ${token}` });
    assert.equal(missing.status, 404);
    assert.deepEqual(await missing.json(), { error: 'escrow_not_found' });
  });

  it('requires a finisher and code hash before preparing EscrowFinish', async () => {
    const response = await post(route, { tier: 'proof_of_delivery', proof: podProof(), escrow, prepare_escrow_finish: true });
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: 'invalid_finisher' });
  });

  it('keeps Mainnet and other networks unavailable', async () => {
    for (const network of ['mainnet', 'devnet']) {
      const response = await post(`/v1/networks/${network}/vendor-verification/verify`, { tier: 'proof_of_delivery' });
      assert.equal(response.status, 404);
      assert.deepEqual(await response.json(), { error: 'network_unavailable' });
    }
  });

  it('accepts only POST', async () => {
    const response = await fetch(`${baseUrl}${route}`);
    assert.equal(response.status, 405);
  });

  it('keeps all four product doors closed and the credentials endpoint seedless', async () => {
    for (const path of ['/v1/donations', '/v1/receipts', '/v1/charities/abc/verify', '/v1/networks/testnet/transactions']) {
      const response = await post(path, {});
      assert.equal(response.status, 403);
      assert.equal((await response.json()).error, 'compliance_closed');
    }
    const credentials = await post('/v1/networks/testnet/credentials', { seed: 'sEd...' });
    assert.equal(credentials.status, 405);
  });
});

describe('vendor verification on live XRPL Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  const { connectClient } = require('../src/client');
  const { fundTestWallets } = require('./helpers/testnetFaucet');
  const { createConditionalEscrow } = require('../src/escrow');
  const { extractTxHash } = require('../src/auditMemo');
  const { fetchValidatedAuditMemo } = require('./helpers/testnetLookup');
  let client;

  before(async () => {
    client = await connectClient();
  });

  after(async () => {
    if (client && client.isConnected()) await client.disconnect();
  });

  it('EscrowCreate, Tier 2 proof-of-delivery verification, then EscrowFinish with a verichar/vendor-pod-verified memo', { timeout: 300_000 }, async () => {
    // One faucet hit: donor; vendor and finisher are funded by Payment. The charity only
    // signs off-ledger, so it needs no account.
    const [liveDonor, liveVendor, liveFinisher] = await fundTestWallets(client, 3);
    const liveCharity = xrpl.Wallet.generate('ed25519');
    const amountDrops = '1000000';
    const created = await createConditionalEscrow(client, liveDonor, {
      destination: liveVendor.address,
      amountDrops,
      cancelAfterSeconds: 900,
    });

    const onLedger = await vv.fetchEscrowFacts(client, { owner: liveDonor.address, sequence: created.sequence });
    assert.equal(onLedger.condition, created.condition);
    assert.equal(onLedger.destination, liveVendor.address);
    assert.equal(onLedger.cancel_after, created.cancelAfter);

    const bundle = vv.createPodBundle({
      escrowOwner: liveDonor.address,
      escrowSequence: created.sequence,
      condition: created.condition,
      vendorAddress: liveVendor.address,
      receiverAddress: liveCharity.address,
      evidenceHashes: [
        { kind: 'receipt', sha256: sha(`receipt ${created.sequence}`) },
        { kind: 'carrier_tracking', sha256: sha(`tracking ${created.sequence}`) },
      ],
    });
    const vendorSignature = vv.signPodBundleAsVendor(bundle, liveVendor);
    const receiverSignature = vv.countersignPodBundle(bundle, vendorSignature, liveCharity);

    const fee = await client.request({ command: 'fee' });
    const result = vv.evaluateVendorReleaseGate({
      tier: 'proof_of_delivery',
      proof: { bundle, vendor_signature: vendorSignature, receiver_signature: receiverSignature },
      escrow: onLedger,
      finisher: liveFinisher.address,
      codeHash: CODE_HASH,
      trust: { trustedReceivers: [liveCharity.address] },
      // Fulfillment added only here, on the finisher's own machine.
      fulfillment: created.fulfillment,
      referenceFeeDrops: fee.result.drops.base_fee,
    });
    assert.equal(result.release_authorized, true, result.reason);

    const before = await client.getXrpBalance(liveVendor.address);
    const prepared = await client.autofill(result.unsigned_escrow_finish);
    if (BigInt(prepared.Fee) < BigInt(result.unsigned_escrow_finish.Fee)) prepared.Fee = result.unsigned_escrow_finish.Fee;
    const signed = liveFinisher.sign(prepared);
    const submitted = await client.submitAndWait(signed.tx_blob);
    assert.equal(submitted.result.meta.TransactionResult, 'tesSUCCESS');
    const hash = extractTxHash(submitted.result);
    console.log('Testnet EscrowFinish with verichar/vendor-pod-verified memo:', hash);

    const lookup = await fetchValidatedAuditMemo(client, hash, {
      event: 'vendor-pod-verified',
      data: result.audit_data,
      codeHash: CODE_HASH,
    });
    assert.equal(lookup.validated, true);
    assert.equal(lookup.valid, true);
    assert.equal(lookup.decoded.memoType, 'verichar/vendor-pod-verified');

    const afterBalance = await client.getXrpBalance(liveVendor.address);
    assert.equal(Math.round((Number(afterBalance) - Number(before)) * 1e6), Number(amountDrops));
    assert.equal(await vv.fetchEscrowFacts(client, { owner: liveDonor.address, sequence: created.sequence }), null);
  });
});

describe('vendor destination DepositAuth / RequireDest pre-checks (X-4, offline)', () => {
  const gating = require('../src/depositGating');
  const token = 'test-token-ledger-reader-x4-0123456789abcdef';
  let server;
  let baseUrl;
  let destinationFlags = 0;
  let preauthorized = false;
  let accountMissing = false;

  before(async () => {
    server = createApiServer({
      tokenRecords: [{ keyHash: sha(token), tenantId: 'tenant-a', scopes: ['ledger:read'] }],
      vendorTrust: { oracleRegistry: vv.normalizeOracleRegistry(registry), trustedReceivers: new Set([charity.address]) },
      codeHash: CODE_HASH,
      now: () => NOW,
      rateLimiter: null,
      openTestnetClient: async () => ({
        request: async (request) => {
          if (request.command === 'ledger_entry') {
            return {
              result: {
                node: {
                  LedgerEntryType: 'Escrow', Account: donor.address, Destination: vendor.address,
                  Condition: condition, CancelAfter: escrow.cancel_after, Amount: '100000',
                },
              },
            };
          }
          if (request.command === 'account_info') {
            if (accountMissing) {
              const error = new Error('actNotFound');
              error.data = { error: 'actNotFound' };
              throw error;
            }
            return { result: { validated: true, account_data: { Account: request.account, Flags: destinationFlags } } };
          }
          if (request.command === 'deposit_authorized') {
            assert.equal(request.source_account, finisher.address);
            assert.equal(request.destination_account, vendor.address);
            return { result: { validated: true, deposit_authorized: preauthorized, ledger_index: 9 } };
          }
          throw new Error(`unexpected ${request.command}`);
        },
        isConnected: () => true,
        disconnect: async () => {},
      }),
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(() => new Promise((resolve) => server.close(resolve)));

  const verify = () => fetch(`${baseUrl}/v1/networks/testnet/vendor-verification/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({
      tier: 'proof_of_delivery', proof: podProof(), escrow: { owner: donor.address, sequence: SEQ },
      verify_on_ledger: true, prepare_escrow_finish: true, finisher: finisher.address,
    }),
  }).then((r) => r.json());

  it('prepares EscrowFinish when the destination has no DepositAuth', async () => {
    destinationFlags = 0;
    const body = await verify();
    assert.equal(body.release_authorized, true, body.reason);
    assert.deepEqual(body.destination_checks, {
      checked_on_ledger: true, require_dest_tag: false, deposit_auth: false, finisher_authorized: true,
    });
    assert.equal(body.unsigned_escrow_finish.TransactionType, 'EscrowFinish');
  });

  it('fails closed when DepositAuth blocks a finisher that is not preauthorized', async () => {
    destinationFlags = gating.LSF_DEPOSIT_AUTH;
    preauthorized = false;
    const body = await verify();
    assert.equal(body.release_authorized, false);
    assert.equal(body.reason, 'destination_deposit_auth_blocks_finisher');
    assert.equal(body.unsigned_escrow_finish, null);
    assert.equal(body.destination_checks.deposit_auth, true);
  });

  it('allows a preauthorized finisher under DepositAuth', async () => {
    destinationFlags = gating.LSF_DEPOSIT_AUTH;
    preauthorized = true;
    const body = await verify();
    assert.equal(body.release_authorized, true, body.reason);
    assert.equal(body.destination_checks.finisher_authorized, true);
  });

  it('caller-supplied escrow facts are marked as not checked on-ledger', async () => {
    const response = await fetch(`${baseUrl}/v1/networks/testnet/vendor-verification/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ tier: 'proof_of_delivery', proof: podProof(), escrow }),
    });
    assert.deepEqual((await response.json()).destination_checks, { checked_on_ledger: false });
  });

  it('Xaman builder: refuses a missing DestinationTag, and always reads RequireDest/DepositAuth on the ledger', async () => {
    const post = (extra) => fetch(`${baseUrl}/v1/networks/testnet/xaman/escrow-payload`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        account: donor.address, destination: vendor.address, amount_drops: '1000000', condition,
        cancel_after: xrpl.unixTimeToRippleTime(NOW) + 86400, check_destination: true, ...extra,
      }),
    });
    destinationFlags = gating.LSF_REQUIRE_DEST_TAG | gating.LSF_DEPOSIT_AUTH;
    const refused = await post({});
    assert.equal(refused.status, 400);
    assert.deepEqual(await refused.json(), { error: 'invalid_destination_tag' }, 'every gift carries a tag >= 1');
    const unconditional = await post({ destination_tag: 7, check_destination: false });
    assert.equal(unconditional.status, 200);
    assert.equal((await unconditional.json()).destination_checks.checked_on_ledger, true, 'the ledger check is not optional');

    const ok = await post({ destination_tag: 7 });
    assert.equal(ok.status, 200);
    const body = await ok.json();
    assert.equal(body.xaman_payload.txjson.DestinationTag, 7);
    assert.deepEqual(body.destination_checks, {
      checked_on_ledger: true, require_dest_tag: true, deposit_auth: true,
      finish_requires: 'destination_or_preauthorized_finisher',
    });

    accountMissing = true;
    const missing = await post({ destination_tag: 7 });
    accountMissing = false;
    assert.equal(missing.status, 400);
    assert.deepEqual(await missing.json(), { error: 'destination_not_found' });

    const badFlag = await post({ check_destination: 'yes', destination_tag: 7 });
    assert.equal(badFlag.status, 400);
  });

  it('pure builder rejects a missing or zero tag, and a tag-less EscrowCreate under RequireDest', () => {
    const rails = require('../src/donationRails');
    const params = {
      account: donor.address, destination: vendor.address, amountDrops: '1000000', condition,
      cancelAfter: xrpl.unixTimeToRippleTime(NOW) + 86400, nowMs: NOW, controlledAddresses: new Set(),
    };
    assert.throws(() => rails.buildXamanEscrowPayload({ ...params, destinationRequirements: { requireDestTag: true } }),
      (error) => error.code === 'invalid_destination_tag');
    assert.throws(() => rails.buildXamanEscrowPayload({ ...params, destinationTag: 0 }), (error) => error.code === 'invalid_destination_tag');
    const built = rails.buildXamanEscrowPayload({ ...params, destinationTag: 9, destinationRequirements: { requireDestTag: true } });
    assert.deepEqual([built.txjson.Destination, built.txjson.DestinationTag], [vendor.address, 9]);
  });
});
