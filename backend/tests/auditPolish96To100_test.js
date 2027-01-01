'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const xrpl = require('xrpl');

const { createApiServer } = require('../src/api');
const { createApplicationStore } = require('../src/applicationStore');
const { validateApplication } = require('../src/applicationData');
const { evaluateVendorRegistries } = require('../src/vendorRegistryCheck');
const { validateReliefApplicant } = require('../src/verinowVerification');
const { parseLeieCsv, createMemoryLeieIndex } = require('../src/careScreening');
const runLeieSync = require('../src/runLeieSync');
const {
  decideCredentialAction,
  MIN_CREDENTIAL_REMAINING_SECONDS,
  PROACTIVE_RENEWAL_WINDOW_SECONDS,
} = require('../src/credentialLifecycle');
const { assertClientNetworkId, fundWallet } = require('../src/client');
const { NETWORK_CONFIG } = require('../src/config');
const Vault = require('../src/keyVault');
const releaseKit = require('../src/releaseKit');
const partyKeys = require('../src/partyKeys');
const oracleMemo = require('../src/oracleMemo');
const { syncOfacLegacyDatasets } = require('../src/ofacDatasetSync');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryReviewStore } = require('../src/reviewStore');
const { createMemoryNonceStore } = require('../src/walletProofNonces');

const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const DATA_KEY = randomBytes(32);

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve(`http://127.0.0.1:${port}`);
    });
  });
}

describe('Audit polish bundle (96 -> 100)', () => {
  describe('1. api.js & accountSecurityApi.js: 16 KiB cap (413) & tokenRecords boot check', () => {
    it('fails closed at boot if tokenRecords contains a malformed keyHash', () => {
      assert.throws(
        () => createApiServer({
      verifyContactStartChallenge: async () => true,
          tokenRecords: [{ keyHash: 'not-a-valid-sha256', tenantId: 't1', scopes: ['read'] }],
          applicationStore: createApplicationStore(),
          applicationDataKey: DATA_KEY,
          rateLimiter: null,
        }),
        /SECURITY: API token records require a 64-hex-char SHA-256 keyHash/
      );
      assert.throws(
        () => createApiServer({
      verifyContactStartChallenge: async () => true,
          tokenRecords: 'not-an-array',
          applicationStore: createApplicationStore(),
          applicationDataKey: DATA_KEY,
          rateLimiter: null,
        }),
        /SECURITY: tokenRecords must be an array/
      );
    });

    it('returns 413 payload_too_large on oversized (> 16 KiB) account-security payloads', async () => {
      const server = createApiServer({
      verifyContactStartChallenge: async () => true,
        tokenRecords: [],
        corsOrigins: ['https://verichar.net'],
        applicationStore: createApplicationStore(),
        applicationDataKey: DATA_KEY,
        accountSecurityStore: createMemoryAccountSecurityStore(),
        rateLimiter: null,
        railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      });
      const base = await listen(server);
      try {
        const huge = JSON.stringify({ email: 'a@example.org', pad: 'x'.repeat(20 * 1024) });
        const res = await fetch(`${base}/v1/account/contact/start`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', origin: 'https://verichar.net' },
          body: huge,
        });
        assert.equal(res.status, 413);
        const body = await res.json();
        assert.equal(body.error, 'payload_too_large');
      } finally {
        server.close();
      }
    });
  });

  describe('2. verinowVerification.js & vendorRegistryCheck.js domain handling', () => {
    it('normalizes uppercase vendor domains to lowercase before validation and hashing', () => {
      const token = 'VerifyToken_1234567890';
      const common = {
        legalName: 'Acme Medical Supply LLC',
        ein: '12-3456789',
        payoutAddress: xrpl.Wallet.generate().classicAddress,
        tier: 'proof_of_delivery',
        stateRegistration: {
          jurisdiction: 'TX',
          entityStatus: 'Active',
          sourceUrl: 'https://mycpa.cpa.state.tx.us/coa/',
          retrievedAt: '2026-12-20T00:00:00Z',
        },
        nowMs: Date.parse('2026-12-25T00:00:00Z'),
      };
      const upper = evaluateVendorRegistries({
        ...common,
        domainProof: {
          domain: '  ACME-Supply.COM  ',
          method: 'dns_txt',
          token,
          observedValues: [`verichar-site-verification=${token}`],
        },
      });
      const lower = evaluateVendorRegistries({
        ...common,
        domainProof: {
          domain: 'acme-supply.com',
          method: 'dns_txt',
          token,
          observedValues: [`verichar-site-verification=${token}`],
        },
      });
      assert.equal(upper.checks.domain.matched, true);
      assert.equal(upper.checks.domain.domainHash, lower.checks.domain.domainHash);
      assert.ok(!upper.reasons.includes('domain_invalid'));
    });

    it('handles missing/empty officialEmail domains cleanly without throwing', () => {
      const res = validateReliefApplicant({
        applicantType: 'relief_charity',
        officialEmail: { address: '', verified: true, method: 'challenge_response' },
      });
      assert.equal(res.valid, false);
      assert.ok(res.errors.includes('official_email_invalid'));
    });
  });

  describe('3. applicationData.js: classic XRPL address validation', () => {
    it('accepts a valid classic XRPL address and rejects X-addresses', () => {
      const wallet = xrpl.Wallet.generate();
      const xAddress = xrpl.classicAddressToXAddress(wallet.classicAddress, false, true);
      const baseInput = {
        kind: 'charity',
        privacyConsent: true,
        organizationName: 'Clean Water Fund Inc',
        taxId: '12-3456789',
        contactName: 'Jane Doe',
        contactEmail: 'jane@cleanwater.org',
        website: 'https://cleanwater.org',
        summary: 'Clean water access for underserved communities.',
        country: 'US',
      };

      const ok = validateApplication({ ...baseInput, xrplAccount: wallet.classicAddress });
      assert.equal(ok.privateData.xrplAccount, wallet.classicAddress);

      assert.throws(
        () => validateApplication({ ...baseInput, xrplAccount: xAddress }),
        /invalid_xrpl_account/
      );
    });
  });

  describe('4. careScreening.js & runLeieSync.js: LEIE placeholder sentinels & HTTPS parity', () => {
    const HEADER = 'LASTNAME,FIRSTNAME,MIDNAME,BUSNAME,GENERAL,SPECIALTY,UPIN,NPI,DOB,ADDRESS,CITY,STATE,ZIP,EXCLTYPE,EXCLDATE,REINDATE,WAIVERDATE,WVRSTATE';

    it('ignores placeholder NPI/name sentinels (0000000000, NULL, N/A, empty) in CSV and screening', async () => {
      const csv = [
        HEADER,
        'NULL,NULL,,NULL,,,,0000000000,,,,TX,75001,1128a1,20200101,,,',
        'N/A,NONE,,N/A,,,,0000000000,,,,CA,90001,1128a1,20200101,,,',
        'DOE,JANE,,ACME CLINIC,,,,1234567893,,,,TX,75001,1128a1,20200101,,,',
      ].join('\n');
      const parsed = parseLeieCsv(csv);
      assert.equal(parsed.keys.some((k) => k.value === '0000000000'), false);
      assert.equal(parsed.keys.some((k) => k.value === 'null' || k.value === 'null null'), false);
      assert.equal(parsed.keys.some((k) => k.kind === 'npi' && k.value === '1234567893'), true);

      const idx = createMemoryLeieIndex(parsed);
      const zeroRes = await idx.screen({ npi: '0000000000', names: ['Clean Provider'], state: 'TX' });
      assert.equal(zeroRes.npiHit, false);
      assert.equal(zeroRes.nameHit, false);

      const nullRes = await idx.screen({ npi: 'NULL', names: ['NULL NULL'], state: 'TX' });
      assert.equal(nullRes.npiHit, false);
      assert.equal(nullRes.nameHit, false);

      const realHit = await idx.screen({ npi: '1234567893', names: ['Other'], state: 'TX' });
      assert.equal(realHit.npiHit, true);
    });

    it('runLeieSync refuses non-HTTPS or non-official LEIE_URL fail-closed', async () => {
      const logs = [];
      const fakePool = { query: async () => ({ rows: [] }), end: async () => {} };
      const r1 = await runLeieSync.main([], {
        env: { LEIE_URL: 'http://oig.hhs.gov/exclusions/downloadables/UPDATED.csv' },
        log: (l) => logs.push(JSON.parse(l)),
        pool: fakePool,
      });
      assert.equal(r1.code, 1);
      assert.equal(logs[0].error, 'leie_url_not_allowed');

      const r2 = await runLeieSync.main([], {
        env: { LEIE_URL: 'https://evil.example.com/UPDATED.csv' },
        log: (l) => logs.push(JSON.parse(l)),
        pool: fakePool,
      });
      assert.equal(r2.code, 1);
      assert.equal(logs[1].error, 'leie_url_not_allowed');
    });
  });

  describe('5. partyKeys.js & releaseKit.js: backup-officer key signature & binding verification', () => {
    it('verifies XRPL-signed backup-officer keys and rejects forged, swapped, or mismatched bindings', async () => {
      const needId = randomUUID();
      const charityWallet = xrpl.Wallet.generate();
      const vendorWallet = xrpl.Wallet.generate();
      const attackerWallet = xrpl.Wallet.generate();

      const primaryVendor = await releaseKit.generatePartyKeyPair();
      const primaryCharity = await releaseKit.generatePartyKeyPair();
      const backupCharity = await releaseKit.generatePartyKeyPair();
      const otherKey = await releaseKit.generatePartyKeyPair();

      const stmt = partyKeys.backupKeyStatement({
        needId,
        role: 'charity_backup',
        address: charityWallet.classicAddress,
        publicKeyJwk: backupCharity.publicKeyJwk,
        officerLabel: 'Deputy Director',
      });
      const sig = partyKeys.signStatement(stmt, charityWallet);
      const validBackup = {
        publicKeyJwk: backupCharity.publicKeyJwk,
        keyId: stmt.keyId,
        role: 'charity_backup',
        officerLabel: 'Deputy Director',
        ...sig,
      };

      assert.equal(
        partyKeys.verifyBackupKeyBinding({ needId, role: 'charity_backup', address: charityWallet.classicAddress, backupKey: validBackup }),
        null
      );

      // Missing signature -> rejected
      assert.equal(
        partyKeys.verifyBackupKeyBinding({ needId, role: 'charity_backup', address: charityWallet.classicAddress, backupKey: { publicKeyJwk: backupCharity.publicKeyJwk } }),
        'backup_key_signature_missing'
      );

      // Signed by attacker wallet -> address_mismatch
      const forgedSig = partyKeys.signStatement({ ...stmt, address: attackerWallet.classicAddress }, attackerWallet);
      assert.equal(
        partyKeys.verifyBackupKeyBinding({ needId, role: 'charity_backup', address: charityWallet.classicAddress, backupKey: { ...validBackup, ...forgedSig } }),
        'address_mismatch'
      );

      // Swapped publicKeyJwk with original signature -> bad_signature / keyId mismatch
      assert.equal(
        partyKeys.verifyBackupKeyBinding({ needId, role: 'charity_backup', address: charityWallet.classicAddress, backupKey: { ...validBackup, publicKeyJwk: otherKey.publicKeyJwk } }),
        'backup_key_id_mismatch'
      );

      // Role mismatch -> rejected
      assert.equal(
        partyKeys.verifyBackupKeyBinding({ needId, role: 'vendor_backup', address: charityWallet.classicAddress, backupKey: validBackup }),
        'backup_key_role_mismatch'
      );

      // releaseKit.createReleaseKit with requireSignedBinding enforces binding
      const need = { id: needId, vendorAddress: vendorWallet.classicAddress, destinationTag: 1001, totalDrops: '10000000' };
      const keys = { vendor: { publicKeyJwk: primaryVendor.publicKeyJwk }, charity: { publicKeyJwk: primaryCharity.publicKeyJwk } };
      const verifier = (bk, role) => partyKeys.verifyBackupKeyBinding({
        needId,
        role,
        address: role === 'charity_backup' ? charityWallet.classicAddress : vendorWallet.classicAddress,
        backupKey: bk,
      });

      const kit = await releaseKit.createReleaseKit({
        need,
        keys,
        backupCharityKeys: [validBackup],
        requireSignedBinding: true,
        verifyBackupBinding: verifier,
      });
      assert.equal(kit.backupShares.length, 1);

      await assert.rejects(
        () => releaseKit.createReleaseKit({
          need,
          keys,
          backupCharityKeys: [{ publicKeyJwk: backupCharity.publicKeyJwk }],
          requireSignedBinding: true,
          verifyBackupBinding: verifier,
        }),
        /backup_charity_binding_invalid: backup_key_signature_missing/
      );

      await assert.rejects(
        () => releaseKit.createReleaseKit({
          need,
          keys,
          backupCharityKeys: [{ ...validBackup, keyId: 'f'.repeat(64) }],
        }),
        /backup_charity_key_id_mismatch/
      );
    });
  });

  describe('6. credentialLifecycle.js: proactive 120h renewal window', () => {
    const eligible = { eligible: true, shouldRevoke: false, reasons: [], auditData: {} };

    it('renews proactively when remaining lifetime is below 120h (MIN_CREDENTIAL_REMAINING_SECONDS)', () => {
      assert.equal(PROACTIVE_RENEWAL_WINDOW_SECONDS, 120 * 60 * 60);
      assert.equal(PROACTIVE_RENEWAL_WINDOW_SECONDS, MIN_CREDENTIAL_REMAINING_SECONDS);

      const nowClose = 820_000_000;
      assert.equal(
        decideCredentialAction({ exists: true, expired: false, closeTime: nowClose, expiration: nowClose + (119 * 3600) }, eligible),
        'renew'
      );
      assert.equal(
        decideCredentialAction({ exists: true, expired: false, closeTime: nowClose, expiration: nowClose + (120 * 3600) }, eligible),
        'noop'
      );
      assert.equal(
        decideCredentialAction({ exists: true, expired: false, closeTime: nowClose, expiration: nowClose + (200 * 3600) }, eligible),
        'noop'
      );
    });
  });

  describe('7. client.js: network_id check & Testnet-only fundWallet guard', () => {
    it('assertClientNetworkId passes on matching network_id and fails closed on mismatch', async () => {
      const okClient = { request: async () => ({ result: { info: { network_id: NETWORK_CONFIG.networkId } } }) };
      const res = await assertClientNetworkId(okClient);
      assert.equal(res.verified, true);
      assert.equal(res.networkId, NETWORK_CONFIG.networkId);

      const wrongId = NETWORK_CONFIG.networkId === 1 ? 0 : 1;
      const badClient = { request: async () => ({ result: { info: { network_id: wrongId } } }) };
      await assert.rejects(() => assertClientNetworkId(badClient), /XRPL network_id mismatch/);
    });

    it('fundWallet explicitly refuses Mainnet', async () => {
      const fakeClient = { fundWallet: async () => { throw new Error('should not be called'); } };
      await assert.rejects(
        () => fundWallet(fakeClient, { network: 'mainnet' }),
        /fundWallet is Testnet-only/
      );
    });
  });

  describe('8. keyVault.js: self-resealing removePrfSlot & removeRecoverySlot', () => {
    it('auto-reseals vaultVersion into AES-GCM AAD on slot removal and rejects missing reseal params', async () => {
      const accountId = randomUUID();
      const passcode = 'Correct-Horse-Battery-99!';
      const made = await Vault.createVault({ accountId, role: 'charity', passcode, kdf: Vault.newLegacyPbkdf2Kdf(600_000) });

      // Add PRF slot and remove it -> must immediately unlock without a separate resealVault call
      const prfOutput = randomBytes(32);
      const prfSalt = randomBytes(32);
      const withPrf = await Vault.addPrfSlot(made.record, {
        dek: made.dek,
        payload: made.payload,
        prfOutput,
        credentialId: 'cred-1',
        prfSalt,
        rpId: 'verichar.net',
        accountId,
      });
      assert.equal(withPrf.vaultVersion, 2);

      await assert.rejects(() => Vault.removePrfSlot(withPrf, 'cred-1'), /reseal_params_required/);

      const afterPrfRm = await Vault.removePrfSlot(withPrf, 'cred-1', {
        dek: made.dek,
        payload: made.payload,
        accountId,
      });
      assert.equal(afterPrfRm.vaultVersion, 3);
      assert.equal(afterPrfRm.slots.some((s) => s.kind === 'webauthn_prf'), false);
      const unlocked1 = await Vault.unlockWithPasscode(afterPrfRm, passcode, { accountId });
      assert.equal(unlocked1.payload.currentKeyId, made.payload.currentKeyId);

      // Add Recovery slot and remove it -> must immediately unlock without a separate resealVault call
      const rec = Vault.generateRecoveryKey();
      const withRec = await Vault.addRecoverySlot(afterPrfRm, {
        dek: made.dek,
        payload: made.payload,
        recoveryKey: rec.formatted,
        accountId,
      });
      assert.equal(withRec.record.vaultVersion, 4);

      await assert.rejects(() => Vault.removeRecoverySlot(withRec.record), /reseal_params_required/);

      const afterRecRm = await Vault.removeRecoverySlot(withRec.record, {
        dek: made.dek,
        payload: made.payload,
        accountId,
      });
      assert.equal(afterRecRm.vaultVersion, 5);
      assert.equal(afterRecRm.slots.some((s) => s.kind === 'recovery'), false);
      const unlocked2 = await Vault.unlockWithPasscode(afterRecRm, passcode, { accountId });
      assert.equal(unlocked2.payload.currentKeyId, made.payload.currentKeyId);
    });
  });

  describe('9. Rollover double-finish guard (state-machine collision fix)', () => {
    it('supersedes the original escrow release kit when the rollover replacement escrow is linked', async () => {
      const donorStore = createMemoryDonorStore();
      const needId = randomUUID();
      const vendor = xrpl.Wallet.generate();
      const donor = xrpl.Wallet.generate();
      const origEscrowId = randomUUID();
      const newEscrowId = randomUUID();
      const nowMs = Date.now();
      const cond1 = 'A0258020' + '11'.repeat(32) + '810120';
      const cond2 = 'A0258020' + '22'.repeat(32) + '810120';

      const req1 = await donorStore.startRequest({
        id: randomUUID(),
        needId,
        condition: cond1,
        sealedEnvelope: { alg: 'AES-256-GCM' },
        oracleShares: [],
        destination: vendor.classicAddress,
        destinationTag: 101,
        amountDrops: '10000000',
        cancelAfter: 900_000_000,
        method: 'manual',
        donorAccount: donor.classicAddress,
        expiresAt: nowMs + 600_000,
      }, nowMs);
      await donorStore.markLinked(req1.id, { escrowId: origEscrowId, createTxHash: 'A'.repeat(64), donorAccount: donor.classicAddress }, nowMs);
      assert.equal(await donorStore.isEscrowSuperseded(origEscrowId), false);

      // Start rollover request referencing origEscrowId and link it
      const req2 = await donorStore.startRequest({
        id: randomUUID(),
        needId,
        condition: cond2,
        sealedEnvelope: { alg: 'AES-256-GCM' },
        oracleShares: [],
        destination: vendor.classicAddress,
        destinationTag: 101,
        amountDrops: '10000000',
        cancelAfter: 905_000_000,
        method: 'manual',
        donorAccount: donor.classicAddress,
        expiresAt: nowMs + 600_000,
        rolledOverFromEscrowId: origEscrowId,
      }, nowMs + 1000);
      await donorStore.markLinked(req2.id, { escrowId: newEscrowId, createTxHash: 'B'.repeat(64), donorAccount: donor.classicAddress }, nowMs + 2000);

      // Original escrow is now superseded; replacement is active
      assert.equal(await donorStore.isEscrowSuperseded(origEscrowId), true);
      assert.equal(await donorStore.isEscrowSuperseded(newEscrowId), false);

      // Original kit cannot accept charityHalf (prevents finishing original escrow)
      const halfAttempt = await donorStore.setCharityHalf(cond1, { half: { c: 1 }, statement: { s: 1 } }, nowMs + 3000);
      assert.equal(halfAttempt.conflict, 'escrow_superseded_by_rollover');

      // Replacement kit CAN accept charityHalf
      const newHalf = await donorStore.setCharityHalf(cond2, { half: { c: 2 }, statement: { s: 2 } }, nowMs + 3000);
      assert.equal(newHalf.conflict, undefined);

      // listLinkedKitsForDestination (used by releaseEngine) excludes the superseded kit
      const activeKits = await donorStore.listLinkedKitsForDestination(vendor.classicAddress);
      assert.equal(activeKits.length, 1);
      assert.equal(activeKits[0].condition, cond2);
    });
  });

  describe('10. Duplicate invoice/evidence SHA-256 uniqueness guard', () => {
    it('accepts unique evidence hashes across escrows and rejects reusing the same SHA-256 on another escrow', async () => {
      const deliveryStore = createMemoryDeliveryStore();
      const needId = randomUUID();
      const vendor = xrpl.Wallet.generate().classicAddress;
      const charity = xrpl.Wallet.generate().classicAddress;
      const donor = xrpl.Wallet.generate().classicAddress;
      const nowMs = Date.now();

      deliveryStore.bindCurrentPayee((id) => id === needId ? vendor : null);
      const e1 = await deliveryStore.linkEscrow({
        id: randomUUID(), needId, owner: donor, sequence: 1, destination: vendor, destinationTag: 1,
        amountDrops: '10000000', condition: 'A0258020' + '33'.repeat(32) + '810120',
        cancelAfter: 900_000_000, createTxHash: 'C'.repeat(64),
      }, nowMs);
      const e2 = await deliveryStore.linkEscrow({
        id: randomUUID(), needId, owner: donor, sequence: 2, destination: vendor, destinationTag: 2,
        amountDrops: '10000000', condition: 'A0258020' + '44'.repeat(32) + '810120',
        cancelAfter: 900_000_000, createTxHash: 'D'.repeat(64),
      }, nowMs);

      const inv1 = sha256('unique-invoice-1.pdf');
      const photo1 = sha256('unique-photo-1.jpg');
      const inv2 = sha256('unique-invoice-2.pdf');
      const photo2 = sha256('unique-photo-2.jpg');

      const p1 = await deliveryStore.createProof({
        id: randomUUID(),
        escrowId: e1.id,
        needId,
        bundle: { vendor_address: vendor, evidence_hashes: [{ kind: 'invoice', sha256: inv1 }, { kind: 'photo', sha256: photo1 }] },
        bundleHash: sha256('bundle-1'),
        receiverAddress: charity,
        vendorStatement: 'stmt-1',
        expiresAt: nowMs + 3600_000,
      }, nowMs);
      assert.equal(p1.conflict, undefined);

      // Reusing inv1 on escrow e2 must fail with duplicate_evidence_hash
      const dupCheck = await deliveryStore.findDuplicateEvidenceHash(e2.id, [{ kind: 'invoice', sha256: inv1 }, { kind: 'photo', sha256: photo2 }]);
      assert.equal(dupCheck.sha256, inv1);

      const p2Dup = await deliveryStore.createProof({
        id: randomUUID(),
        escrowId: e2.id,
        needId,
        bundle: { vendor_address: vendor, evidence_hashes: [{ kind: 'invoice', sha256: inv1 }, { kind: 'photo', sha256: photo2 }] },
        bundleHash: sha256('bundle-2-dup'),
        receiverAddress: charity,
        vendorStatement: 'stmt-2',
        expiresAt: nowMs + 3600_000,
      }, nowMs);
      assert.equal(p2Dup.conflict, 'duplicate_evidence_hash');
      assert.equal(p2Dup.sha256, inv1);

      // Unique hashes on escrow e2 succeed
      const p2Ok = await deliveryStore.createProof({
        id: randomUUID(),
        escrowId: e2.id,
        needId,
        bundle: { vendor_address: vendor, evidence_hashes: [{ kind: 'invoice', sha256: inv2 }, { kind: 'photo', sha256: photo2 }] },
        bundleHash: sha256('bundle-2-ok'),
        receiverAddress: charity,
        vendorStatement: 'stmt-2-ok',
        expiresAt: nowMs + 3600_000,
      }, nowMs);
      assert.equal(p2Ok.conflict, undefined);
    });
  });

  describe('11. oracleMemo.js & ofacDatasetSync.js: tfFullyCanonicalSig, tx.Account, and legacy CSV row-count delta', () => {
    it('accepts tfFullyCanonicalSig (0x80000000) on no-op AccountSet anchors and checks expectedAccount', async () => {
      const account = xrpl.Wallet.generate().classicAddress;
      const otherAccount = xrpl.Wallet.generate().classicAddress;
      const memo = oracleMemo.buildOracleMemo({
        event: 'oracle-rules',
        rules: '1.0.0',
        rulesHash: 'a'.repeat(64),
        code: 'b'.repeat(40),
      });
      const tx = {
        TransactionType: 'AccountSet',
        Account: account,
        Flags: oracleMemo.TF_FULLY_CANONICAL_SIG,
        Memos: [memo],
      };
      assert.equal(oracleMemo.assertNoOpAccountSet(tx), true);
      assert.throws(() => oracleMemo.assertNoOpAccountSet({ ...tx, Flags: 1 }), /must not set Flags/);

      const fakeClient = {
        request: async () => ({
          result: { validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx_json: tx, hash: 'F'.repeat(64) },
        }),
      };
      const ok = await oracleMemo.fetchAndVerifyOracleMemo(fakeClient, 'F'.repeat(64), { event: 'oracle-rules' }, { expectedAccount: account });
      assert.equal(ok.valid, true);

      const wrongAcct = await oracleMemo.fetchAndVerifyOracleMemo(fakeClient, 'F'.repeat(64), { event: 'oracle-rules' }, { expectedAccount: otherAccount });
      assert.equal(wrongAcct.valid, false);
      assert.ok(wrongAcct.reasons.includes('wrong_account'));
    });

    it('enforces checkDatasetRowCountDelta on legacy OFAC CSV syncs when previousCounts is supplied', async () => {
      const sdnCsv = Array.from({ length: 10 }, (_, i) => `${i + 1},"ENTITY ${i + 1}","individual",,,,,,,,,`).join('\n');
      const altCsv = Array.from({ length: 10 }, (_, i) => `${i + 1},${i + 1},"aka","ALIAS ${i + 1}",`).join('\n');
      const cmtCsv = Array.from({ length: 10 }, (_, i) => `${i + 1},"COMMENT ${i + 1}"`).join('\n');
      const fakeFetch = async (url) => {
        const body = url.endsWith('SDN.CSV') ? sdnCsv : url.endsWith('ALT.CSV') ? altCsv : cmtCsv;
        return new Response(body, { status: 200, headers: { 'content-type': 'text/csv' } });
      };

      const ok = await syncOfacLegacyDatasets({
        fetchImpl: fakeFetch,
        previousCounts: { ofacSdn: 10, ofacAlt: 10, ofacSdnComments: 10 },
      });
      assert.equal(ok.sync.files.ofacSdn.rowCount, 10);
      assert.equal(ok.sync.files.ofacAlt.rowCount, 10);
      assert.equal(ok.sync.files.ofacSdnComments.rowCount, 10);

      // Truncated SDN.CSV (10 rows vs previous 100 rows -> 90% drop) must fail closed
      await assert.rejects(
        () => syncOfacLegacyDatasets({
          fetchImpl: fakeFetch,
          previousCounts: { ofacSdn: 100, ofacAlt: 10, ofacSdnComments: 10 },
        }),
        /dataset_row_count_drop_exceeded|dropped/i
      );
    });
  });

  describe('12. Header & doc syncs', () => {
    it('updates backend/src/index.js header comment and documents oracle.js in SECURITY_AUDIT_SCOPE.md', () => {
      const indexSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.js'), 'utf8');
      assert.ok(!indexSrc.includes('Testnet only.'));
      assert.ok(indexSrc.includes('Testnet by default; Mainnet gated by config.js and mainnetReadiness.js.'));

      const scopeDoc = fs.readFileSync(path.join(__dirname, '..', '..', 'docs', 'SECURITY_AUDIT_SCOPE.md'), 'utf8');
      assert.ok(scopeDoc.includes('backend/src/oracle.js'));
      assert.ok(scopeDoc.includes('outside the live Plan v8 zero-custody release path'));
    });
  });

  describe('13. XRPL audit catches: canonical-sig mask, tier hours, fee floor, rollover wording, reserve text, FinishAfter', () => {
    it('masks tfFullyCanonicalSig as an unsigned 32-bit flag and rejects any other flag bit', async () => {
      const account = xrpl.Wallet.generate().classicAddress;
      const memo = oracleMemo.buildOracleMemo({
        event: 'oracle-rules',
        rules: '1.0.0',
        rulesHash: 'a'.repeat(64),
        code: 'b'.repeat(40),
      });
      const tx = { TransactionType: 'AccountSet', Account: account, Memos: [memo] };
      assert.equal(oracleMemo.assertNoOpAccountSet(tx), true);
      assert.equal(oracleMemo.assertNoOpAccountSet({ ...tx, Flags: 0 }), true);
      assert.equal(oracleMemo.assertNoOpAccountSet({ ...tx, Flags: 0x80000000 }), true);
      assert.equal(oracleMemo.assertNoOpAccountSet({ ...tx, Flags: 2147483648 }), true);
      // Signed 32-bit view of the same bit must still be accepted.
      assert.equal(oracleMemo.assertNoOpAccountSet({ ...tx, Flags: -2147483648 }), true);
      for (const flags of [1, 0x00010000, 0x80000001, 2147483649, -2147483647]) {
        assert.throws(() => oracleMemo.assertNoOpAccountSet({ ...tx, Flags: flags }), /must not set Flags/, String(flags));
      }
      const signedView = { ...tx, Flags: -2147483648 };
      const fakeClient = {
        request: async () => ({
          result: { validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx_json: signedView, hash: 'E'.repeat(64) },
        }),
      };
      const ok = await oracleMemo.fetchAndVerifyOracleMemo(fakeClient, 'E'.repeat(64), { event: 'oracle-rules' }, { expectedAccount: account });
      assert.equal(ok.valid, true);
      const otherBit = {
        request: async () => ({
          result: { validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx_json: { ...tx, Flags: 0x80000001 }, hash: 'E'.repeat(64) },
        }),
      };
      const bad = await oracleMemo.fetchAndVerifyOracleMemo(otherBit, 'E'.repeat(64), { event: 'oracle-rules' });
      assert.equal(bad.valid, false);
      assert.ok(bad.reasons.includes('anchor_changes_account_settings'));
    });

    it('names the real shipping-tier hours in credential and shippable-window errors', () => {
      const { assertCancelAfterWithinCredentialExpiration } = require('../src/credentialLifecycle');
      const nowRipple = 800000000;
      const tiers = [
        { cutoff: 24 * 3600, hours: 24 },
        { cutoff: 72 * 3600, hours: 72 },
        { cutoff: 168 * 3600, hours: 168 },
        { cutoff: 336 * 3600, hours: 336 },
      ];
      for (const tier of tiers) {
        assert.throws(() => assertCancelAfterWithinCredentialExpiration({
          cancelAfter: nowRipple + tier.cutoff,
          nowRipple,
          shipmentCutoffSeconds: tier.cutoff,
          enforceMinShippableWindow: true,
        }), (e) => e.code === 'cancel_after_within_shipment_cutoff'
          && e.message.includes(`(${tier.hours}h shipment cutoff + 24h fulfillment window)`));
        assert.throws(() => assertCancelAfterWithinCredentialExpiration({
          cancelAfter: nowRipple + tier.cutoff + 24 * 3600,
          credentialExpiration: nowRipple + tier.cutoff + 24 * 3600,
          nowRipple,
          shipmentCutoffSeconds: tier.cutoff,
          enforceMinShippableWindow: true,
        }), (e) => e.code === 'credential_window_too_short'
          && e.message.includes(`(${tier.hours}h shipment cutoff + 24h fulfillment window + 24h credential buffer)`));
      }
    });

    it('scales the vendor EscrowFinish fee floor with live base_fee and open_ledger_fee, falling back to 10 drops', () => {
      const html = fs.readFileSync(path.join(__dirname, '..', '..', 'web', 'vendor.html'), 'utf8');
      assert.match(html, /const baseFee = feeDrops\(liveFee && \(liveFee\.base_fee \?\? liveFee\.baseFee\)\) \?\? 10;/);
      assert.match(html, /const openLedgerFee = feeDrops\(liveFee && \(liveFee\.open_ledger_fee \?\? liveFee\.openLedgerFee\)\) \?\? 0;/);
      assert.match(html, /const minFee = Math\.max\(openLedgerFee, baseFee \* \(33 \+ Math\.floor\(fulfillment\.length \/ 2 \/ 16\)\)\);/);
      assert.doesNotMatch(html, /const minFee = 10 \* \(33 \+ Math\.floor\(fulfillment\.length \/ 2 \/ 16\)\);/);
      const donor = fs.readFileSync(path.join(__dirname, '..', 'src', 'donorApi.js'), 'utf8');
      assert.match(donor, /ledgerFee/);
    });

    it('words the Xaman rollover instruction as a replacement escrow, not an extension', () => {
      const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'donorApi.js'), 'utf8');
      assert.match(src, /Replace gift escrow \(later CancelAfter; temp 2x lockup until original expires\)/);
      assert.doesNotMatch(src, /Extend gift escrow/);
    });

    it('formats the owner reserve in the low-balance warning from the live ownerReserveDrops', () => {
      const { evaluateDonorReservePreflight } = require('../src/reserves');
      const lowDefault = evaluateDonorReservePreflight({
        balanceDrops: '1',
        ownerCount: 0,
        baseReserveDrops: '1000000',
        ownerReserveDrops: '200000',
        escrowAmountDrops: '5000000',
      });
      assert.equal(lowDefault.sufficient, false);
      assert.match(lowDefault.warning, /owner reserve \(0\.2 XRP\)/);
      const lowChanged = evaluateDonorReservePreflight({
        balanceDrops: '1',
        ownerCount: 0,
        baseReserveDrops: '1000000',
        ownerReserveDrops: '500000',
        escrowAmountDrops: '5000000',
      });
      assert.equal(lowChanged.sufficient, false);
      assert.match(lowChanged.warning, /owner reserve \(0\.5 XRP\)/);
      assert.doesNotMatch(lowChanged.warning, /0\.2 XRP/);
    });

    it('refuses a standalone EscrowFinish before FinishAfter without submitting', async () => {
      const { releaseFromPackage } = require('../src/releaseEscrow');
      const { generateConditionPair } = require('../src/condition');
      const { buildAuditMemo } = require('../src/auditMemo');
      const { createFakeLedger } = require('./helpers/deliveryApiSuite');
      const { createFakeXrplClient } = require('./helpers/fakeXrplClient');
      const pair = generateConditionPair();
      const fulfillment = pair.fulfillment;
      const condition = pair.condition;
      const ledger = createFakeLedger();
      const donor = xrpl.Wallet.generate();
      const vendor = xrpl.Wallet.generate();
      const now = xrpl.unixTimeToRippleTime(Date.now());
      const finishAfter = now + 600;
      const cancelAfter = now + 7200;
      ledger.add({
        owner: donor.classicAddress, sequence: 4, destination: vendor.classicAddress, destinationTag: 12,
        amount: '5000000', condition, cancelAfter, finishAfter,
      });
      const memo = buildAuditMemo({ event: 'vendor-pod-verified', data: { bundle: 'x' }, codeHash: 'c'.repeat(40) });
      const releasePackage = {
        version: 1, network: 'testnet', need_id: '3f1c1a52-6b7e-4c1d-9a51-0d2b6f7e8a90',
        escrow: { owner: donor.classicAddress, sequence: 4, condition, destination: vendor.classicAddress, destination_tag: 12, amount_drops: '5000000', cancel_after: cancelAfter },
        unsigned_escrow_finish: { TransactionType: 'EscrowFinish', Owner: donor.classicAddress, OfferSequence: 4, Condition: condition, Memos: [memo] },
      };
      const early = createFakeXrplClient(ledger, { closeTime: () => finishAfter - 1 });
      await assert.rejects(
        releaseFromPackage({ client: early, wallet: vendor, releasePackage: structuredClone(releasePackage), fulfillment }),
        /FinishAfter time has not arrived/,
      );
      assert.equal(early.submitted.length, 0);
      const ready = createFakeXrplClient(ledger, { closeTime: () => finishAfter });
      const out = await releaseFromPackage({ client: ready, wallet: vendor, releasePackage: structuredClone(releasePackage), fulfillment });
      assert.equal(out.result, 'tesSUCCESS');
      assert.equal(ready.submitted.length, 1);
    });
  });
});
