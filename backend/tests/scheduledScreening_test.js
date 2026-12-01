'use strict';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const xrpl = require('xrpl');
const {
  POLICY, REQUIRED_DATASETS, runScheduledScreening, exitCodeFor,
} = require('../src/scheduledScreening');
const { main, parseArgs } = require('../src/runScreeningCron');
const { decodeAuditMemo, hashCanonical, verifyAuditMemo } = require('../src/auditMemo');
const { CREDENTIAL_TYPE } = require('../src/organizationCredential');
const { CHARITY_REASON_CODES, VENDOR_REASON_CODES } = require('../src/verificationStandards');
const { createOwnershipChallenge, signOwnershipChallenge } = require('../src/walletProof');
const { TOKEN_PREFIX } = require('../src/vendorRegistryCheck');
const { CLOSED } = require('../src/compliance');

const NOW = Date.UTC(2026, 10, 30, 18, 0, 0);
const CODE_HASH = 'd'.repeat(40);
const ISSUER = 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx';
const CLEAN_CHARITY = 'r3kmLJN5D28dHuH8vZNUZpMC43pEHpaocV';
const SANCTIONED_XRP = 'rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66'; // published on OFAC's SDN list (CHATEX)

// Same official file shapes as credential_lifecycle_test.js and vendorRegistryCheck_test.js.
const PUB78 = '\r\n123456789|Helping Paws Shelter Inc.|Springfield|IL|United States|PC\r\n'
  + '222222222|Revoked Org|Peoria|IL|United States|PC\r\n';
const REVOCATION = '\r\n222222222|REVOKED ORG||1 MAIN ST|PEORIA|IL|61602-0000|US|03|15-MAY-2023|14-AUG-2023|\r\n';
const SDN = '36,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n'
  + '33854,"CHATEX",-0- ,"CYBER2",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Website chatex.com; Digital Currency Address - XRP rnXyVQz"\r\n\u001a';
const ALT = '36,12,"aka","AERO-CARIBBEAN",-0- \r\n';
const COMMENTS = '33854,"gxZe7TR1EPzTkGj2jxH4LMJYh66 [CYBER2]."\r\n';
const SAM_HEADER = '"Classification","Name","Prefix","First","Middle","Last","Suffix","Address 1","Address 2","Address 3","Address 4","City","State / Province","Country","Zip Code","Open Data Flag","Blank (Deprecated)","Unique Entity ID","Exclusion Program","Excluding Agency","CT Code","Exclusion Type","Additional Comments","Active Date","Termination Date","Record Status","Cross-Reference","SAM Number","CAGE","NPI","Creation_Date"';
const SAM_ROW = ['Firm', 'Debarred Supply LLC', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', 'F847A1795DE4', '', '', '', 'Ineligible (Proceedings Completed)', '', '', '', 'Active', '(also DS Wholesale)', '', '', '', '']
  .map((v) => `"${v}"`).join(',');
const SAM = `${SAM_HEADER}\r\n${SAM_ROW}\r\n`;

const EO_BMF = {
  checksums: { 1: 'a'.repeat(64), 2: 'b'.repeat(64), 3: 'c'.repeat(64), 4: 'e'.repeat(64) },
  records: {
    123456789: { ein: '123456789', subsectionCode: '03' },
    222222222: { ein: '222222222', subsectionCode: '03' },
  },
};
const DATASETS = {
  eoBmf: EO_BMF, pub78: PUB78, autoRevocation: REVOCATION, ofacSdn: SDN, ofacAlt: ALT, ofacSdnComments: COMMENTS, samExclusions: SAM,
};

const vendorWallet = xrpl.Wallet.generate(xrpl.ECDSA.ed25519);
const VENDOR_EIN = '98-7654321';
const TOKEN = 'tok_0123456789abcdef';
const vendorEvidence = () => {
  const challenge = createOwnershipChallenge({ address: vendorWallet.address, ein: VENDOR_EIN, nonce: 'cd'.repeat(32), nowMs: NOW });
  return {
    stateRegistration: {
      jurisdiction: 'IL', entityStatus: 'Active', sourceUrl: 'https://apps.ilsos.gov/businessentitysearch/', retrievedAt: '2026-11-29T12:00:00.000Z',
    },
    domainProof: { domain: 'metrosupply.example', method: 'dns_txt', token: TOKEN, observedValues: [`${TOKEN_PREFIX}${TOKEN}`] },
    walletProof: { challenge, ...signOwnershipChallenge(challenge, vendorWallet) },
  };
};
const cleanVendor = (overrides = {}) => ({
  id: 'vendor-1',
  legalName: 'Metro Supply Co.',
  dbaNames: ['Metro Supply'],
  officerNames: ['Jane Vendor'],
  ein: VENDOR_EIN,
  payoutAddress: vendorWallet.address,
  tier: 'proof_of_delivery',
  credential: { exists: true, expired: false },
  ...vendorEvidence(),
  ...overrides,
});
const cleanCharity = (overrides = {}) => ({
  id: 'charity-1', ein: '12-3456789', legalName: 'Helping Paws Shelter Inc.', xrplAddress: CLEAN_CHARITY, credential: { exists: true, expired: false }, ...overrides,
});
const run = (overrides = {}) => runScheduledScreening({
  issuer: ISSUER, codeHash: CODE_HASH, nowMs: NOW, datasets: DATASETS, charities: [cleanCharity()], vendors: [cleanVendor()], ...overrides,
});
const PII = ['123456789', '12-3456789', '987654321', '98-7654321', 'Helping Paws', 'Metro Supply', 'Jane Vendor', 'metrosupply.example', 'Revoked Org', 'Debarred Supply'];
const assertNoPiiOrSecrets = (report) => {
  const text = JSON.stringify(report);
  for (const value of PII) assert.ok(!text.includes(value), `report leaked ${value}`);
  assert.ok(!/"(seed|secret|private_?key|fulfillment|preimage|TxnSignature|Signers|SigningPubKey)"/i.test(text), 'report has a secret or signature field');
  assert.ok(!text.includes(vendorWallet.seed));
  assert.ok(!text.includes(vendorWallet.privateKey));
};

describe('scheduled screening runner', () => {
  test('clean charity and vendor: status clean, no revocations, dataset hashes for every snapshot', () => {
    const r = run();
    assert.equal(r.policy, POLICY);
    assert.equal(r.status, 'clean');
    assert.equal(r.network, 'testnet');
    assert.equal(r.mode, 'report_only');
    assert.deepEqual(r.datasetProblems, []);
    assert.deepEqual(r.counts.charities, { screened: 1, eligible: 1, flagged: 0 });
    assert.deepEqual(r.counts.vendors, { screened: 1, eligible: 1, flagged: 0 });
    assert.equal(r.revocations.length, 0);
    for (const name of ['autoRevocation', 'eoBmf', 'eoBmfRecords', 'ofacAlt', 'ofacSdn', 'ofacSdnComments', 'pub78', 'samExclusions']) {
      assert.match(r.datasets[name], /^[a-f0-9]{64}$/, name);
    }
    assert.deepEqual(REQUIRED_DATASETS, ['autoRevocation', 'eoBmf', 'ofacAlt', 'ofacSdn', 'ofacSdnComments', 'pub78', 'samExclusions']);
    assert.ok(r.results.every((x) => x.action === 'none'));
    assert.equal(exitCodeFor(r), 0);
    assertNoPiiOrSecrets(r);
  });

  test('deterministic: same inputs give the same report and reportHash', () => {
    const a = run();
    const b = run();
    assert.deepEqual(a, b);
    const { reportHash, ...rest } = a;
    assert.equal(reportHash, hashCanonical(rest));
  });

  test('IRS auto-revocation queues an unsigned CredentialDelete with a hash-only verichar/credential-delete memo', () => {
    const revokedAddress = xrpl.Wallet.generate().address;
    const r = run({ charities: [cleanCharity(), cleanCharity({ id: 'charity-2', ein: '222222222', legalName: 'Revoked Org', xrplAddress: revokedAddress })] });
    assert.equal(r.status, 'flagged');
    assert.equal(exitCodeFor(r), 2);
    const flagged = r.results.find((x) => x.id === 'charity-2');
    assert.equal(flagged.action, 'revoke');
    assert.deepEqual(flagged.reasons, ['irs_auto_revoked']);
    assert.equal(r.revocations.length, 1);
    const { tx, signed } = r.revocations[0];
    assert.equal(signed, false);
    assert.equal(tx.TransactionType, 'CredentialDelete');
    assert.equal(tx.Account, ISSUER);
    assert.equal(tx.Issuer, ISSUER);
    assert.equal(tx.Subject, revokedAddress);
    assert.equal(tx.CredentialType, CREDENTIAL_TYPE);
    assert.equal(tx.TxnSignature, undefined);
    assert.equal(tx.Signers, undefined);
    xrpl.validate(tx);
    const memo = decodeAuditMemo(tx.Memos[0]);
    assert.equal(memo.memoType, 'verichar/credential-delete');
    assert.equal(memo.payload.codeHash, CODE_HASH);
    assert.match(memo.payload.dataHash, /^[a-f0-9]{64}$/);
    assert.ok(!Buffer.from(tx.Memos[0].Memo.MemoData, 'hex').toString('utf8').includes('222222222'));
    assertNoPiiOrSecrets(r);
  });

  test('the memo hash is reproducible from public report data (anyone can verify it)', () => {
    const revokedAddress = xrpl.Wallet.generate().address;
    const r = run({ charities: [cleanCharity({ id: 'c2', ein: '222222222', legalName: 'Revoked Org', xrplAddress: revokedAddress })] });
    const { tx } = r.revocations[0];
    // Rebuild the same auditData with the shared check, then the memo data, then verify.
    const { evaluatePublicRegistries } = require('../src/publicRegistryCheck');
    const report = evaluatePublicRegistries({
      ein: '222222222', legalName: 'Revoked Org', xrplAddress: revokedAddress,
      datasets: { ...DATASETS, eoBmf: { checksums: EO_BMF.checksums, record: EO_BMF.records['222222222'] } },
    });
    const data = {
      event: 'credential-delete', issuer: ISSUER, subject: revokedAddress, credentialType: CREDENTIAL_TYPE, registries: report.auditData, screening: { policy: POLICY, runAt: r.runAt },
    };
    assert.equal(verifyAuditMemo(tx.Memos, { data, codeHash: CODE_HASH, event: 'credential-delete' }).valid, true);
  });

  test('OFAC XRPL-address match on a charity is flagged for human review and revoked fail-closed', () => {
    const r = run({ charities: [cleanCharity({ xrplAddress: SANCTIONED_XRP })] });
    const c = r.results[0];
    assert.equal(c.eligible, false);
    assert.deepEqual(c.reasons, ['ofac_sdn_xrpl_address_match']);
    assert.equal(c.humanReview, true);
    assert.equal(c.action, 'revoke');
    assert.equal(r.revocations[0].tx.Subject, SANCTIONED_XRP);
    assert.equal(r.counts.humanReview, 1);
  });

  test('OFAC match on a vendor payout wallet and SAM.gov exclusion revoke the vendor credential', () => {
    const r = run({
      vendors: [
        cleanVendor({ id: 'v-ofac', payoutAddress: SANCTIONED_XRP, walletProof: undefined }),
        cleanVendor({ id: 'v-sam', legalName: 'DS Wholesale' }),
      ],
    });
    const ofac = r.results.find((x) => x.id === 'v-ofac');
    assert.ok(ofac.reasons.includes('ofac_sdn_xrpl_address_match'));
    assert.equal(ofac.action, 'revoke');
    assert.equal(ofac.humanReview, true);
    const sam = r.results.find((x) => x.id === 'v-sam');
    assert.deepEqual(sam.reasons, ['sam_exclusion_name_match']);
    assert.equal(sam.action, 'revoke');
    assert.deepEqual(r.revocations.map((x) => x.id).sort(), ['v-ofac', 'v-sam']);
    assert.ok(r.revocations.every((x) => x.signed === false && x.tx.TxnSignature === undefined));
  });

  test('a vendor whose only issues are aged-out onboarding evidence is flagged evidence_refresh_due, not revoked', () => {
    const r = run({ vendors: [cleanVendor({ stateRegistration: undefined, domainProof: undefined, walletProof: undefined })] });
    const v = r.results.find((x) => x.kind === 'vendor');
    assert.equal(v.eligible, false);
    assert.equal(v.action, 'evidence_refresh_due');
    assert.deepEqual(v.reasons, ['domain_proof_missing', 'state_registration_missing', 'wallet_proof_missing']);
    assert.equal(r.revocations.length, 0);
    assert.equal(r.status, 'flagged');
  });

  test('a donor wallet on the OFAC list is flagged for human review; the address is only hashed', () => {
    const r = run({ donorWallets: [{ id: 'd1', address: SANCTIONED_XRP }, { id: 'd2', address: CLEAN_CHARITY }] });
    const [d1, d2] = r.results.filter((x) => x.kind === 'donor');
    assert.equal(d1.action, 'human_review');
    assert.deepEqual(d1.reasons, ['ofac_sdn_xrpl_address_match']);
    assert.equal(d2.action, 'none');
    assert.match(d1.walletHash, /^[a-f0-9]{64}$/);
    assert.ok(!JSON.stringify(r.results.filter((x) => x.kind === 'donor')).includes(SANCTIONED_XRP));
  });

  test('missing or corrupt datasets fail closed: nobody is cleared and no revocation is prepared', () => {
    for (const datasets of [
      { ...DATASETS, ofacSdnComments: undefined },
      { ...DATASETS, pub78: 'not|a|pub78|row' },
      { ...DATASETS, samExclusions: '"Name"\r\n"x"\r\n' },
      { ...DATASETS, eoBmf: { checksums: { 1: 'a'.repeat(64) }, records: {} } },
      { ...DATASETS, eoBmf: { checksums: EO_BMF.checksums } },
      {},
    ]) {
      const r = run({ datasets, charities: [cleanCharity(), cleanCharity({ id: 'c-ofac', xrplAddress: SANCTIONED_XRP })], donorWallets: [{ id: 'd1', address: CLEAN_CHARITY }] });
      assert.equal(r.status, 'failed_closed');
      assert.equal(exitCodeFor(r), 1);
      assert.ok(r.datasetProblems.length > 0);
      assert.ok(r.results.every((x) => x.eligible === false && x.action === 'unscreened'));
      assert.equal(r.revocations.length, 0);
      assert.equal(r.counts.charities.screened, 0);
      assert.equal(r.counts.charities.eligible, 0);
    }
  });

  test('unknown credential state assumes the credential exists, so a flagged subject is always revoked', () => {
    const r = run({ charities: [cleanCharity({ xrplAddress: SANCTIONED_XRP, credential: undefined })] });
    assert.equal(r.results[0].credentialStateKnown, false);
    assert.equal(r.results[0].action, 'revoke');
    const absent = run({ charities: [cleanCharity({ xrplAddress: SANCTIONED_XRP, credential: { exists: false } })] });
    assert.equal(absent.results[0].action, 'flagged_no_credential');
    assert.equal(absent.revocations.length, 0);
  });

  test('an eligible subject without a live credential is reviewer_renewal_due; the runner never issues', () => {
    const r = run({ charities: [cleanCharity({ credential: { exists: true, expired: true } })], vendors: [] });
    assert.equal(r.results[0].action, 'reviewer_renewal_due');
    assert.ok(!JSON.stringify(r).includes('CredentialCreate'));
    assert.equal(CLOSED.markCharityVerified, false);
  });

  test('expired escrows become unsigned permissionless EscrowCancel payloads back to the donor', () => {
    const owner = xrpl.Wallet.generate().address;
    const submitter = xrpl.Wallet.generate().address;
    const r = run({
      expiredEscrows: [{ escrowId: 'A'.repeat(64), owner, offerSequence: 7, cancelAfter: 800000000 }],
      sweepSubmitter: submitter,
    });
    assert.equal(r.escrowCancels.length, 1);
    const { tx, signed } = r.escrowCancels[0];
    assert.equal(signed, false);
    assert.equal(tx.TransactionType, 'EscrowCancel');
    assert.equal(tx.Account, submitter);
    assert.equal(tx.Owner, owner);
    assert.equal(tx.OfferSequence, 7);
    assert.equal(decodeAuditMemo(tx.Memos[0]).memoType, 'verichar/escrow-cancel');
    assert.throws(() => run({ expiredEscrows: [{ owner, offerSequence: 7 }] }), /sweepSubmitter/);
  });

  test('rejects bad issuer, code hash, time, ids, and duplicates before screening', () => {
    assert.throws(() => run({ issuer: 'nope' }), /issuer/);
    assert.throws(() => run({ codeHash: 'abc' }), /codeHash/);
    assert.throws(() => run({ nowMs: 'now' }), /nowMs/);
    assert.throws(() => run({ charities: [cleanCharity({ id: 'has space' })] }), /charity.id/);
    assert.throws(() => run({ charities: [cleanCharity(), cleanCharity()] }), /duplicate/);
    assert.throws(() => run({ vendors: 'x' }), /vendors/);
  });

  test('every reason it can emit is a published reason code (verificationStandards.js)', () => {
    const known = new Set([...CHARITY_REASON_CODES, ...VENDOR_REASON_CODES].filter((c) => !c.includes('<')));
    const r = run({
      charities: [cleanCharity({ xrplAddress: SANCTIONED_XRP }), cleanCharity({ id: 'c2', ein: '222222222', legalName: 'Revoked Org', xrplAddress: CLEAN_CHARITY })],
      vendors: [cleanVendor({ legalName: 'DS Wholesale', stateRegistration: undefined })],
    });
    for (const reason of r.results.flatMap((x) => x.reasons)) assert.ok(known.has(reason), reason);
  });
});

describe('screening:run CLI (report-only)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'verichar-screening-'));
  const files = {
    eoBmf: ['eo_bmf.json', JSON.stringify(EO_BMF)], pub78: ['pub78.txt', PUB78], autoRevocation: ['revocation.txt', REVOCATION],
    ofacSdn: ['SDN.CSV', SDN], ofacAlt: ['ALT.CSV', ALT], ofacSdnComments: ['SDN_COMMENTS.CSV', COMMENTS], samExclusions: ['SAM.csv', SAM],
  };
  for (const [name, content] of Object.values(files)) fs.writeFileSync(path.join(dir, name), content);
  const manifestPath = path.join(dir, 'manifest.json');
  const writeManifest = (extra = {}) => fs.writeFileSync(manifestPath, JSON.stringify({
    issuer: ISSUER,
    datasets: Object.fromEntries(Object.entries(files).map(([k, [name]]) => [k, name])),
    charities: [cleanCharity({ credential: undefined }), cleanCharity({ id: 'c-ofac', xrplAddress: SANCTIONED_XRP, credential: undefined })],
    ...extra,
  }));
  const quiet = () => {};

  test('parses arguments strictly', () => {
    assert.deepEqual(parseArgs(['--manifest', 'm.json', '--out', 'o.json', '--read-ledger']), { readLedger: true, manifest: 'm.json', out: 'o.json' });
    assert.throws(() => parseArgs(['--manifest']), /needs a value/);
    assert.throws(() => parseArgs(['--sign']), /unknown argument/);
  });

  test('writes a report, exits 2 when anything is flagged, and never prints PII', async () => {
    writeManifest();
    const out = path.join(dir, 'report.json');
    const lines = [];
    const { code, report } = await main(['--manifest', manifestPath, '--out', out], {
      env: { RENDER_GIT_COMMIT: CODE_HASH }, now: () => NOW, log: (l) => lines.push(l),
    });
    assert.equal(code, 2);
    assert.equal(report.status, 'flagged');
    const saved = JSON.parse(fs.readFileSync(out, 'utf8'));
    assert.equal(saved.reportHash, report.reportHash);
    assert.equal(saved.revocations.length, 1);
    assert.equal(JSON.parse(lines[0]).status, 'flagged');
    assertNoPiiOrSecrets(saved);
    for (const l of lines) for (const value of PII) assert.ok(!l.includes(value));
  });

  test('a missing dataset file fails closed with exit 1', async () => {
    writeManifest({ datasets: { ...Object.fromEntries(Object.entries(files).map(([k, [name]]) => [k, name])), ofacSdn: 'missing.csv' } });
    const { code, report } = await main(['--manifest', manifestPath], { env: { RENDER_GIT_COMMIT: CODE_HASH }, now: () => NOW, log: quiet });
    assert.equal(code, 1);
    assert.equal(report.status, 'failed_closed');
    assert.ok(report.datasetProblems.includes('dataset_missing:ofacSdn'));
  });

  test('requires a code hash and a manifest; errors exit 1', async () => {
    writeManifest();
    assert.equal((await main(['--manifest', manifestPath], { env: {}, now: () => NOW, log: quiet })).code, 1);
    assert.equal((await main([], { env: {}, now: () => NOW, log: quiet })).code, 1);
  });

  test('--read-ledger fills credential state and expired escrows through read-only helpers', async () => {
    const owner = xrpl.Wallet.generate().address;
    writeManifest({ escrowOwners: [owner], sweepSubmitter: xrpl.Wallet.generate().address });
    const calls = [];
    let disconnected = false;
    const ledger = {
      connect: async () => ({ isConnected: () => !disconnected, disconnect: async () => { disconnected = true; } }),
      readCredential: async (_client, { issuer, subject }) => {
        calls.push(['credential', issuer, subject]);
        if (subject === SANCTIONED_XRP) return { exists: true, expired: false };
        throw new Error('ledger read failed');
      },
      findExpired: async (_client, o) => {
        calls.push(['escrows', o]);
        return { expired: [{ escrowId: 'B'.repeat(64), owner: o, offerSequence: 9, cancelAfter: 1 }] };
      },
    };
    const { code, report } = await main(['--manifest', manifestPath, '--read-ledger'], {
      env: { RENDER_GIT_COMMIT: CODE_HASH }, now: () => NOW, log: quiet, ledger,
    });
    assert.equal(code, 2);
    assert.equal(disconnected, true);
    assert.deepEqual(calls.filter((c) => c[0] === 'escrows'), [['escrows', owner]]);
    assert.equal(report.results.find((r) => r.id === 'c-ofac').credentialStateKnown, true);
    assert.equal(report.results.find((r) => r.id === 'charity-1').credentialStateKnown, false);
    assert.equal(report.escrowCancels.length, 1);
    assert.equal(report.escrowCancels[0].tx.TransactionType, 'EscrowCancel');
  });

  test('package.json exposes screening:run', () => {
    const pkg = require('../package.json');
    assert.equal(pkg.scripts['screening:run'], 'node src/runScreeningCron.js');
  });
});
