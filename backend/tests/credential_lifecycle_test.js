'use strict';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const {
  normalizeName, parsePub78, parseAutoRevocation, parseOfacCsv, buildOfacIndex,
  loadPublicRegistries, evaluatePublicRegistries, sha256Hex,
} = require('../src/publicRegistryCheck');
const {
  readCredentialOnLedger, buildCredentialCreateTx, buildCredentialDeleteTx, revokeCredential,
  decideCredentialAction, reconcileOrganizationCredential, MAX_EXPIRATION_SECONDS,
} = require('../src/credentialLifecycle');
const { CREDENTIAL_TYPE, LSF_ACCEPTED } = require('../src/organizationCredential');
const { verifyAuditMemo, decodeAuditMemo, hashCanonical } = require('../src/auditMemo');

const CODE_HASH = 'd'.repeat(40);
const ISSUER = 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx';
const SUBJECT = 'r3kmLJN5D28dHuH8vZNUZpMC43pEHpaocV';
const SANCTIONED_XRP = 'rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66'; // published on OFAC's SDN list (CHATEX)

// Shapes follow the official files: CRLF lines, leading blank lines, -0- nulls, spillover.
const PUB78 = '\r\n\r\n123456789|Helping Paws Shelter Inc.|Springfield|IL|United States|PC\r\n'
  + '222222222|Revoked Org|Peoria|IL|United States|PC\r\n'
  + '333333333|Reinstated Org|Peoria|IL|United States|PC\r\n';
const REVOCATION = '\r\n222222222|REVOKED ORG||1 MAIN ST|PEORIA|IL|61602-0000|US|03|15-MAY-2023|14-AUG-2023|\r\n'
  + '333333333|REINSTATED ORG||2 MAIN ST|PEORIA|IL|61602-0000|US|03|15-JAN-2013|21-OCT-2013|15-JAN-2013\r\n';
const SDN = '36,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n'
  + '33854,"CHATEX",-0- ,"CYBER2",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Website chatex.com; Digital Currency Address - XRP rnXyVQz"\r\n'
  + '59253,"SERVATI, Mohammadhossein","individual","SDGT] [IFSR",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"DOB 06 Nov 1984."\r\n\u001a';
const ALT = '36,12,"aka","AERO-CARIBBEAN",-0- \r\n';
const COMMENTS = '33854,"gxZe7TR1EPzTkGj2jxH4LMJYh66 [CYBER2]."\r\n';
const EO_BMF = (record) => ({
  checksums: { 1: 'a'.repeat(64), 2: 'b'.repeat(64), 3: 'c'.repeat(64), 4: 'e'.repeat(64) },
  record,
});
const datasetsFor = (ein, overrides = {}) => ({
  eoBmf: EO_BMF({ ein, organizationName: 'X', subsectionCode: '03', deductibilityCode: '1' }),
  pub78: PUB78, autoRevocation: REVOCATION, ofacSdn: SDN, ofacAlt: ALT, ofacSdnComments: COMMENTS,
  ...overrides,
});
const evaluate = (args) => evaluatePublicRegistries({
  ein: '12-3456789', legalName: 'Helping Paws Shelter Inc.', xrplAddress: SUBJECT,
  datasets: datasetsFor('123456789'), ...args,
});

describe('public registry parsing (IRS Pub 78, Auto-Revocation, OFAC SDN)', () => {
  test('Pub 78 maps EIN to deductibility status and rejects malformed rows', () => {
    const map = parsePub78(PUB78);
    assert.equal(map.get('123456789'), 'PC');
    assert.equal(map.size, 3);
    assert.throws(() => parsePub78('123456789|only|four|fields'), /6 pipe-delimited/);
    assert.throws(() => parsePub78('12345|Bad EIN|a|b|c|PC'), /invalid_ein/);
    assert.throws(() => parsePub78('\r\n'), /empty/);
  });

  test('Auto-Revocation keeps revocation and reinstatement dates', () => {
    const map = parseAutoRevocation(REVOCATION);
    assert.deepEqual(map.get('222222222'), [{ revocationDate: '15-MAY-2023', reinstatementDate: null }]);
    assert.deepEqual(map.get('333333333'), [{ revocationDate: '15-JAN-2013', reinstatementDate: '15-JAN-2013' }]);
  });

  test('OFAC CSV: -0- is null, EOF marker ignored, spillover remarks rejoined', () => {
    const rows = parseOfacCsv(SDN, 12);
    assert.equal(rows.length, 3);
    assert.equal(rows[0][2], null);
    assert.equal(rows[2][1], 'SERVATI, Mohammadhossein');
    const index = buildOfacIndex(SDN, ALT, COMMENTS);
    assert.deepEqual([...index.xrpAddresses.get(SANCTIONED_XRP)], ['33854']);
    assert.deepEqual([...index.names.get(normalizeName('Aero-Caribbean'))], ['36']);
    assert.throws(() => parseOfacCsv('not,a,record', 2), /malformed/);
    assert.throws(() => parseOfacCsv('1,"open', 2), /incomplete/);
  });

  test('name normalization: case, accents, punctuation, token order', () => {
    assert.equal(normalizeName('SERVATI, Mohammadhossein'), normalizeName('mohammadhossein servati'));
    assert.equal(normalizeName('Café  Niño, Inc.'), 'CAFE INC NINO');
    assert.equal(normalizeName(42), '');
  });
});

describe('evaluatePublicRegistries', () => {
  test('eligible organization passes every registry', () => {
    const report = evaluate();
    assert.equal(report.eligible, true);
    assert.equal(report.shouldRevoke, false);
    assert.deepEqual(report.reasons, []);
    assert.deepEqual(report.checks.pub78, { listed: true, deductibilityStatus: 'PC' });
  });

  test('fail-closed on every missing dataset', () => {
    for (const name of ['eoBmf', 'pub78', 'autoRevocation', 'ofacSdn', 'ofacAlt', 'ofacSdnComments']) {
      const report = evaluate({ datasets: datasetsFor('123456789', { [name]: undefined }) });
      assert.equal(report.eligible, false, name);
      assert.equal(report.shouldRevoke, true, name);
      assert.ok(report.reasons.includes(`dataset_missing:${name}`), name);
    }
  });

  test('fail-closed on unreadable datasets and incomplete EO BMF checksums', () => {
    let report = evaluate({ datasets: datasetsFor('123456789', { pub78: 'garbage' }) });
    assert.ok(report.reasons.includes('dataset_invalid:pub78'));
    report = evaluate({ datasets: datasetsFor('123456789', { eoBmf: { checksums: { 1: 'a'.repeat(64) }, record: null } }) });
    assert.ok(report.reasons.includes('dataset_invalid:eoBmf'));
    report = evaluate({ datasets: datasetsFor('123456789', { pub78: { not: 'bytes' } }) });
    assert.ok(report.reasons.includes('dataset_invalid:pub78'));
  });

  test('IRS auto-revoked EIN is flagged; reinstated EIN is not', () => {
    const revoked = evaluate({ ein: '222222222', legalName: 'Revoked Org', datasets: datasetsFor('222222222') });
    assert.deepEqual(revoked.reasons, ['irs_auto_revoked']);
    assert.equal(revoked.shouldRevoke, true);
    const reinstated = evaluate({ ein: '333333333', legalName: 'Reinstated Org', datasets: datasetsFor('333333333') });
    assert.equal(reinstated.eligible, true);
    assert.deepEqual(reinstated.checks.autoRevocation, { listed: true, activeRevocations: 0 });
  });

  test('not in Pub 78, not in EO BMF, or not 501(c)(3) is ineligible', () => {
    assert.deepEqual(evaluate({ ein: '999999999', datasets: datasetsFor('999999999') }).reasons, ['pub78_not_listed']);
    assert.deepEqual(evaluate({ datasets: datasetsFor('111111111') }).reasons, ['eo_bmf_not_found']);
    const c4 = datasetsFor('123456789', { eoBmf: EO_BMF({ ein: '123456789', subsectionCode: '04' }) });
    assert.deepEqual(evaluate({ datasets: c4 }).reasons, ['eo_bmf_not_501c3']);
  });

  test('OFAC SDN name or alias hit and XRPL address hit are flagged', () => {
    assert.deepEqual(evaluate({ legalName: 'Mohammadhossein SERVATI' }).reasons, ['ofac_sdn_name_match']);
    assert.deepEqual(evaluate({ legalName: 'Aero Caribbean' }).checks.ofacSdn.nameMatches, ['36']);
    const hit = evaluate({ xrplAddress: SANCTIONED_XRP });
    assert.deepEqual(hit.reasons, ['ofac_sdn_xrpl_address_match']);
    assert.deepEqual(hit.checks.ofacSdn.xrplAddressMatches, ['33854']);
    assert.equal(hit.shouldRevoke, true);
  });

  test('bad inputs are reasons, never silent passes', () => {
    const report = evaluate({ ein: 'abc', legalName: '', xrplAddress: 'not-an-address' });
    assert.deepEqual(report.reasons, ['invalid_ein', 'invalid_legal_name', 'invalid_xrpl_address']);
  });

  test('deterministic: same snapshots give identical dataset hashes and audit data', () => {
    const a = evaluate();
    const b = evaluate({ datasets: loadPublicRegistries(datasetsFor('123456789')) });
    assert.deepEqual(a, b);
    assert.equal(a.datasetHashes.pub78, sha256Hex(PUB78));
    assert.equal(a.datasetHashes.pub78, sha256Hex(Buffer.from(PUB78)));
    assert.equal(a.datasetHashes.eoBmf, hashCanonical(EO_BMF().checksums));
    const changed = evaluate({ datasets: datasetsFor('123456789', { pub78: `${PUB78}\r\n` }) });
    assert.notEqual(changed.datasetHashes.pub78, a.datasetHashes.pub78);
  });

  test('audit data carries hashes and codes only: no EIN, name, or address', () => {
    const report = evaluate({ legalName: 'Mohammadhossein Servati' });
    const json = JSON.stringify(report.auditData);
    for (const secret of ['123456789', '12-3456789', 'SERVATI', 'Servati', SUBJECT]) {
      assert.equal(json.includes(secret), false, secret);
    }
    assert.deepEqual(Object.keys(report.auditData).sort(),
      ['checksHash', 'datasets', 'eligible', 'policy', 'reasons', 'shouldRevoke', 'subjectHash']);
  });
});

describe('XLS-70 transaction builders', () => {
  test('CredentialDelete sets Issuer, Subject, CredentialType and a credential-delete memo', () => {
    const data = { reason: 'irs_auto_revoked' };
    const tx = buildCredentialDeleteTx({
      account: ISSUER, issuer: ISSUER, subject: SUBJECT, audit: { codeHash: CODE_HASH, data },
    });
    assert.equal(tx.TransactionType, 'CredentialDelete');
    assert.equal(tx.Account, ISSUER);
    assert.equal(tx.Issuer, ISSUER);
    assert.equal(tx.Subject, SUBJECT);
    assert.equal(tx.CredentialType, CREDENTIAL_TYPE);
    assert.equal(decodeAuditMemo(tx.Memos[0]).memoType, 'verichar/credential-delete');
    assert.equal(verifyAuditMemo(tx.Memos, { data, codeHash: CODE_HASH, event: 'credential-delete' }).valid, true);
    assert.equal(tx.Sequence, undefined, 'unsigned and unfilled: ready for autofill or multisig');
  });

  test('CredentialDelete rejects bad addresses and CredentialType outside 1-64 bytes (rippled limit)', () => {
    assert.throws(() => buildCredentialDeleteTx({ account: 'x', issuer: ISSUER, subject: SUBJECT }), /account/);
    assert.throws(() => buildCredentialDeleteTx({ account: ISSUER, issuer: ISSUER, subject: SUBJECT, credentialType: '' }), /1-64/);
    assert.throws(() => buildCredentialDeleteTx({ account: ISSUER, issuer: ISSUER, subject: SUBJECT, credentialType: 'AB'.repeat(65) }), /1-64/);
    assert.ok(buildCredentialDeleteTx({ account: ISSUER, issuer: ISSUER, subject: SUBJECT, credentialType: 'AB'.repeat(64) }));
  });

  test('CredentialCreate enforces hex CredentialType 1-64 bytes, URI 1-256 bytes, UInt32 Expiration', () => {
    const tx = buildCredentialCreateTx({ issuer: ISSUER, subject: SUBJECT, expiration: 800_000_000, uri: 'abcd' });
    assert.equal(tx.Expiration, 800_000_000);
    assert.equal(tx.URI, 'ABCD');
    assert.throws(() => buildCredentialCreateTx({ issuer: ISSUER, subject: SUBJECT, credentialType: 'AB'.repeat(65) }), /1-64/);
    assert.throws(() => buildCredentialCreateTx({ issuer: ISSUER, subject: SUBJECT, uri: 'AB'.repeat(257) }), /1-256/);
    assert.throws(() => buildCredentialCreateTx({ issuer: ISSUER, subject: SUBJECT, uri: 'xyz' }), /hex/);
    assert.throws(() => buildCredentialCreateTx({ issuer: ISSUER, subject: SUBJECT, expiration: 2 ** 32 }), /UInt32/);
  });
});

/** In-memory ledger that answers ledger / ledger_entry and applies Credential transactions. */
function fakeLedger({ url = 'wss://s.altnet.rippletest.net:51233', closeTime = 800_000_000 } = {}) {
  const entries = new Map();
  const submitted = [];
  const key = (s, i, t) => `${s}|${i}|${t}`;
  return {
    url,
    entries,
    submitted,
    closeTime,
    async request(req) {
      if (req.command === 'ledger') return { result: { ledger_index: 100, ledger: { close_time: this.closeTime } } };
      if (req.command === 'ledger_entry') {
        const node = entries.get(key(req.credential.subject, req.credential.issuer, req.credential.credential_type));
        if (!node) throw Object.assign(new Error('entryNotFound'), { data: { error: 'entryNotFound' } });
        return { result: { node, ledger_index: req.ledger_index } };
      }
      throw new Error(`unexpected ${req.command}`);
    },
    async submitAndWait(tx) {
      submitted.push(tx);
      const k = key(tx.Subject, tx.Issuer || tx.Account, tx.CredentialType);
      if (tx.TransactionType === 'CredentialCreate') {
        entries.set(k, { Flags: 0, Expiration: tx.Expiration });
      } else if (tx.TransactionType === 'CredentialDelete') {
        entries.delete(k);
      }
      return { result: { hash: `H${submitted.length}`, meta: { TransactionResult: 'tesSUCCESS' } } };
    },
  };
}

describe('readCredentialOnLedger and reconcileOrganizationCredential', () => {
  const issuerWallet = xrpl.Wallet.generate();
  const subject = SUBJECT;
  const eligible = evaluate();
  const flagged = evaluate({ ein: '222222222', legalName: 'Revoked Org', datasets: datasetsFor('222222222') });

  test('decision matrix', () => {
    const present = { exists: true, expired: false };
    assert.equal(decideCredentialAction({ exists: false }, eligible), 'issue');
    assert.equal(decideCredentialAction(present, eligible), 'noop');
    assert.equal(decideCredentialAction({ exists: true, expired: true }, eligible), 'renew');
    assert.equal(decideCredentialAction(present, flagged), 'revoke');
    assert.equal(decideCredentialAction({ exists: true, expired: true }, flagged), 'revoke');
    assert.equal(decideCredentialAction({ exists: false }, flagged), 'noop');
  });

  test('readCredentialOnLedger reports accepted, expired, and absent from one validated ledger', async () => {
    const client = fakeLedger();
    let state = await readCredentialOnLedger(client, { issuer: ISSUER, subject });
    assert.deepEqual(state, {
      exists: false, accepted: false, expired: false, expiration: null, uri: null, ledgerIndex: 100, closeTime: 800_000_000,
    });
    client.entries.set(`${subject}|${ISSUER}|${CREDENTIAL_TYPE}`, { Flags: LSF_ACCEPTED, Expiration: 799_999_999, URI: 'AB' });
    state = await readCredentialOnLedger(client, { issuer: ISSUER, subject });
    assert.equal(state.exists, true);
    assert.equal(state.accepted, true);
    assert.equal(state.expired, true);
    assert.equal(state.uri, 'AB');
  });

  test('eligible + absent issues once with bounded expiration and memo; second run is noop', async () => {
    const client = fakeLedger();
    const first = await reconcileOrganizationCredential(client, { issuerWallet, subject, report: eligible, codeHash: CODE_HASH });
    assert.equal(first.action, 'issue');
    assert.equal(client.submitted.length, 1);
    const tx = client.submitted[0];
    assert.equal(tx.TransactionType, 'CredentialCreate');
    assert.equal(tx.Expiration, 800_000_000 + 31 * 86400);
    assert.equal(decodeAuditMemo(tx.Memos[0]).memoType, 'verichar/credential-issue');
    assert.equal(first.after.exists, true);

    const second = await reconcileOrganizationCredential(client, { issuerWallet, subject, report: eligible, codeHash: CODE_HASH });
    assert.equal(second.action, 'noop');
    assert.equal(second.pendingAcceptance, true);
    assert.equal(client.submitted.length, 1, 'noop sends no transaction');
  });

  test('flagged + present auto-revokes with credential-delete memo; flagged + absent is noop', async () => {
    const client = fakeLedger();
    await reconcileOrganizationCredential(client, { issuerWallet, subject, report: eligible });
    const revoked = await reconcileOrganizationCredential(client, { issuerWallet, subject, report: flagged, codeHash: CODE_HASH });
    assert.equal(revoked.action, 'revoke');
    assert.deepEqual(revoked.reasons, ['irs_auto_revoked']);
    const tx = client.submitted.at(-1);
    assert.equal(tx.TransactionType, 'CredentialDelete');
    const memo = verifyAuditMemo(tx.Memos, { event: 'credential-delete', codeHash: CODE_HASH });
    assert.equal(memo.valid, true);
    assert.equal(revoked.after.exists, false);

    const again = await reconcileOrganizationCredential(client, { issuerWallet, subject, report: flagged });
    assert.equal(again.action, 'noop');
    assert.equal(client.submitted.length, 2);
  });

  test('expired credential is renewed: delete then create', async () => {
    const client = fakeLedger();
    client.entries.set(`${subject}|${issuerWallet.address}|${CREDENTIAL_TYPE}`, { Flags: LSF_ACCEPTED, Expiration: 1 });
    const result = await reconcileOrganizationCredential(client, { issuerWallet, subject, report: eligible });
    assert.equal(result.action, 'renew');
    assert.deepEqual(client.submitted.map((t) => t.TransactionType), ['CredentialDelete', 'CredentialCreate']);
  });

  test('without a wallet it returns unsigned transactions (multisig-ready) and submits nothing', async () => {
    const client = fakeLedger();
    const result = await reconcileOrganizationCredential(client, { issuer: ISSUER, subject, report: eligible });
    assert.equal(result.action, 'issue');
    assert.equal(result.txs.length, 1);
    assert.equal(result.txs[0].Account, ISSUER);
    assert.equal(client.submitted.length, 0);
  });

  test('guards: Testnet only, real reports only, bounded expiration, wallet must match', async () => {
    await assert.rejects(
      reconcileOrganizationCredential(fakeLedger({ url: 'wss://xrplcluster.com' }), { issuerWallet, subject, report: eligible }),
      /SECURITY/
    );
    await assert.rejects(
      revokeCredential(fakeLedger({ url: 'wss://s1.ripple.com' }), issuerWallet, { issuer: issuerWallet.address, subject }),
      /SECURITY/
    );
    const client = fakeLedger();
    await assert.rejects(reconcileOrganizationCredential(client, { issuerWallet, subject, report: { eligible: true } }), /evaluatePublicRegistries/);
    await assert.rejects(reconcileOrganizationCredential(client, { issuerWallet, subject, report: { ...eligible, reasons: ['x'] } }), /evaluatePublicRegistries/);
    await assert.rejects(
      reconcileOrganizationCredential(client, { issuerWallet, subject, report: eligible, expirationSeconds: MAX_EXPIRATION_SECONDS + 1 }),
      /expirationSeconds/
    );
    await assert.rejects(reconcileOrganizationCredential(client, { issuerWallet, issuer: ISSUER, subject, report: eligible }), /must match/);
    assert.equal(client.submitted.length, 0);
  });
});
