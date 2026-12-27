'use strict';

/**
 * Live XRPL Testnet: public-registry report -> XLS-70 credential issue, accept, noop,
 * and automatic revocation. Runs only when RUN_LIVE_TESTNET=1 (set in GitHub Actions).
 * One faucet request: the subject is funded by a Payment (tests/helpers/testnetFaucet.js).
 *   RUN_LIVE_TESTNET=1 node --test tests/credential_lifecycle_testnet_test.js
 * Registry snapshots below are small synthetic fixtures in the official file formats.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { connectClient } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const { evaluatePublicRegistries } = require('../src/publicRegistryCheck');
const { readCredentialOnLedger, reconcileOrganizationCredential } = require('../src/credentialLifecycle');
const { acceptOrganizationCredential, CREDENTIAL_TYPE } = require('../src/organizationCredential');
const { fetchValidatedAuditMemo } = require('./helpers/testnetLookup');

const CODE_HASH = 'e'.repeat(40);
const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const EIN = '123456789';
const NAME = 'Helping Paws Shelter Inc.';

function snapshots({ revoked }) {
  return {
    eoBmf: {
      checksums: { 1: 'a'.repeat(64), 2: 'b'.repeat(64), 3: 'c'.repeat(64), 4: 'd'.repeat(64) },
      record: { ein: EIN, organizationName: NAME, subsectionCode: '03', deductibilityCode: '1' },
    },
    pub78: `${EIN}|${NAME}|Springfield|IL|United States|PC\r\n`,
    autoRevocation: revoked
      ? `${EIN}|HELPING PAWS SHELTER INC||1 MAIN ST|SPRINGFIELD|IL|62701-0000|US|03|15-MAY-2026|14-AUG-2026|\r\n`
      : '999999999|OTHER ORG||1 ELM ST|PEORIA|IL|61602-0000|US|03|15-MAY-2023|14-AUG-2023|\r\n',
    ofacSdn: '36,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n',
    ofacAlt: '36,12,"aka","AERO-CARIBBEAN",-0- \r\n',
    ofacSdnComments: '36,"-"\r\n',
  };
}

describe('auto credential issue and revoke on live Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  let client;
  let issuer;
  let subject;

  before(async () => {
    client = await connectClient();
    [issuer, subject] = await fundTestWallets(client, 2);
  });

  after(async () => {
    if (client && client.isConnected()) await client.disconnect();
  });

  it('issues, accepts, noops, then auto-revokes with on-chain audit memos', async () => {
    const report = (revoked) => evaluatePublicRegistries({
      ein: EIN, legalName: NAME, xrplAddress: subject.address, datasets: snapshots({ revoked }),
    });
    const eligible = report(false);
    assert.equal(eligible.eligible, true);

    const issued = await reconcileOrganizationCredential(client, {
      issuerWallet: issuer, subject: subject.address, report: eligible, codeHash: CODE_HASH,
    });
    assert.equal(issued.action, 'issue');
    assert.equal(issued.results[0].result, 'tesSUCCESS');
    const createMemo = await fetchValidatedAuditMemo(client, issued.results[0].hash, {
      event: 'credential-issue', codeHash: CODE_HASH,
    });
    assert.equal(createMemo.valid, true);
    assert.equal(createMemo.validated, true);
    assert.equal(createMemo.tx.tx_json.Expiration, issued.before.closeTime + 31 * 86400);
    assert.equal(issued.after.exists, true);
    assert.equal(issued.after.accepted, false);

    const accepted = await acceptOrganizationCredential(client, subject, issuer.address, {
      audit: { codeHash: CODE_HASH },
    });
    assert.equal(accepted.result.meta.TransactionResult, 'tesSUCCESS');
    const state = await readCredentialOnLedger(client, { issuer: issuer.address, subject: subject.address });
    assert.equal(state.exists, true);
    assert.equal(state.accepted, true);
    assert.equal(state.expired, false);

    const again = await reconcileOrganizationCredential(client, {
      issuerWallet: issuer, subject: subject.address, report: report(false), codeHash: CODE_HASH,
    });
    assert.equal(again.action, 'noop');
    assert.equal(again.txs.length, 0);

    const flagged = report(true);
    assert.deepEqual(flagged.reasons, ['irs_auto_revoked']);
    const revoked = await reconcileOrganizationCredential(client, {
      issuerWallet: issuer, subject: subject.address, report: flagged, codeHash: CODE_HASH,
    });
    assert.equal(revoked.action, 'revoke');
    assert.equal(revoked.results[0].TransactionType, 'CredentialDelete');
    assert.equal(revoked.results[0].result, 'tesSUCCESS');
    const deleteMemo = await fetchValidatedAuditMemo(client, revoked.results[0].hash, {
      event: 'credential-delete', codeHash: CODE_HASH,
    });
    assert.equal(deleteMemo.valid, true);
    assert.equal(deleteMemo.validated, true);
    assert.equal(deleteMemo.tx.tx_json.Subject, subject.address);
    assert.equal(deleteMemo.tx.tx_json.CredentialType, CREDENTIAL_TYPE);

    const gone = await readCredentialOnLedger(client, { issuer: issuer.address, subject: subject.address });
    assert.equal(gone.exists, false);
    assert.ok(gone.ledgerIndex >= revoked.before.ledgerIndex);

    console.log(JSON.stringify({
      credentialCreate: issued.results[0].hash,
      credentialAccept: accepted.result.hash,
      credentialDelete: revoked.results[0].hash,
      issuer: issuer.address,
      subject: subject.address,
    }));
  });
});
