'use strict';

const { createHash } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { CREDENTIAL_TYPE } = require('../src/organizationCredential');
const { LSF_DEPOSIT_AUTH } = require('../src/depositGating');
const { signOwnershipChallenge } = require('../src/walletProof');

const tokens = {
  tenantA: 'test-token-tenant-A-0123456789abcdef',
  tenantB: 'test-token-tenant-B-0123456789abcdef',
};

const ACCOUNT = 'r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59';
const ISSUER = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
const SUBMITTER = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const DOMAIN_ID = 'a'.repeat(64);
const OFFER_SEQUENCE = 7;
const ESCROW_ID = xrpl.hashes.hashEscrow(ACCOUNT, OFFER_SEQUENCE).toUpperCase();
const PREVIOUS_TX = 'B'.repeat(64);

function tokenRecord(token, tenantId, scopes) {
  return {
    keyHash: createHash('sha256').update(token).digest('hex'),
    tenantId,
    scopes,
  };
}

function auth(token) {
  return { authorization: `Bearer ${token}` };
}

describe('Testnet XRPL API wiring', () => {
  let server;
  let baseUrl;
  let ledgerRequests;
  let disconnects;

  before(async () => {
    ledgerRequests = [];
    disconnects = 0;
    server = createApiServer({
      corsOrigins: ['https://verichar.net'],
      tokenRecords: [
        tokenRecord(tokens.tenantA, 'tenant-a', ['tenant:read', 'ledger:read']),
        tokenRecord(tokens.tenantB, 'tenant-b', ['tenant:read']),
      ],
      openTestnetClient: async () => ({
        request: async (request) => {
          ledgerRequests.push(request);
          if (request.command === 'account_info') {
            return {
              result: {
                account_data: {
                  Account: request.account,
                  Balance: '100',
                  Flags: LSF_DEPOSIT_AUTH,
                },
                ledger_index: 123,
              },
            };
          }
          if (request.command === 'ledger') {
            return {
              result: {
                ledger_index: 123,
                ledger: { ledger_index: 123, close_time: 1_000 },
              },
            };
          }
          if (request.command === 'account_objects') {
            return {
              result: {
                account_objects: [
                  {
                    LedgerEntryType: 'Escrow',
                    Account: ACCOUNT,
                    Destination: ISSUER,
                    Amount: '5000000',
                    CancelAfter: 100,
                    PreviousTxnID: PREVIOUS_TX,
                    index: ESCROW_ID,
                  },
                ],
              },
            };
          }
          if (request.command === 'tx') {
            return {
              result: {
                hash: PREVIOUS_TX,
                tx_json: {
                  TransactionType: 'EscrowCreate',
                  Account: ACCOUNT,
                  Sequence: OFFER_SEQUENCE,
                },
                validated: true,
                meta: { TransactionResult: 'tesSUCCESS' },
              },
            };
          }
          if (request.command === 'ledger_entry' && request.permissioned_domain) {
            return {
              result: {
                node: {
                  LedgerEntryType: 'PermissionedDomain',
                  Owner: ISSUER,
                  AcceptedCredentials: [
                    {
                      Credential: {
                        Issuer: ISSUER,
                        CredentialType: CREDENTIAL_TYPE,
                      },
                    },
                  ],
                },
              },
            };
          }
          if (request.command === 'ledger_entry' && request.credential) {
            const error = new Error('entryNotFound');
            error.data = { error: 'entryNotFound' };
            throw error;
          }
          throw new Error(`unexpected ledger request: ${request.command}`);
        },
        isConnected: () => true,
        disconnect: async () => {
          disconnects += 1;
        },
      }),
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  });

  it('creates a time-limited wallet-ownership challenge', async () => {
    const response = await fetch(`${baseUrl}/v1/wallet-proof/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: ACCOUNT, ein: '12-3456789' }),
    });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.challenge.v, 1);
    assert.equal(body.challenge.address, ACCOUNT);
    assert.equal(body.challenge.ein, '123456789');
    assert.equal(body.challenge.domain, 'verichar.net');
    assert.equal(typeof body.challenge.nonce, 'string');
    assert.equal(typeof body.challenge.issuedAt, 'string');
    assert.equal(typeof body.challenge.expiresAt, 'string');
    assert.equal(typeof body.message, 'string');
    assert.match(body.message, /^VeriChar wallet-ownership proof v1\n/);
    assert.equal(body.messageHex, Buffer.from(body.message, 'utf8').toString('hex').toUpperCase());
    assert.match(body.challengeHash, /^[0-9a-f]{64}$/);
    assert.equal(ledgerRequests.length, 0);
  });

  it('rejects invalid wallet-proof challenge input', async () => {
    const oversized = await fetch(`${baseUrl}/v1/wallet-proof/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: 'not-json',
    });
    assert.equal(oversized.status, 400);
    assert.deepEqual(await oversized.json(), { error: 'invalid_json_or_body_too_large' });

    const address = await fetch(`${baseUrl}/v1/wallet-proof/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: 'not-an-address', ein: '123456789' }),
    });
    assert.equal(address.status, 400);
    assert.deepEqual(await address.json(), { error: 'invalid_address' });

    const ein = await fetch(`${baseUrl}/v1/wallet-proof/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: ACCOUNT, ein: '12' }),
    });
    assert.equal(ein.status, 400);
    assert.deepEqual(await ein.json(), { error: 'invalid_ein' });

    const get = await fetch(`${baseUrl}/v1/wallet-proof/challenge`);
    assert.equal(get.status, 405);
    assert.equal(get.headers.get('allow'), 'POST');
    assert.deepEqual(await get.json(), { error: 'method_not_allowed' });
  });

  it('verifies a signed wallet-ownership challenge and rejects a bad signature', async () => {
    const wallet = xrpl.Wallet.generate();
    const issued = await fetch(`${baseUrl}/v1/wallet-proof/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: wallet.classicAddress, ein: '123456789' }),
    });
    assert.equal(issued.status, 200);
    const { challenge, challengeHash } = await issued.json();
    const signed = signOwnershipChallenge(challenge, wallet);

    const verified = await fetch(`${baseUrl}/v1/wallet-proof/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        challenge,
        publicKey: signed.publicKey,
        signature: signed.signature,
      }),
    });
    assert.equal(verified.status, 200);
    const body = await verified.json();
    assert.deepEqual(body, {
      valid: true,
      address: wallet.classicAddress,
      publicKeyHash: createHash('sha256').update(Buffer.from(signed.publicKey, 'hex')).digest('hex'),
      challengeHash,
      reason: null,
    });

    const bad = await fetch(`${baseUrl}/v1/wallet-proof/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        challenge,
        publicKey: signed.publicKey,
        signature: '00'.repeat(16),
      }),
    });
    assert.equal(bad.status, 200);
    const rejected = await bad.json();
    assert.equal(rejected.valid, false);
    assert.equal(rejected.address, wallet.classicAddress);
    assert.equal(rejected.reason, 'bad_signature');
    assert.equal(ledgerRequests.length, 0);
  });

  it('reads deposit gating from the validated Testnet ledger', async () => {
    const before = ledgerRequests.length;
    const unauthenticated = await fetch(
      `${baseUrl}/v1/networks/testnet/accounts/${ACCOUNT}/gating`
    );
    assert.equal(unauthenticated.status, 401);

    const forbidden = await fetch(
      `${baseUrl}/v1/networks/testnet/accounts/${ACCOUNT}/gating`,
      { headers: auth(tokens.tenantB) }
    );
    assert.equal(forbidden.status, 403);

    const invalid = await fetch(
      `${baseUrl}/v1/networks/testnet/accounts/not-an-address/gating`,
      { headers: auth(tokens.tenantA) }
    );
    assert.equal(invalid.status, 400);
    assert.deepEqual(await invalid.json(), { error: 'invalid_account' });
    assert.equal(ledgerRequests.length, before);

    const partial = await fetch(
      `${baseUrl}/v1/networks/testnet/accounts/${ACCOUNT}/gating?domainId=${DOMAIN_ID}`,
      { headers: auth(tokens.tenantA) }
    );
    assert.equal(partial.status, 400);
    assert.deepEqual(await partial.json(), { error: 'invalid_gating_query' });
    assert.equal(ledgerRequests.length, before);

    const enabled = await fetch(
      `${baseUrl}/v1/networks/testnet/accounts/${ACCOUNT}/gating`,
      { headers: auth(tokens.tenantA) }
    );
    assert.equal(enabled.status, 200);
    assert.deepEqual(await enabled.json(), {
      network: 'testnet',
      account: ACCOUNT,
      depositAuthEnabled: true,
    });

    const gated = await fetch(
      `${baseUrl}/v1/networks/testnet/accounts/${ACCOUNT}/gating?domainId=${DOMAIN_ID}&issuer=${ISSUER}&credentialType=${CREDENTIAL_TYPE}`,
      { headers: auth(tokens.tenantA) }
    );
    assert.equal(gated.status, 200);
    const body = await gated.json();
    assert.equal(body.network, 'testnet');
    assert.equal(body.account, ACCOUNT);
    assert.equal(body.depositAuthEnabled, true);
    assert.equal(body.domainGate.allowed, false);
    assert.equal(body.domainGate.reason, 'credential_missing');
    assert.equal(body.domainGate.domainOwner, ISSUER);
    assert.equal(body.domainGate.domainId, DOMAIN_ID.toUpperCase());
    assert.ok(disconnects >= 2);
  });

  it('lists expired Testnet escrows with unsigned EscrowCancel templates', async () => {
    const invalidSubmitter = await fetch(
      `${baseUrl}/v1/networks/testnet/accounts/${ACCOUNT}/expired-escrows?submitter=not-an-address`,
      { headers: auth(tokens.tenantA) }
    );
    assert.equal(invalidSubmitter.status, 400);
    assert.deepEqual(await invalidSubmitter.json(), { error: 'invalid_submitter' });

    const response = await fetch(
      `${baseUrl}/v1/networks/testnet/accounts/${ACCOUNT}/expired-escrows?submitter=${SUBMITTER}`,
      { headers: auth(tokens.tenantA) }
    );
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.network, 'testnet');
    assert.equal(body.owner, ACCOUNT);
    assert.equal(body.submitter, SUBMITTER);
    assert.equal(body.ledgerIndex, 123);
    assert.equal(body.closeTime, 1_000);
    assert.equal(body.expired.length, 1);
    assert.equal(body.expired[0].escrowId, ESCROW_ID);
    assert.equal(body.expired[0].offerSequence, OFFER_SEQUENCE);
    assert.deepEqual(body.expired[0].cancelTx, {
      TransactionType: 'EscrowCancel',
      Account: SUBMITTER,
      Owner: ACCOUNT,
      OfferSequence: OFFER_SEQUENCE,
    });
    assert.equal(body.pending, 0);
    assert.equal(ledgerRequests.some((request) => request.command === 'account_objects'), true);
  });

  it('reads a Testnet credential from the validated ledger', async () => {
    const missing = await fetch(
      `${baseUrl}/v1/networks/testnet/credentials`,
      { headers: auth(tokens.tenantA) }
    );
    assert.equal(missing.status, 400);
    assert.deepEqual(await missing.json(), { error: 'invalid_credential_query' });

    const unauthorized = await fetch(
      `${baseUrl}/v1/networks/testnet/credentials?issuer=${ISSUER}&subject=${ACCOUNT}`
    );
    assert.equal(unauthorized.status, 401);

    const forbidden = await fetch(
      `${baseUrl}/v1/networks/testnet/credentials?issuer=${ISSUER}&subject=${ACCOUNT}`,
      { headers: auth(tokens.tenantB) }
    );
    assert.equal(forbidden.status, 403);

    const response = await fetch(
      `${baseUrl}/v1/networks/testnet/credentials?issuer=${ISSUER}&subject=${ACCOUNT}&type=${CREDENTIAL_TYPE}`,
      { headers: auth(tokens.tenantA) }
    );
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.network, 'testnet');
    assert.equal(body.issuer, ISSUER);
    assert.equal(body.subject, ACCOUNT);
    assert.equal(body.credentialType, CREDENTIAL_TYPE);
    assert.deepEqual(body.credential, {
      exists: false,
      accepted: false,
      expired: false,
      expiration: null,
      uri: null,
      ledgerIndex: 123,
      closeTime: 1_000,
    });
  });

  it('keeps POST /v1/networks/testnet/credentials as method not allowed', async () => {
    const before = ledgerRequests.length;
    const response = await fetch(`${baseUrl}/v1/networks/testnet/credentials`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...auth(tokens.tenantA),
      },
      body: JSON.stringify({ signerSeed: 'sEdV...never-accepted' }),
    });
    assert.equal(response.status, 405);
    assert.deepEqual(await response.json(), { error: 'method_not_allowed' });
    assert.equal(ledgerRequests.length, before);
  });

  it('returns 404 network_unavailable for Mainnet equivalents', async () => {
    const before = ledgerRequests.length;
    const paths = [
      `/v1/networks/mainnet/accounts/${ACCOUNT}`,
      `/v1/networks/mainnet/accounts/${ACCOUNT}/gating`,
      `/v1/networks/mainnet/accounts/${ACCOUNT}/expired-escrows`,
      `/v1/networks/mainnet/credentials?issuer=${ISSUER}&subject=${ACCOUNT}`,
    ];
    for (const path of paths) {
      const response = await fetch(`${baseUrl}${path}`, { headers: auth(tokens.tenantA) });
      assert.equal(response.status, 404, path);
      assert.deepEqual(await response.json(), { error: 'network_unavailable' });
    }
    assert.equal(ledgerRequests.length, before);
  });

  it('keeps all four compliance product doors closed', async () => {
    const before = ledgerRequests.length;
    const doors = [
      ['/v1/donations', 'acceptDonation'],
      ['/v1/charities/example-charity/verify', 'markCharityVerified'],
      ['/v1/receipts', 'issueTaxReceipt'],
      ['/v1/networks/mainnet/transactions', 'submitLedgerTransaction'],
      ['/v1/networks/testnet/transactions', 'submitLedgerTransaction'],
    ];
    for (const [path, action] of doors) {
      const response = await fetch(`${baseUrl}${path}`, {
        method: 'POST',
        headers: auth(tokens.tenantA),
      });
      assert.equal(response.status, 403);
      assert.deepEqual(await response.json(), { error: 'compliance_closed', action });
    }
    assert.equal(ledgerRequests.length, before);
  });
});
