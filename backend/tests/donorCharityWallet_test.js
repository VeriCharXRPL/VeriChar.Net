'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { createDonorRoutes } = require('../src/donorApi');
const kitLib = require('../src/releaseKit');
const { createSessionToken } = require('../src/charityPortal');

it('charity release-key registration with another wallet does not reveal the linked wallet', async () => {
  const charity = xrpl.Wallet.generate();
  const other = xrpl.Wallet.generate();
  const vendor = xrpl.Wallet.generate();
  const pair = await kitLib.generateHybridPartyKeyPair();
  const needId = randomUUID();
  let result;
  let registrations = 0;
  const body = { role: 'charity', keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey };
  const handle = createDonorRoutes({
    sendJson(res, status, data) { result = [status, data]; },
    shared: {
      loadNeed: async () => ({ need: { id: needId, applicationId: 'charity', vendorAddress: vendor.classicAddress }, charity: {} }),
      readObjectBody: async () => body,
      methodNotAllowed() {},
      charityWallet: () => charity.classicAddress,
    },
    charityAuth: {
      requireSession: async () => ({ session: { authMethod: 'wallet', applicationId: 'charity', address: other.classicAddress } }),
    },
    donorStore: { async registerReleaseKey() { registrations++; return {}; } },
  });
  const url = new URL('http://localhost/v1/custody/needs/' + needId + '/release-keys');
  await handle({ method: 'POST', headers: { authorization: 'Bearer ' + createSessionToken(), 'content-type': 'application/json' } }, { setHeader() {} }, url);
  assert.deepEqual(result, [403, { error: 'wrong_wallet' }]);
  assert.equal(registrations, 0);
});
