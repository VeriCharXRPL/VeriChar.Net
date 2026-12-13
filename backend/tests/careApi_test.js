'use strict';

/** Care vouchers API on the in-memory stores; the same contract runs on Postgres in careStore_pg_test.js. */

const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryCareStore } = require('../src/careStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { careApiSuite } = require('./helpers/careApiSuite');

careApiSuite('memory', async () => {
  const applicationStore = createFakeApplicationStore();
  return {
    applicationStore,
    charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => applicationStore.getForReview(id) }),
    deliveryStore: createMemoryDeliveryStore(),
    donorStore: createMemoryDonorStore(),
    walletProofNonces: createMemoryNonceStore(),
    accountSecurityStore: createMemoryAccountSecurityStore(),
    careStore: createMemoryCareStore(),
    verify: async (id, account) => { Object.assign(applicationStore.rows.get(id), { status: 'verified', xrpl_account: account || null }); },
    close: async () => {},
  };
});
