'use strict';

/** Donor API on the in-memory stores; the same contract runs on Postgres in donorStore_pg_test.js. */

const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { donorApiSuite } = require('./helpers/donorApiSuite');

donorApiSuite('memory', async () => {
  const applicationStore = createFakeApplicationStore();
  return {
    applicationStore,
    charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => applicationStore.getForReview(id) }),
    deliveryStore: createMemoryDeliveryStore(),
    donorStore: createMemoryDonorStore(),
    walletProofNonces: createMemoryNonceStore(),
    // Like applicationStore.review: verification publishes the charity's linked wallet.
    verify: async (id, account) => { Object.assign(applicationStore.rows.get(id), { status: 'verified', xrpl_account: account || null }); },
    close: async () => {},
  };
});
