'use strict';

/**
 * Delivery confirmation API on the in-memory stores. The same contract runs on Postgres
 * in deliveryStore_pg_test.js (tests/helpers/deliveryApiSuite.js).
 */

const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { deliveryApiSuite } = require('./helpers/deliveryApiSuite');

deliveryApiSuite('memory', async () => {
  const applicationStore = createFakeApplicationStore();
  return {
    applicationStore,
    charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => applicationStore.getForReview(id) }),
    deliveryStore: createMemoryDeliveryStore(),
    walletProofNonces: createMemoryNonceStore(),
    verify: async (id) => { applicationStore.rows.get(id).status = 'verified'; },
    close: async () => {},
  };
});
