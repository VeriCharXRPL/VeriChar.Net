'use strict';

/** Vendor Portal v2 + enterprise audit trail on the in-memory stores (tests/helpers/vendorCorpApiSuite.js). */

const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { vendorCorpApiSuite } = require('./helpers/vendorCorpApiSuite');

vendorCorpApiSuite('memory', async () => {
  const applicationStore = createFakeApplicationStore();
  return {
    applicationStore,
    charityPortalStore: createMemoryCharityPortalStore({ resolveCharity: (id) => applicationStore.getForReview(id) }),
    deliveryStore: createMemoryDeliveryStore(),
    vendorStore: createMemoryVendorStore(),
    walletProofNonces: createMemoryNonceStore(),
    verify: async (id) => { applicationStore.rows.get(id).status = 'verified'; },
    close: async () => {},
  };
});
