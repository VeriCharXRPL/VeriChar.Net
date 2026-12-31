import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { emptyNeedForm, formFromNeed, validateNeedForm, vendorChoices, type CharityNeed } from '../src/state/charityNeeds.ts';

const require = createRequire(import.meta.url);

test('mobile charity need form submits with no vendor and backend accepts it', () => {
  const backend = require('../../backend/src/charityPortal.js');
  const f = {
    ...emptyNeedForm(),
    item: 'Emergency generators',
    quantity: '3',
    amountUsd: '1500.00',
    unitPriceXrp: '25',
    description: 'Backup power for community shelter.',
  };
  assert.equal('vendorName' in f, false);
  assert.equal('vendorAddress' in f, false);
  const res = validateNeedForm(f);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.equal(res.body.vendorName, undefined);
  assert.equal(res.body.vendorAddress, undefined);
  const validated = backend.validateNeedInput(res.body);
  assert.equal(validated.vendorName, null);
  assert.equal(validated.vendorAddress, null);
});

test('mobile formFromNeed and vendorChoices handle unclaimed needs (vendor: null) without crashing', () => {
  const unclaimed: CharityNeed = {
    id: '11111111-1111-4111-8111-111111111111',
    status: 'open',
    item: 'Water pallets',
    quantity: 4,
    unitPriceXrp: '10',
    totalXrp: '40',
    amountUsd: '400.00',
    currency: 'XRP',
    vendor: null,
    claimed: false,
    description: 'Clean drinking water.',
    listingExpiresAt: new Date(Date.now() + 10 * 86_400_000).toISOString(),
    cancelAfterDays: 30,
  };
  const f = formFromNeed(unclaimed);
  assert.equal(f.item, 'Water pallets');
  assert.equal(f.quantity, '4');
  assert.deepEqual(vendorChoices([unclaimed]), []);
});
