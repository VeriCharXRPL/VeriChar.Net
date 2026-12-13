import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { AMOUNT_PENDING, amountView, dollars, settlement, toggleReveal } from '../src/ui/money.ts';

test('dollars: a real server USD amount is shown as $X.XX', () => {
  assert.equal(dollars({ amountUsd: 120 }), '$120.00');
  assert.equal(dollars({ totalUsd: '1234.5' }), '$1,234.50');
  assert.equal(dollars(null, { invoiceTotalUsd: '7' }), '$7.00');
});
test('dollars: XRP / drops are never converted or shown (no invented rate)', () => {
  for (const s of [{ amountXrp: '120' }, { amountDrops: '120000000' }, { totalDrops: '5', totalXrp: '0.000005', currency: 'XRP' }, null, undefined]) {
    assert.equal(dollars(s as never), AMOUNT_PENDING);
  }
  assert.ok(!/xrp|drop/i.test(AMOUNT_PENDING + dollars({ amountXrp: '1' })));
  assert.ok(!/\*\s*(rate|price)|fetch\(/.test(readFileSync(new URL('../src/ui/money.ts', import.meta.url).pathname, 'utf8')));
});
test('M6: the stored need dollar amount from the server ("250.00") is shown as $250.00; null stays pending', () => {
  assert.equal(dollars({ amountUsd: '250.00', totalXrp: '500', currency: 'XRP' }), '$250.00');
  assert.equal(dollars({ amountUsd: '1234567.89' }), '$1,234,567.89');
  assert.equal(dollars({ amountUsd: null, totalXrp: '500', currency: 'XRP' }), AMOUNT_PENDING);
  assert.equal(dollars(undefined, { amountUsd: null }), AMOUNT_PENDING);
});
test('M6: settlement shows the exact stored amount and the server currency code, nothing computed', () => {
  assert.equal(settlement({ totalXrp: '500', currency: 'XRP' }), 'Settles as 500 XRP');
  assert.equal(settlement({ totalXrp: '1250.123456', currency: 'XRP' }), 'Settles as 1,250.123456 XRP');
  assert.equal(settlement(null, { totalXrp: '100000000000', currency: 'XRP' }), 'Settles as 100,000,000,000 XRP');
  for (const s of [{ totalXrp: 500, currency: 'XRP' }, { totalXrp: '500' }, { totalXrp: '1e3', currency: 'XRP' }, { totalXrp: '-1', currency: 'XRP' }, { totalXrp: '5', currency: '<b>' }, { amountDrops: '500000000' }, null]) {
    assert.equal(settlement(s as never), null);
  }
});
test('M6: tap-to-reveal: hidden by default, only behind real dollars, one row open at a time', () => {
  const need = { amountUsd: '250.00', totalXrp: '500', currency: 'XRP' };
  assert.deepEqual(amountView(need), { text: '$250.00', reveal: 'Settles as 500 XRP' });
  assert.deepEqual(amountView({ ...need, amountUsd: null }), { text: AMOUNT_PENDING, reveal: null }, 'no dollars -> nothing to tap');
  assert.deepEqual(amountView({ amountUsd: '250.00' }), { text: '$250.00', reveal: null });
  let open: string | null = null;
  open = toggleReveal(open, 'a'); assert.equal(open, 'a');
  open = toggleReveal(open, 'b'); assert.equal(open, 'b', 'opening another row closes the first');
  open = toggleReveal(open, 'b'); assert.equal(open, null, 'tapping the open amount hides it');
  // The rows render the reveal only while open, and the default visible copy never names a coin.
  const amount = readFileSync(new URL('../src/ui/Amount.tsx', import.meta.url).pathname, 'utf8');
  assert.match(amount, /open && v\.reveal \?/);
  assert.match(amount, /if \(!v\.reveal\) return <Text style=\{style\}>\{v\.text\}<\/Text>;/);
  for (const f of ['screens/vendor/VendorOrders.tsx', 'screens/charity/CharityQueue.tsx', 'screens/charity/ConfirmWorkspace.tsx']) {
    const src = readFileSync(new URL('../src/' + f, import.meta.url).pathname, 'utf8');
    assert.match(src, /<AmountText /, f); assert.match(src, /<AmountReveal /, f); assert.doesNotMatch(src, /\bdollars\(/, f);
  }
});
test('dollars: malformed USD values fall back instead of showing junk', () => {
  for (const v of [-1, NaN, 'abc', '1.234', {}, true]) assert.equal(dollars({ amountUsd: v }), AMOUNT_PENDING);
});
