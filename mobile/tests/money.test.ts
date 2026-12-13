import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { AMOUNT_PENDING, dollars } from '../src/ui/money.ts';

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
test('dollars: malformed USD values fall back instead of showing junk', () => {
  for (const v of [-1, NaN, 'abc', '1.234', {}, true]) assert.equal(dollars({ amountUsd: v }), AMOUNT_PENDING);
});
