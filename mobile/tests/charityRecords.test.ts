import test from 'node:test';
import assert from 'node:assert/strict';
import { charityRecordsCsv, loadAllRecords, type CharityRecord } from '../src/shared/recordsCsv.ts';

function record(id: string, status: string): CharityRecord {
  return {
    id, needId: 'need-1', need: 'Blankets', quantity: 1, amountUsd: '100.00', vendor: 'Warm Goods Co',
    amountXrp: '3', status, proofStatus: null, receivedAt: null, deliveredAt: null, confirmedAt: null,
    releasedAt: null, returnedAt: null, createTxHash: null, closeTxHash: null,
  };
}

test('charity export: only the first released escrow counts toward the received USD', async () => {
  const rows = [record('a', 'refunded'), record('b', 'funded'), record('c', 'released'), record('d', 'released')];
  const totals = { gifts: 4, amountUsd: '100.00', released: 2, releasedXrp: '6' };
  const loaded = await loadAllRecords<CharityRecord>(async (cursor) => ({
    network: 'testnet', year: null, records: cursor ? rows.slice(2) : rows.slice(0, 2),
    totals, nextCursor: cursor ? null : 'next', hasMore: !cursor,
  }));
  const lines = charityRecordsCsv(loaded.records, loaded.totals).split('\r\n');
  const counted = lines[0]!.split(',').indexOf('amount_usd_counted');
  assert.deepEqual(lines.slice(1, 5).map((l) => l.split(',')[counted]), ['', '', '100.00', '']);
  assert.ok(lines.includes('Total USD (once per need),100.00'));

  const refunded = charityRecordsCsv([record('a', 'refunded')], { gifts: 1, amountUsd: '0.00', released: 0 });
  assert.equal(refunded.split('\r\n')[1]!.split(',')[counted], '');
  assert.ok(refunded.split('\r\n').includes('Total USD (once per need),0.00'));
});
