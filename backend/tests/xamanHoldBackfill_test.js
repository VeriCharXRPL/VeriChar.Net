'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const url = process.env.CHARITY_PORTAL_TEST_DATABASE_URL;

describe('047 backfill holds only gifts with a recorded signed blob', { skip: !url }, () => {
  it('does not re-hold a started Xaman gift that has no signed facts', () => {
    const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '047_xaman_release_key_and_refund_requests.sql'), 'utf8');
    const part = sql.slice(sql.indexOf('-- Started Xaman gifts stay held'));
    const script = [
      'BEGIN;',
      'CREATE SCHEMA gb133_backfill_test;',
      'SET LOCAL search_path TO gb133_backfill_test;',
      'CREATE TABLE donor_gift_requests (id int primary key, status text, method text, no_lls_pending boolean not null default false, signed_tx_hash text);',
      "INSERT INTO donor_gift_requests (id, status, method, no_lls_pending, signed_tx_hash) VALUES (1,'started','xaman',false,null),(2,'started','xaman',true,null),(3,'started','xaman',false,'ABC'),(4,'linked','xaman',true,'ABC');",
      part,
      'SELECT id, xaman_hold FROM donor_gift_requests ORDER BY id;',
      'ROLLBACK;',
    ].join('\n');
    const out = execFileSync('psql', [url, '-v', 'ON_ERROR_STOP=1', '-At'], { input: script, encoding: 'utf8' });
    const rows = out.split('\n').filter((line) => /^\d\|[tf]$/.test(line));
    assert.deepEqual(rows, ['1|f', '2|t', '3|t', '4|f']);
  });
});
