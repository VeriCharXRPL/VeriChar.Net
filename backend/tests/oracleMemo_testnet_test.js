'use strict';

/**
 * Live XRPL Testnet: anchor the draft rule book's fingerprint with a no-op AccountSet
 * from a throwaway faucet account, then read it back from a validated ledger and check
 * it (design Phase 1). Runs only when RUN_LIVE_TESTNET=1. src/config.js refuses any
 * non-Testnet server. These anchors come from a test account, not VeriChar's log
 * account, so they put no rule book in force.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, createHash } = require('node:crypto');
const { connectClient } = require('../src/client');
const { fundTestWallets } = require('./helpers/testnetFaucet');
const { waitForValidated } = require('./helpers/testnetLookup');
const om = require('../src/oracleMemo');
const { loadRuleBook } = require('../src/oracleRuleBook');

const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const CODE = 'a'.repeat(40);
const sha = (t) => createHash('sha256').update(t).digest('hex');

describe('oracle memos on live Testnet', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  let client;
  let logAccount;
  const rb = loadRuleBook('1.0.0');

  before(async () => {
    client = await connectClient();
    [logAccount] = await fundTestWallets(client, 1);
  });

  after(async () => {
    if (client && client.isConnected()) await client.disconnect();
  });

  async function anchor(memo) {
    const flagsBefore = (await client.request({ command: 'account_info', account: logAccount.address, ledger_index: 'validated' })).result.account_data.Flags;
    const tx = om.buildOracleAnchorTx({ account: logAccount.address, memo });
    const sent = await client.submitAndWait(tx, { wallet: logAccount, autofill: true });
    assert.equal(sent.result.meta.TransactionResult, 'tesSUCCESS');
    const flagsAfter = (await client.request({ command: 'account_info', account: logAccount.address, ledger_index: 'validated' })).result.account_data.Flags;
    assert.equal(flagsAfter, flagsBefore, 'a no-op AccountSet must not change account flags');
    return sent.result.hash;
  }

  it('anchors the rule book fingerprint and reads it back from a validated ledger', async () => {
    const memo = om.buildOracleMemo({ event: 'oracle-rules', rules: rb.book.version, rulesHash: rb.rulesHash, code: CODE });
    const hash = await anchor(memo);
    const check = await waitForValidated(() => om.fetchAndVerifyOracleMemo(client, hash, { event: 'oracle-rules', rules: '1.0.0', rulesHash: rb.rulesHash }));
    assert.equal(check.valid, true, check.reasons.join(', '));
    assert.equal(check.validated, true);
    assert.equal(check.account, logAccount.address);
    assert.equal(check.tx.TransactionType, 'AccountSet');
  });

  it('anchors a rules result naming a gift tag, and finds it again from account history alone', async () => {
    const memo = om.buildOracleMemo({
      event: 'oracle-check', rules: '1.0.0', rulesHash: rb.rulesHash, code: CODE,
      tag: 4100123, need: randomUUID(), escrow: logAccount.address + ':1', bundle: sha('bundle'), result: 'fail', report: sha('report'),
    });
    const hash = await anchor(memo);
    const found = await waitForValidated(async () => {
      const history = await client.request({ command: 'account_tx', account: logAccount.address, ledger_index_min: -1, ledger_index_max: -1, limit: 20, api_version: 2 });
      return history.result.transactions.find((t) => t.hash === hash);
    });
    assert.ok(found, 'anchor is in the account history');
    assert.equal(found.validated, true);
    const decoded = om.findAnyVeriCharMemo(found.tx_json.Memos);
    assert.equal(decoded.payload.tag, 4100123);
    assert.equal(decoded.payload.result, 'fail');
  });
});
