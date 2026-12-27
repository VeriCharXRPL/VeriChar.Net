'use strict';

const assert = require('node:assert/strict');
const { fetchAndVerifyAuditMemo } = require('../../src/auditMemo');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Public Testnet is load-balanced. submitAndWait can finish on one node while a
// later tx lookup lands on a node that has the transaction but has not marked
// that ledger validated yet. Retry only that lag (or txnNotFound). The lookup
// itself still fails closed: an unvalidated result is never treated as valid.
// https://xrpl.org/docs/concepts/transactions/finality-of-results
async function waitForValidated(lookup, isValidated = (value) => value?.validated === true) {
  const deadline = Date.now() + 45000;
  for (;;) {
    let last;
    let failure;
    let notFound = false;
    try {
      last = await lookup();
    } catch (err) {
      const code = err?.data?.error || '';
      const msg = `${code} ${err?.message || ''}`;
      if (!/txnNotFound/.test(msg)) throw err;
      failure = err;
      notFound = true;
    }
    if (!notFound && isValidated(last)) return last;
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      if (notFound) throw failure;
      assert.fail('transaction was not validated within 45 seconds');
    }
    await sleep(Math.min(1500, remaining));
  }
}

async function fetchValidatedAuditMemo(client, hash, expected) {
  const result = await waitForValidated(() => fetchAndVerifyAuditMemo(client, hash, expected));
  assert.equal(result.validated, true);
  assert.equal(result.valid, true, (result.reasons || []).join(', '));
  return result;
}

async function fetchValidatedTx(client, request) {
  const response = await waitForValidated(
    () => client.request(request),
    (value) => value?.result?.validated === true,
  );
  assert.equal(response.result.validated, true);
  return response;
}

module.exports = { waitForValidated, fetchValidatedAuditMemo, fetchValidatedTx };
