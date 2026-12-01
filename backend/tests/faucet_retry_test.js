'use strict';

// Offline: faucet funding retries only on rate limits, with a bounded number of attempts.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { fundWallet, isFaucetRateLimit } = require('../src/client');

function faucetError(message) {
  const error = new Error(message);
  error.name = 'XRPLFaucetError';
  return error;
}

function fakeClient(failures, error) {
  let calls = 0;
  return {
    get calls() { return calls; },
    async fundWallet() {
      calls += 1;
      if (calls <= failures) throw error;
      return { wallet: { address: 'rTest' }, balance: 100 };
    },
  };
}

const fast = { baseDelayMs: 1, maxDelayMs: 2 };

describe('faucet retry', () => {
  it('recognizes HTTP 429 from the faucet', () => {
    assert.equal(isFaucetRateLimit(faucetError('Request failed: {"statusCode":429}')), true);
    assert.equal(isFaucetRateLimit(new Error('429 Too Many Requests')), true);
    assert.equal(isFaucetRateLimit(new Error('tecNO_PERMISSION')), false);
  });

  it('retries 429 and then succeeds', async () => {
    const client = fakeClient(2, faucetError('statusCode 429'));
    const funded = await fundWallet(client, fast);
    assert.equal(funded.wallet.address, 'rTest');
    assert.equal(client.calls, 3);
  });

  it('gives up after the attempt limit', async () => {
    const client = fakeClient(10, faucetError('statusCode 429'));
    await assert.rejects(fundWallet(client, { ...fast, attempts: 3 }), /429/);
    assert.equal(client.calls, 3);
  });

  it('does not retry other errors', async () => {
    const client = fakeClient(10, new Error('connection refused'));
    await assert.rejects(fundWallet(client, fast), /connection refused/);
    assert.equal(client.calls, 1);
  });
});
