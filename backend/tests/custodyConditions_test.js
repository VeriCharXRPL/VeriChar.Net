'use strict';

/**
 * Release condition pool tooling: version 2 envelopes bound to the condition, the
 * generate/upload CLI, and recovery through the escrow:release tool's file inputs.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { generateConditionPair, validateFulfillment } = require('../src/condition');
const custody = require('../src/fulfillmentCustody');
const { generateBatch, uploadBatch, parseArgs } = require('../src/custodyConditions');
const { fulfillmentFromEnv } = require('../src/releaseEscrow');

describe('version 2 envelopes (condition pool)', () => {
  it('bind to the condition only, and refuse any other condition', () => {
    const a = generateConditionPair();
    const b = generateConditionPair();
    const { envelope, keyShares } = custody.sealAndSplitConditionForCustodians({ fulfillmentHex: a.fulfillment, condition: a.condition });
    assert.equal(envelope.v, 2);
    assert.equal(envelope.purpose, 'verichar-release-condition');
    assert.equal(envelope.owner, undefined);
    assert.ok(!JSON.stringify(envelope).includes(a.fulfillment));
    const out = custody.recoverFulfillment({ envelope, keyShares, owner: 'rAnyOwner', offerSequence: 7, condition: a.condition });
    assert.equal(out, a.fulfillment);
    assert.throws(() => custody.recoverFulfillment({ envelope, keyShares, condition: b.condition }), /authentication failed|does not match/);
    assert.throws(() => custody.recoverFulfillment({ envelope, keyShares: [keyShares[0]], condition: a.condition }));
    assert.throws(() => custody.sealAndSplitConditionForCustodians({ fulfillmentHex: a.fulfillment, condition: b.condition }), /does not match/);
    const audit = custody.custodyAuditData({ envelope, keyShares });
    assert.equal(audit.v, 2);
  });

  it('keep version 1 envelopes bound to one escrow', () => {
    const a = generateConditionPair();
    const { envelope, keyShares } = custody.sealAndSplitForCustodians({ fulfillmentHex: a.fulfillment, owner: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', offerSequence: 5, condition: a.condition });
    assert.equal(envelope.v, 1);
    assert.equal(custody.recoverFulfillment({ envelope, keyShares, owner: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', offerSequence: 5, condition: a.condition }), a.fulfillment);
    assert.throws(() => custody.recoverFulfillment({ envelope, keyShares, owner: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', offerSequence: 6, condition: a.condition }));
  });
});

describe('custody:conditions generate and upload', () => {
  let tmp;
  let out;
  let result;
  before(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vc-custody-'));
    out = path.join(tmp, 'batch');
    result = generateBatch({ count: 3, out, batchId: 'test-batch-1' });
  });
  after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  it('writes public conditions, sealed envelopes, and one share per custodian with private modes', () => {
    assert.deepEqual(result, { batchId: 'test-batch-1', count: 3, out });
    const body = JSON.parse(fs.readFileSync(path.join(out, 'conditions.json'), 'utf8'));
    assert.deepEqual(Object.keys(body).sort(), ['batchId', 'conditions']);
    assert.equal(body.conditions.length, 3);
    for (const c of body.conditions) {
      for (const dir of ['envelopes', 'custodian-1', 'custodian-2']) {
        const file = path.join(out, dir, `${c}.json`);
        assert.equal(fs.statSync(file).mode & 0o777, 0o600, `${dir} file is private`);
      }
      assert.equal(fs.statSync(path.join(out, 'custodian-1')).mode & 0o777, 0o700);
    }
    assert.equal(fs.statSync(path.join(out, 'conditions.json')).mode & 0o777, 0o600);
  });

  it('lets escrow:release recover a pooled fulfillment from the envelope and both shares', () => {
    const c = JSON.parse(fs.readFileSync(path.join(out, 'conditions.json'), 'utf8')).conditions[1];
    const env = {
      ESCROW_ENVELOPE_FILE: path.join(out, 'envelopes', `${c}.json`),
      ESCROW_KEY_SHARE_FILES: `${path.join(out, 'custodian-1', `${c}.json`)},${path.join(out, 'custodian-2', `${c}.json`)}`,
    };
    const tx = { Owner: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', OfferSequence: 42, Condition: c };
    const fulfillment = fulfillmentFromEnv(env, tx);
    assert.ok(validateFulfillment(fulfillment, c));
    const other = JSON.parse(fs.readFileSync(path.join(out, 'conditions.json'), 'utf8')).conditions[0];
    assert.throws(() => fulfillmentFromEnv(env, { ...tx, Condition: other }));
  });

  it('refuses to overwrite a folder or make an out-of-range batch', () => {
    assert.throws(() => generateBatch({ count: 1, out }), /already exists/);
    assert.throws(() => generateBatch({ count: 0, out: path.join(tmp, 'x') }), /count/);
    assert.throws(() => generateBatch({ count: 501, out: path.join(tmp, 'y') }), /count/);
    assert.deepEqual(parseArgs(['generate', '--count', '4', '--out', 'd']), { command: 'generate', positional: [], count: 4, out: 'd' });
  });

  it('uploads only the public conditions with the bearer token', async () => {
    const sent = [];
    const fakeFetch = async (url, init) => {
      sent.push({ url: String(url), init });
      return { status: 201, json: async () => ({ added: 3, duplicates: 0, pool: { total: 3, assigned: 0, available: 3 } }) };
    };
    const token = 'x'.repeat(40);
    const r = await uploadBatch({ dir: out, apiUrl: 'https://api.example.org', token, fetchImpl: fakeFetch });
    assert.equal(r.added, 3);
    assert.equal(sent[0].url, 'https://api.example.org/v1/custody/conditions');
    assert.equal(sent[0].init.headers.authorization, `Bearer ${token}`);
    const body = JSON.parse(sent[0].init.body);
    assert.deepEqual(Object.keys(body).sort(), ['batchId', 'conditions']);
    for (const c of body.conditions) assert.match(c, /^A0258020[0-9A-F]{64}810120$/);
    await assert.rejects(uploadBatch({ dir: out, apiUrl: 'http://api.example.org', token, fetchImpl: fakeFetch }), /https/);
    await assert.rejects(uploadBatch({ dir: out, apiUrl: 'https://api.example.org', token: '', fetchImpl: fakeFetch }), /CUSTODY_API_TOKEN/);
    const refusing = async () => ({ status: 403, json: async () => ({ error: 'forbidden' }) });
    await assert.rejects(uploadBatch({ dir: out, apiUrl: 'https://api.example.org', token, fetchImpl: refusing }), /403 forbidden/);
  });
});
