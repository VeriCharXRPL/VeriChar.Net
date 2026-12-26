'use strict';

// M4: fail-closed screening at gift start and the charity-half step (OFAC SDN, IRS, and the
// automated SAM.gov Exclusions dataset).

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createScreeningGate, createClosedScreeningGate, createDefaultScreeningGate } = require('../src/screeningGate');
const { DATASET_KEYS } = require('../src/registryDatasets');

const VENDOR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const DONOR = 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx';
const VENDOR_NAME = 'Harbor Supply Co';
const fresh = () => ({ datasets: DATASET_KEYS.map((key) => ({ key, loaded: true, state: 'fresh' })) });
const samClean = async () => ({ loaded: true, nameHits: [], ueiHits: [] });
const gate = (o = {}) => createScreeningGate({
  getStatus: async () => fresh(), screenAddresses: async () => ({ loaded: true, hits: [] }), screenSamExclusions: samClean, ...o,
});
const input = (o = {}) => ({ vendorAddress: VENDOR, vendorName: VENDOR_NAME, ...o });

describe('screening gate (M4)', () => {
  it('requires SAM.gov Exclusions next to OFAC and the IRS datasets', () => {
    assert.ok(DATASET_KEYS.includes('sam_exclusions'));
    assert.ok(DATASET_KEYS.includes('ofac_sdn') && DATASET_KEYS.includes('eo_bmf'));
    assert.throws(() => createScreeningGate({ getStatus: async () => fresh(), screenAddresses: async () => ({ loaded: true, hits: [] }) }), /screenSamExclusions/);
  });
  it('passes only when every dataset is loaded and fresh and no address or vendor name is listed', async () => {
    const seen = [];
    const g = gate({ screenSamExclusions: async (q) => { seen.push(q); return samClean(); } });
    assert.deepEqual(await g.check(input({ donorAccount: DONOR, vendorUei: 'F847A1795DE4' })), { ok: true });
    assert.deepEqual(seen, [{ names: [VENDOR_NAME], ueis: ['F847A1795DE4'] }]);
  });
  it('stale or missing datasets block (503), never display-only - SAM.gov included', async () => {
    const stale = fresh(); stale.datasets[0].state = 'stale';
    assert.deepEqual(await gate({ getStatus: async () => stale }).check(input()), { ok: false, status: 503, error: 'screening_stale', datasets: [DATASET_KEYS[0]] });
    const missing = fresh(); missing.datasets.pop();
    const r = await gate({ getStatus: async () => missing }).check(input());
    assert.equal(r.error, 'screening_unavailable');
    assert.equal(r.status, 503);
    const samStale = fresh(); samStale.datasets.find((d) => d.key === 'sam_exclusions').state = 'stale';
    assert.deepEqual(await gate({ getStatus: async () => samStale }).check(input()), { ok: false, status: 503, error: 'screening_stale', datasets: ['sam_exclusions'] });
    const samMissing = fresh(); samMissing.datasets = samMissing.datasets.filter((d) => d.key !== 'sam_exclusions');
    assert.deepEqual(await gate({ getStatus: async () => samMissing }).check(input()), { ok: false, status: 503, error: 'screening_unavailable', datasets: ['sam_exclusions'] });
  });
  it('an OFAC hit on the vendor (re-checked at every gift) or the donor blocks (403)', async () => {
    assert.equal((await gate({ screenAddresses: async () => ({ loaded: true, hits: [VENDOR] }) }).check(input())).error, 'vendor_screening_hit');
    assert.equal((await gate({ screenAddresses: async () => ({ loaded: true, hits: [DONOR] }) }).check(input({ donorAccount: DONOR }))).error, 'donor_screening_hit');
  });
  it('a SAM.gov exclusion on the vendor name or UEI blocks (403, list sam_exclusions)', async () => {
    const byName = await gate({ screenSamExclusions: async () => ({ loaded: true, nameHits: [VENDOR_NAME], ueiHits: [] }) }).check(input());
    assert.deepEqual(byName, { ok: false, status: 403, error: 'vendor_screening_hit', list: 'sam_exclusions' });
    const byUei = await gate({ screenSamExclusions: async () => ({ loaded: true, nameHits: [], ueiHits: ['F847A1795DE4'] }) }).check(input({ vendorUei: 'F847A1795DE4' }));
    assert.equal(byUei.list, 'sam_exclusions');
  });
  it('any error, an unloaded SDN or SAM.gov list, or a vendor name it cannot screen fails closed', async () => {
    assert.equal((await gate({ getStatus: async () => { throw new Error('db down'); } }).check(input())).error, 'screening_unavailable');
    assert.equal((await gate({ screenAddresses: async () => ({ loaded: false }) }).check(input())).error, 'screening_unavailable');
    assert.deepEqual(await gate({ screenSamExclusions: async () => ({ loaded: false }) }).check(input()), { ok: false, status: 503, error: 'screening_unavailable', datasets: ['sam_exclusions'] });
    assert.deepEqual(await gate({ screenSamExclusions: async () => { throw new Error('db down'); } }).check(input()), { ok: false, status: 503, error: 'screening_unavailable' });
    for (const vendorName of [null, '', '   ']) {
      assert.deepEqual(await gate().check(input({ vendorName })), { ok: false, status: 503, error: 'screening_unavailable', datasets: ['sam_exclusions'] });
    }
    assert.equal((await createClosedScreeningGate().check(input())).status, 503);
  });
  it('default: Mainnet without a database is closed; Testnet without one is off', async () => {
    assert.equal(createDefaultScreeningGate({ env: {}, network: 'testnet' }), null);
    assert.equal((await createDefaultScreeningGate({ env: {}, network: 'mainnet' }).check(input())).ok, false);
  });
});

describe('screening gate: address-only check for profile saves with no name', () => {
  it('addressOnly with no name checks datasets and the OFAC address, and skips only the name screen', async () => {
    let samCalls = 0;
    const g = gate({ screenSamExclusions: async () => { samCalls += 1; return { loaded: true, nameHits: [], ueiHits: [] }; } });
    assert.deepEqual(await g.check({ vendorAddress: VENDOR, addressOnly: true }), { ok: true });
    assert.equal(samCalls, 0);
    const sanctioned = gate({ screenAddresses: async () => ({ loaded: true, hits: [VENDOR] }) });
    assert.deepEqual(await sanctioned.check({ vendorAddress: VENDOR, addressOnly: true }), { ok: false, status: 403, error: 'vendor_screening_hit' });
    const stale = gate({ getStatus: async () => ({ datasets: DATASET_KEYS.map((key) => ({ key, loaded: true, state: key === 'ofac_sdn' ? 'stale' : 'fresh' })) }) });
    assert.equal((await stale.check({ vendorAddress: VENDOR, addressOnly: true })).error, 'screening_stale');
    assert.deepEqual(await g.check({ vendorAddress: VENDOR }), { ok: false, status: 503, error: 'screening_unavailable', datasets: ['sam_exclusions'] }, 'without addressOnly a missing name still fails closed');
    const named = gate({ screenSamExclusions: async () => ({ loaded: true, nameHits: ['x'], ueiHits: [] }) });
    assert.equal((await named.check({ vendorAddress: VENDOR, vendorName: VENDOR_NAME, addressOnly: true })).status, 403, 'a given name is still screened');
  });
});
