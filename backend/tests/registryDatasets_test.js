'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { Readable } = require('node:stream');
const { forEachPipeRecord, normalizeDatasetList, einFromInt, SOURCES, getRegistryStatus } = require('../src/registryDatasets');
const {
  loadPublicRegistries, registriesFromLookups, evaluatePublicRegistries, loadOfacSnapshots, sha256Hex, parsePub78, parseAutoRevocation,
} = require('../src/publicRegistryCheck');
const { createReviewerToken } = require('../src/createReviewerToken');
const { readApiTokens } = require('../src/config');
const { parseArgs } = require('../src/runRegistrySync');

const PUB78 = '\r\n\r\n000587764|Iglesia Bethesda Inc.|Lowell|MA|United States|PC\r\n123456789|Community Aid|Albany|NY|United States|PC\r\n\u001a';
const REVOKED = '\r\n000003154|OAKLEAF FOREST TENANT MANAGEMENT ||1706 GREENLEAF DR|NORFOLK|VA|23523-2112|US|03|15-NOV-2017|12-MAR-2018|\r\n'
  + '222222222|Reinstated Org||1 Main|X|NY|1|US|03|15-MAY-2011|01-JUN-2011|01-JAN-2013\r\n';
const SDN = '36,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n'
  + '33854,"BAD ACTOR LLC","entity","CYBER",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Digital Currency Address - XRP rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66;"\r\n';
const ALT = '36,12,"aka","AERO-CARIBBEAN",-0- \r\n';
const COMMENTS = '33854,"more remarks"\r\n';
const EO = { checksums: { 1: 'a'.repeat(64), 2: 'b'.repeat(64), 3: 'c'.repeat(64), 4: 'd'.repeat(64) } };

describe('registry datasets in Postgres: parsing and screening equivalence', () => {
  it('streams pipe records with the same rules as the whole-file parser', async () => {
    const rows = [];
    const n = await forEachPipeRecord(Readable.from([Buffer.from(PUB78.slice(0, 30)), Buffer.from(PUB78.slice(30))]), 6, (f) => rows.push(f));
    assert.equal(n, 2);
    assert.deepEqual(rows.map((r) => [r[0], r[5]]), [['000587764', 'PC'], ['123456789', 'PC']]);
    assert.equal(parsePub78(PUB78).size, 2);
    await assert.rejects(forEachPipeRecord(Readable.from([Buffer.from('1|2|3\n')]), 6, () => {}), (e) => e.code === 'pipe_column_count_mismatch');
    const rev = [];
    await forEachPipeRecord(Readable.from([Buffer.from(REVOKED)]), 12, (f) => rev.push(f));
    assert.equal(rev.length, parseAutoRevocation(REVOKED).size);
  });

  it('per-EIN lookups give the same decision and dataset hashes as loading whole files', () => {
    const ofacFiles = { ofacSdn: SDN, ofacAlt: ALT, ofacSdnComments: COMMENTS };
    const cases = [
      { ein: '123456789', legalName: 'Community Aid', xrplAddress: 'rNu1tDurZbyUDWnSqVr4U9o3LJAV3nSgui', record: { ein: '123456789', subsectionCode: '03' } },
      { ein: '000003154', legalName: 'Oakleaf', xrplAddress: null, record: null },
      { ein: '222222222', legalName: 'Reinstated Org', xrplAddress: null, record: { ein: '222222222', subsectionCode: '04' } },
      { ein: '587764', legalName: 'Aero Caribbean', xrplAddress: 'rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66', record: null },
    ];
    const pub78Map = parsePub78(PUB78);
    const revMap = parseAutoRevocation(REVOKED);
    for (const c of cases) {
      const ein = c.ein.padStart(9, '0');
      const whole = evaluatePublicRegistries({
        ...c, datasets: loadPublicRegistries({ eoBmf: { ...EO, record: c.record }, pub78: PUB78, autoRevocation: REVOKED, ...ofacFiles }),
      });
      const lookups = evaluatePublicRegistries({
        ...c,
        datasets: registriesFromLookups({
          eoBmf: { ...EO, record: c.record },
          pub78: new Map(pub78Map.has(ein) ? [[ein, pub78Map.get(ein)]] : []),
          autoRevocation: new Map(revMap.has(ein) ? [[ein, revMap.get(ein)]] : []),
          ofacSnapshots: loadOfacSnapshots(ofacFiles),
          hashes: { pub78: sha256Hex(PUB78), autoRevocation: sha256Hex(REVOKED) },
        }),
      });
      assert.deepEqual(lookups.reasons, whole.reasons, c.ein);
      assert.deepEqual(lookups.checks, whole.checks, c.ein);
      assert.deepEqual(lookups.datasetHashes, whole.datasetHashes, c.ein);
      assert.deepEqual(lookups.auditData, whole.auditData, c.ein);
    }
  });

  it('fails closed when a dataset is not loaded', () => {
    const r = evaluatePublicRegistries({
      ein: '123456789', legalName: 'Community Aid', datasets: registriesFromLookups({ eoBmf: null, pub78: null, autoRevocation: null, ofacSnapshots: null }),
    });
    assert.equal(r.eligible, false);
    for (const p of ['dataset_missing:eoBmf', 'dataset_missing:pub78', 'dataset_missing:autoRevocation', 'dataset_missing:ofacSdn']) {
      assert.ok(r.reasons.includes(p), p);
    }
    const badHash = registriesFromLookups({ eoBmf: EO, pub78: new Map(), autoRevocation: new Map(), ofacSnapshots: loadOfacSnapshots({}), hashes: { pub78: 'nope' } });
    assert.ok(badHash.problems.includes('dataset_invalid:pub78'));
  });

  it('accepts only the five known datasets and official https sources', () => {
    assert.deepEqual(normalizeDatasetList(null), ['ofac_sdn', 'pub78', 'auto_revocation', 'eo_bmf', 'sam_exclusions']);
    assert.deepEqual(normalizeDatasetList(['eo_bmf', 'ofac_sdn']), ['ofac_sdn', 'eo_bmf']);
    for (const bad of [[], ['sam'], 'pub78', ['pub78', 'pub78', 'eo_bmf', 'ofac_sdn', 'auto_revocation', 'sam_exclusions']]) {
      assert.throws(() => normalizeDatasetList(bad), (e) => e.code === 'invalid_datasets');
    }
    for (const source of Object.values(SOURCES)) {
      for (const url of source.urls) assert.match(new URL(url).hostname, /(^|\.)irs\.gov$|ofac\.treas\.gov$|^sam\.gov$/);
    assert.match(SOURCES.sam_exclusions.urls[0], /^https:\/\/sam\.gov\/api\/prod\/fileextractservices\/v1\/api\/download\/Exclusions\/Public%20V2\/.*\?privacy=Public$/);
    }
    assert.equal(einFromInt(3154), '000003154');
    assert.deepEqual(parseArgs(['--datasets', 'pub78,ofac_sdn', '--no-rescreen']), { rescreen: false, datasets: ['ofac_sdn', 'pub78'], samFile: null });
    assert.deepEqual(parseArgs(['--datasets', 'sam_exclusions', '--sam-file', '/tmp/sam.zip']), { rescreen: true, datasets: ['sam_exclusions'], samFile: '/tmp/sam.zip' });
    assert.throws(() => parseArgs(['--sam-file']), /--sam-file needs a value/);
    assert.throws(() => parseArgs(['--datasets', 'sam']));
  });

  it('creates a 256-bit reviewer token whose hash API_TOKENS_JSON accepts', () => {
    const { token, entry } = createReviewerToken('reviewer-founder');
    assert.match(token, /^[A-Za-z0-9_-]{43}$/);
    const [record] = readApiTokens(JSON.stringify([entry]));
    assert.deepEqual(record.scopes, ['applications:review']);
    assert.equal(record.tenantId, 'reviewer-founder');
    assert.equal(JSON.stringify(entry).includes(token), false);
    assert.throws(() => createReviewerToken('bad id with spaces'));
  });

  it('exposes OFAC entityCount, indexedNameCount, and xrpAddressCount separately in status', async () => {
    const nowMs = Date.parse('2026-12-18T05:00:00Z');
    const mockPool = (counts) => ({
      async query(sql) {
        if (sql.includes("status = 'success'")) {
          return {
            rows: [{
              dataset: 'ofac_sdn',
              status: 'success',
              started_at: '2026-12-18T04:55:00Z',
              finished_at: '2026-12-18T04:56:00Z',
              record_count: '15420',
              counts,
              source_urls: {},
              last_modified: {},
              checksums: { ofacSdn: 'a'.repeat(64) },
              error_code: null,
            }],
          };
        }
        return { rows: [] };
      },
    });
    const populated = await getRegistryStatus(mockPool({ entityCount: 15420, indexedNameCount: 38901, xrpAddressCount: 1 }), nowMs);
    const ofac = populated.datasets.find((d) => d.key === 'ofac_sdn');
    assert.equal(ofac.recordCount, 15420);
    assert.equal(ofac.entityCount, 15420);
    assert.equal(ofac.indexedNameCount, 38901);
    assert.equal(ofac.xrpAddressCount, 1);
    assert.deepEqual(ofac.counts, { entityCount: 15420, indexedNameCount: 38901, xrpAddressCount: 1 });

    // Pre-migration row with empty counts still returns recordCount cleanly and nulls for breakdown fields.
    const legacy = await getRegistryStatus(mockPool({}), nowMs);
    const legacyOfac = legacy.datasets.find((d) => d.key === 'ofac_sdn');
    assert.equal(legacyOfac.recordCount, 15420);
    assert.equal(legacyOfac.entityCount, null);
    assert.equal(legacyOfac.indexedNameCount, null);
    assert.equal(legacyOfac.xrpAddressCount, null);
    assert.deepEqual(legacyOfac.counts, {});
  });
});
