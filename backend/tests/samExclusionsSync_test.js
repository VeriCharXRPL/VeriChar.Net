'use strict';

// M4 follow-up: automated SAM.gov Exclusions download (samExclusionsSync.js). Offline: a fake
// fetch serves fixture copies of the official extract (ZIP holding one CSV), exactly as GSA's
// Extracts Download API documents it.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { makeZip } = require('./helpers/zip');
const {
  samExtractFileName, redactedUrl, fetchSamExclusions, SAM_EXTRACTS_API,
} = require('../src/samExclusionsSync');

const KEY = 'test-sam-api-key-0123456789';
const NOW = Date.parse('2026-12-11T18:00:00Z'); // day 345 of 2026
const HEADER = '"Classification","Name","Prefix","First","Middle","Last","Suffix","Unique Entity ID","Exclusion Type","Cross-Reference","Record Status"';
const CSV = [
  HEADER,
  '"Firm","Debarred Supply LLC","","","","","","F847A1795DE4","Ineligible (Proceedings Completed)","(also DS Wholesale)","Active"',
  '"Individual","","","John","Q","Excluded","","","Prohibition/Restriction","","Active"',
].join('\r\n') + '\r\n';

function response(body, { status = 200, url, lastModified = 'Fri, 11 Dec 2026 12:00:00 GMT' } = {}) {
  const buf = Buffer.from(body);
  return {
    status, url,
    headers: { get: (n) => (n.toLowerCase() === 'last-modified' ? lastModified : n.toLowerCase() === 'content-length' ? String(buf.length) : null) },
    arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length),
  };
}
function fakeSam({ available = [samExtractFileName(NOW)], body = (name) => makeZip([[name.replace(/\.ZIP$/, '.CSV'), CSV]]), status, finalUrl } = {}) {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url);
    const name = new URL(url).searchParams.get('fileName');
    if (status) return response('', { status, url });
    if (!available.includes(name)) return response('', { status: 404, url });
    return response(body(name), { url: finalUrl || url });
  };
  return { fetchImpl, calls };
}

describe('SAM.gov Exclusions download (automated, fail-closed)', () => {
  it('names the daily Public V2 extract by Julian date, as GSA documents it', () => {
    assert.equal(samExtractFileName(Date.parse('2022-04-06T12:00:00Z')), 'SAM_Exclusions_Public_Extract_V2_22096.ZIP');
    assert.equal(samExtractFileName(NOW), 'SAM_Exclusions_Public_Extract_V2_26345.ZIP');
    assert.equal(samExtractFileName(Date.parse('2027-01-01T00:00:00Z')), 'SAM_Exclusions_Public_Extract_V2_27001.ZIP');
    assert.equal(redactedUrl(SAM_EXTRACTS_API + '?api_key=SECRET&fileName=x.ZIP'), SAM_EXTRACTS_API + '?fileName=x.ZIP');
  });

  it('downloads the ZIP from api.sam.gov, hashes the exact bytes, and parses it with the vendor review parser', async () => {
    const { fetchImpl, calls } = fakeSam();
    const got = await fetchSamExclusions({ fetchImpl, apiKey: KEY, now: () => NOW });
    assert.equal(calls.length, 1);
    assert.equal(new URL(calls[0]).hostname, 'api.sam.gov');
    assert.equal(new URL(calls[0]).searchParams.get('api_key'), KEY);
    assert.equal(got.fileName, 'SAM_Exclusions_Public_Extract_V2_26345.CSV');
    assert.equal(got.parsed.rows, 2);
    assert.ok(got.parsed.names.has('DEBARRED LLC SUPPLY'));
    assert.ok(got.parsed.names.has('DS WHOLESALE'), 'Cross-Reference alias');
    assert.ok(got.parsed.names.has('EXCLUDED JOHN Q'));
    assert.ok(got.parsed.ueis.has('F847A1795DE4'));
    const zip = makeZip([['SAM_Exclusions_Public_Extract_V2_26345.CSV', CSV]]);
    assert.equal(got.sha256, createHash('sha256').update(zip).digest('hex'));
    assert.doesNotMatch(got.sourceUrl, /api_key|test-sam-api-key/, 'the API key is never recorded');
  });

  it('falls back to the newest earlier daily file when today\'s is not out yet', async () => {
    const { fetchImpl, calls } = fakeSam({ available: [samExtractFileName(NOW - 2 * 86_400_000)] });
    const got = await fetchSamExclusions({ fetchImpl, apiKey: KEY, now: () => NOW });
    assert.equal(calls.length, 3);
    assert.equal(got.fileName, 'SAM_Exclusions_Public_Extract_V2_26343.CSV');
    const none = fakeSam({ available: [] });
    await assert.rejects(fetchSamExclusions({ fetchImpl: none.fetchImpl, apiKey: KEY, now: () => NOW }), { code: 'sam_extract_not_found' });
    assert.equal(none.calls.length, 5, 'today plus four days back, then fail closed');
  });

  it('fails closed: no key, a rejected key, another host, a bad archive, or a file without the required headers', async () => {
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam().fetchImpl, now: () => NOW }), { code: 'sam_api_key_missing' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam().fetchImpl, apiKey: 'short', now: () => NOW }), { code: 'sam_api_key_missing' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ status: 403 }).fetchImpl, apiKey: KEY, now: () => NOW }), { code: 'sam_api_key_rejected' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ status: 500 }).fetchImpl, apiKey: KEY, now: () => NOW }), { code: 'sam_http_error' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ finalUrl: 'https://sam-mirror.example.com/x.ZIP' }).fetchImpl, apiKey: KEY, now: () => NOW }), { code: 'sam_redirect_not_allowed' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ body: (n) => makeZip([[n, CSV]], { corruptCrc: true }) }).fetchImpl, apiKey: KEY, now: () => NOW }), { code: 'zip_crc_mismatch' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ body: (n) => makeZip([[n, '"Name"\r\n"Someone"\r\n']]) }).fetchImpl, apiKey: KEY, now: () => NOW }), { code: 'sam_dataset_invalid' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ body: (n) => makeZip([[n, HEADER + '\r\n']]) }).fetchImpl, apiKey: KEY, now: () => NOW }), { code: 'sam_dataset_invalid' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: async () => { throw new Error('offline'); }, apiKey: KEY, now: () => NOW }), { code: 'sam_download_failed' });
  });

  it('reads an operator\'s hand-downloaded extract (ZIP or CSV) without calling the network', async () => {
    const files = { '/data/SAM_Exclusions_Public_Extract_V2_26345.ZIP': makeZip([['SAM_Exclusions_Public_Extract_V2_26345.CSV', CSV]]), '/data/sam.csv': Buffer.from(CSV) };
    const readFile = async (p) => { if (!files[p]) throw new Error('ENOENT'); return files[p]; };
    const fetchImpl = async () => { throw new Error('must not fetch'); };
    const zip = await fetchSamExclusions({ fetchImpl, filePath: '/data/SAM_Exclusions_Public_Extract_V2_26345.ZIP', readFile });
    assert.equal(zip.parsed.rows, 2);
    assert.equal(zip.sourceUrl, 'file:SAM_Exclusions_Public_Extract_V2_26345.ZIP');
    const csv = await fetchSamExclusions({ fetchImpl, filePath: '/data/sam.csv', readFile });
    assert.equal(csv.parsed.rows, 2);
    assert.equal(csv.fileName, 'sam.csv');
    await assert.rejects(fetchSamExclusions({ fetchImpl, filePath: '/data/missing.zip', readFile }), { code: 'sam_file_unreadable' });
  });
});
