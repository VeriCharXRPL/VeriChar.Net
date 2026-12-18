'use strict';

// M4 follow-up: automated SAM.gov Exclusions download (samExclusionsSync.js). Offline: a fake
// fetch serves fixture copies of the official extract (ZIP holding one CSV), as the public
// SAM.gov download (sam.gov/data-services) serves it: HTTP 303 to falextracts.s3.amazonaws.com,
// and HTTP 204 for a daily file that is not published yet.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { makeZip } = require('./helpers/zip');
const {
  samExtractFileName, redactedUrl, fetchSamExclusions, SAM_EXTRACTS_API,
} = require('../src/samExclusionsSync');

const fileOf = (url) => decodeURIComponent(new URL(url).pathname.split('/').pop());
const PUBLIC_PATH = '/api/prod/fileextractservices/v1/api/download/Exclusions/Public%20V2/';
const PUBLIC = 'https://sam.gov/api/prod/fileextractservices/v1/api/download/Exclusions/Public%20V2/';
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
    const name = fileOf(url);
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

  it('downloads the ZIP from the public SAM.gov download without an API key, hashes the exact bytes, and parses it with the vendor review parser', async () => {
    const { fetchImpl, calls } = fakeSam();
    const got = await fetchSamExclusions({ fetchImpl, apiKey: 'test-sam-api-key-0123456789', now: () => NOW });
    assert.equal(calls.length, 1);
    assert.equal(calls[0], PUBLIC + 'SAM_Exclusions_Public_Extract_V2_26345.ZIP?privacy=Public');
    assert.doesNotMatch(calls[0], /api_key|test-sam-api-key/, 'no API key is sent');
    assert.equal(got.sourceUrl, calls[0]);
    assert.equal(got.fileName, 'SAM_Exclusions_Public_Extract_V2_26345.CSV');
    assert.equal(got.parsed.rows, 2);
    assert.ok(got.parsed.names.has('DEBARRED LLC SUPPLY'));
    assert.ok(got.parsed.names.has('DS WHOLESALE'), 'Cross-Reference alias');
    assert.ok(got.parsed.names.has('EXCLUDED JOHN Q'));
    assert.ok(got.parsed.ueis.has('F847A1795DE4'));
    const zip = makeZip([['SAM_Exclusions_Public_Extract_V2_26345.CSV', CSV]]);
    assert.equal(got.sha256, createHash('sha256').update(zip).digest('hex'));
    assert.doesNotMatch(got.sourceUrl, /api_key/, 'no API key is recorded');
  });

  it('falls back to the newest earlier daily file when today\'s is not out yet', async () => {
    const { fetchImpl, calls } = fakeSam({ available: [samExtractFileName(NOW - 2 * 86_400_000)] });
    const got = await fetchSamExclusions({ fetchImpl, now: () => NOW });
    assert.equal(calls.length, 3);
    assert.equal(got.fileName, 'SAM_Exclusions_Public_Extract_V2_26343.CSV');
    const none = fakeSam({ available: [] });
    await assert.rejects(fetchSamExclusions({ fetchImpl: none.fetchImpl, now: () => NOW }), { code: 'sam_extract_not_found' });
    assert.equal(none.calls.length, 5, 'today plus four days back, then fail closed');
  });

  it('fails closed: HTTP errors (including 429), another host, a bad archive, or a file without the required headers', async () => {
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ status: 403 }).fetchImpl, now: () => NOW }), { code: 'sam_http_error', httpStatus: 403 });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ status: 429 }).fetchImpl, now: () => NOW }), { code: 'sam_http_error', httpStatus: 429 });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ status: 500 }).fetchImpl, now: () => NOW }), { code: 'sam_http_error' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ finalUrl: 'https://sam-mirror.example.com/x.ZIP' }).fetchImpl, now: () => NOW }), { code: 'sam_redirect_not_allowed' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ body: (n) => makeZip([[n, CSV]], { corruptCrc: true }) }).fetchImpl, now: () => NOW }), { code: 'zip_crc_mismatch' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ body: (n) => makeZip([[n, '"Name"\r\n"Someone"\r\n']]) }).fetchImpl, now: () => NOW }), { code: 'sam_dataset_invalid' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: fakeSam({ body: (n) => makeZip([[n, HEADER + '\r\n']]) }).fetchImpl, now: () => NOW }), { code: 'sam_dataset_invalid' });
    await assert.rejects(fetchSamExclusions({ fetchImpl: async () => { throw new Error('offline'); }, now: () => NOW }), { code: 'sam_download_failed' });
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


// December 2026 live behaviour: the public SAM.gov download answers a not-yet-published daily
// file with HTTP 204, and an available file with HTTP 303 to falextracts.s3.amazonaws.com.
// The earlier api.sam.gov behaviour (HTTP 400 JSON body, HTTP 302) is still handled.
const { assertSamUrl } = require('../src/samExclusionsSync');
const { logDatasetSyncFailure } = require('../src/registryDatasets');

const MISSING_BODY = JSON.stringify({
  detail: 'The File does not exist with the provided parameters.',
  errorCode: 'IIE', httpStatus: '400 BAD_REQUEST', source: 'Extracts Download API', title: 'Invalid Parameters',
});
const S3_BASE = 'https://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/';

function reply(status, { body = '', location, url, headers = {} } = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  const h = { location, 'content-length': String(buf.length), 'last-modified': 'Wed, 16 Dec 2026 12:00:00 GMT', ...headers };
  return {
    status, url,
    headers: { get: (n) => h[n.toLowerCase()] ?? null },
    text: async () => buf.toString('utf8'),
    arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length),
  };
}

/** Scripted SAM.gov: routes[fileName] is a reply; storage maps S3 URLs (compared after URL normalization). */
function scriptedSam(routes, storage = {}) {
  const norm = Object.fromEntries(Object.entries(storage).map(([k, v]) => [new URL(k).toString(), v]));
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (new URL(url).hostname !== 'sam.gov') {
      const hit = norm[new URL(url).toString()];
      if (!hit) throw new Error('unexpected storage request');
      return hit;
    }
    const name = fileOf(url);
    return routes[name] || reply(204);
  };
  return { fetchImpl, calls };
}
const zipFor = (name) => makeZip([[name.replace(/\.ZIP$/, '.CSV'), CSV]]);
const TODAY = samExtractFileName(NOW);
const YESTERDAY = samExtractFileName(NOW - 86_400_000);

describe('SAM.gov Exclusions: 400 missing-file lookback and storage redirect (fail-closed)', () => {
  it('treats SAM.gov\'s 400 "file does not exist" body as missing and continues the lookback', async () => {
    const s3 = S3_BASE + YESTERDAY + '?X-Amz-Signature=abc';
    const sam = scriptedSam(
      { [TODAY]: reply(400, { body: MISSING_BODY }), [YESTERDAY]: reply(302, { location: s3 }) },
      { [s3]: reply(200, { body: zipFor(YESTERDAY) }) },
    );
    const got = await fetchSamExclusions({ fetchImpl: sam.fetchImpl, now: () => NOW });
    assert.equal(got.fileName, YESTERDAY.replace(/\.ZIP$/, '.CSV'));
    assert.equal(got.parsed.rows, 2);
    assert.equal(sam.calls.length, 3);
    assert.equal(sam.calls[2].url, s3);
    assert.doesNotMatch(got.sourceUrl, /api_key|test-sam-api-key/);
    assert.equal(new URL(got.sourceUrl).hostname, 'sam.gov');

    const days = [0, 1, 2, 3, 4].map((b) => samExtractFileName(NOW - b * 86_400_000));
    const allMissing = scriptedSam(Object.fromEntries(days.map((d) => [d, reply(400, { body: MISSING_BODY })])));
    await assert.rejects(fetchSamExclusions({ fetchImpl: allMissing.fetchImpl, now: () => NOW }), { code: 'sam_extract_not_found' });
    assert.equal(allMissing.calls.length, 5, 'today plus four days back');
  });

  it('every other HTTP 400 fails closed and does not continue the lookback', async () => {
    const others = [
      JSON.stringify({ detail: 'User does not have permission to download the file.', errorCode: 'IIE', source: 'Extracts Download API', title: 'Invalid Parameters' }),
      JSON.stringify({ detail: 'The requested extract file not found' }),
      JSON.stringify({ detail: 'The File does not exist with the provided parameters.', source: 'Other API' }),
      JSON.stringify({ detail: 'The File does not exist with the provided parameters.', errorCode: 'XYZ' }),
      JSON.stringify({ detail: 'The File does not exist with the provided parameters. Extra' }),
      JSON.stringify(['The File does not exist with the provided parameters.']),
      'The File does not exist with the provided parameters.',
      '',
    ];
    for (const body of others) {
      const sam = scriptedSam({ [TODAY]: reply(400, { body }), [YESTERDAY]: reply(200, { body: zipFor(YESTERDAY) }) });
      await assert.rejects(fetchSamExclusions({ fetchImpl: sam.fetchImpl, now: () => NOW }), { code: 'sam_http_error', httpStatus: 400 }, body);
      assert.equal(sam.calls.length, 1, 'no lookback after a non-missing 400');
    }
  });

  it('follows the redirect only to https://falextracts.s3.amazonaws.com under /Exclusions/Public V2/, without the API key', async () => {
    for (const p of ['Exclusions/Public%20V2/', 'Exclusions/Public V2/']) {
      const s3 = 'https://falextracts.s3.amazonaws.com/' + p + TODAY + '?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc';
      const sam = scriptedSam({ [TODAY]: reply(302, { location: s3 }) }, { [s3]: reply(200, { body: zipFor(TODAY) }) });
      const got = await fetchSamExclusions({ fetchImpl: sam.fetchImpl, now: () => NOW });
      assert.equal(got.parsed.rows, 2);
      assert.equal(sam.calls.length, 2);
      assert.equal(sam.calls[0].init.redirect, 'manual');
      const storageCall = sam.calls[1];
      assert.equal(new URL(storageCall.url).hostname, 'falextracts.s3.amazonaws.com');
      assert.doesNotMatch(storageCall.url, /api_key/);
      assert.equal(storageCall.init.headers.authorization, undefined);
      assert.doesNotMatch(JSON.stringify(storageCall.init.headers), /test-sam-api-key|authorization/i);
      assert.doesNotMatch(got.sourceUrl, /api_key|test-sam-api-key|X-Amz/);
    }
    // A Location that (wrongly) echoes the key to the storage host has it removed before the request.
    const echo = S3_BASE + TODAY + '?api_key=test-sam-api-key-0123456789&X-Amz-Signature=abc';
    const cleaned = S3_BASE + TODAY + '?X-Amz-Signature=abc';
    const sam = scriptedSam({ [TODAY]: reply(302, { location: echo }) }, { [cleaned]: reply(200, { body: zipFor(TODAY) }) });
    const got = await fetchSamExclusions({ fetchImpl: sam.fetchImpl, now: () => NOW });
    assert.equal(got.parsed.rows, 2);
    assert.doesNotMatch(sam.calls[1].url, /api_key|test-sam-api-key/);
  });

  it('accepts a followed redirect whose final URL is the allowed storage path, and rejects other final hosts', async () => {
    const ok = fakeSam({ finalUrl: S3_BASE + TODAY });
    assert.equal((await fetchSamExclusions({ fetchImpl: ok.fetchImpl, now: () => NOW })).parsed.rows, 2);
    const bad = fakeSam({ finalUrl: 'https://falextracts.s3.amazonaws.com/Other/Public%20V2/' + TODAY });
    await assert.rejects(fetchSamExclusions({ fetchImpl: bad.fetchImpl, now: () => NOW }), { code: 'sam_redirect_not_allowed' });
  });

  it('blocks redirects to other hosts, http, credentials, odd ports, other paths, and traversal', async () => {
    const blocked = [
      'https://evil.example.com/Exclusions/Public%20V2/' + TODAY,
      'https://falextracts.s3.amazonaws.com.evil.example.com/Exclusions/Public%20V2/' + TODAY,
      'https://other-bucket.s3.amazonaws.com/Exclusions/Public%20V2/' + TODAY,
      'https://s3.amazonaws.com/falextracts/Exclusions/Public%20V2/' + TODAY,
      'http://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/' + TODAY,
      'https://user:pw@falextracts.s3.amazonaws.com/Exclusions/Public%20V2/' + TODAY,
      'https://falextracts.s3.amazonaws.com:8443/Exclusions/Public%20V2/' + TODAY,
      'https://falextracts.s3.amazonaws.com/Other/Public%20V2/' + TODAY,
      'https://falextracts.s3.amazonaws.com/Exclusions/Sensitive%20V2/' + TODAY,
      'https://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/',
      'https://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/../../secret',
      'https://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/%2e%2e/secret',
      'https://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/.%2e/secret',
      'https://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/a%2Fb',
      'https://falextracts.s3.amazonaws.com/Exclusions/Public%20V2/a%5Cb',
    ];
    for (const location of blocked) {
      const sam = scriptedSam({ [TODAY]: reply(302, { location }) });
      await assert.rejects(fetchSamExclusions({ fetchImpl: sam.fetchImpl, now: () => NOW }), { code: 'sam_redirect_not_allowed' }, location);
      assert.equal(sam.calls.length, 1, 'blocked target is never requested: ' + location);
    }
    // No Location, or a redirect loop.
    const noLoc = scriptedSam({ [TODAY]: reply(302) });
    await assert.rejects(fetchSamExclusions({ fetchImpl: noLoc.fetchImpl, now: () => NOW }), { code: 'sam_redirect_not_allowed' });
    const loopUrl = S3_BASE + TODAY;
    const loop = scriptedSam({ [TODAY]: reply(302, { location: loopUrl }) }, { [loopUrl]: reply(302, { location: loopUrl }) });
    await assert.rejects(fetchSamExclusions({ fetchImpl: loop.fetchImpl, now: () => NOW }), { code: 'sam_redirect_not_allowed' });
    assert.ok(loop.calls.length <= 1 + 4);
    // Direct checks: http, odd port, credentials on the request host; storage host is not a request host.
    for (const u of ['http://sam.gov' + PUBLIC_PATH + TODAY + '?privacy=Public', 'https://sam.gov:444' + PUBLIC_PATH + TODAY + '?privacy=Public',
      'https://u@sam.gov' + PUBLIC_PATH + TODAY + '?privacy=Public', 'https://api.sam.gov/data-services/v1/extracts?fileName=' + TODAY,
      'https://www.sam.gov' + PUBLIC_PATH + TODAY + '?privacy=Public', 'https://sam.gov.example.com' + PUBLIC_PATH + TODAY + '?privacy=Public',
      'https://sam.gov/api/prod/fileextractservices/v1/api/download/Exclusions/FOUO/' + TODAY + '?privacy=Public',
      'https://sam.gov' + PUBLIC_PATH + TODAY, 'https://sam.gov' + PUBLIC_PATH + TODAY + '?privacy=FOUO',
      'https://sam.gov' + PUBLIC_PATH + TODAY + '?privacy=Public&api_key=x', 'https://sam.gov' + PUBLIC_PATH + 'other.ZIP?privacy=Public',
      
      'https://sam.gov' + PUBLIC_PATH + '%2e%2e/' + TODAY + '?privacy=Public']) {
      assert.throws(() => assertSamUrl(u), { code: 'sam_redirect_not_allowed' }, u);
    }
    assert.throws(() => assertSamUrl(S3_BASE + TODAY), { code: 'sam_redirect_not_allowed' }, 'storage host is only allowed as a redirect target');
    assert.equal(assertSamUrl(S3_BASE + TODAY, { redirect: true }).hostname, 'falextracts.s3.amazonaws.com');
  });

  it('records the HTTP status in the safe failure diagnostic, without secrets', async () => {
    const sam = scriptedSam({ [TODAY]: reply(400, { body: JSON.stringify({ detail: 'Invalid date format' }) }) });
    let caught;
    try { await fetchSamExclusions({ fetchImpl: sam.fetchImpl, now: () => NOW }); } catch (e) { caught = e; }
    assert.equal(caught.code, 'sam_http_error');
    assert.equal(caught.httpStatus, 400);
    const lines = [];
    logDatasetSyncFailure('sam_exclusions', caught, 952, (l) => lines.push(l));
    const entry = JSON.parse(lines[0]);
    assert.equal(entry.httpStatus, 400);
    assert.equal(entry.errorCode, 'sam_http_error');
    assert.doesNotMatch(lines[0], /api_key|test-sam-api-key/);

    const rejected = scriptedSam({ [TODAY]: reply(403) });
    await assert.rejects(fetchSamExclusions({ fetchImpl: rejected.fetchImpl, now: () => NOW }), { code: 'sam_http_error', httpStatus: 403 });
    const server = scriptedSam({ [TODAY]: reply(503) });
    await assert.rejects(fetchSamExclusions({ fetchImpl: server.fetchImpl, now: () => NOW }), { code: 'sam_http_error', httpStatus: 503 });

    const plain = [];
    logDatasetSyncFailure('pub78', Object.assign(new Error('irs_http_error'), { code: 'irs_http_error' }), 5, (l) => plain.push(l));
    assert.equal(JSON.parse(plain[0]).httpStatus, null);
    const bogus = [];
    logDatasetSyncFailure('sam_exclusions', Object.assign(new Error('x'), { code: 'sam_http_error', httpStatus: 'api_key=SECRET' }), 5, (l) => bogus.push(l));
    assert.equal(JSON.parse(bogus[0]).httpStatus, null);
    assert.doesNotMatch(bogus[0], /SECRET/);
  });
});

describe('SAM.gov Exclusions: public SAM.gov download (no API key)', () => {
  const { samPublicDownloadUrl } = require('../src/samExclusionsSync');

  it('builds the public download URL used by sam.gov/data-services, and refuses other file names', () => {
    assert.equal(samPublicDownloadUrl(TODAY), PUBLIC + TODAY + '?privacy=Public');
    assert.equal(assertSamUrl(samPublicDownloadUrl(TODAY)).hostname, 'sam.gov');
    for (const bad of ['', 'x.ZIP', 'SAM_Exclusions_Public_Extract_V2_2634.ZIP', '../' + TODAY, 'FASCSAOrders26345.CSV']) {
      assert.throws(() => samPublicDownloadUrl(bad), { code: 'sam_url_invalid' }, bad);
    }
  });

  it('treats HTTP 204 (daily file not published yet) as missing and continues the lookback', async () => {
    const s3 = S3_BASE + YESTERDAY + '?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc';
    const sam = scriptedSam(
      { [TODAY]: reply(204), [YESTERDAY]: reply(303, { location: s3 }) },
      { [s3]: reply(200, { body: zipFor(YESTERDAY) }) },
    );
    const got = await fetchSamExclusions({ fetchImpl: sam.fetchImpl, now: () => NOW });
    assert.equal(got.fileName, YESTERDAY.replace(/\.ZIP$/, '.CSV'));
    assert.equal(got.parsed.rows, 2);
    assert.equal(sam.calls.length, 3);
    assert.equal(sam.calls[0].url, PUBLIC + TODAY + '?privacy=Public');
    assert.equal(sam.calls[2].url, s3);
    assert.equal(got.sourceUrl, PUBLIC + YESTERDAY + '?privacy=Public');
    for (const c of sam.calls) assert.doesNotMatch(c.url, /api_key/);

    const days = [0, 1, 2, 3, 4].map((b) => samExtractFileName(NOW - b * 86_400_000));
    const allMissing = scriptedSam(Object.fromEntries(days.map((d) => [d, reply(204)])));
    await assert.rejects(fetchSamExclusions({ fetchImpl: allMissing.fetchImpl, now: () => NOW }), { code: 'sam_extract_not_found' });
    assert.equal(allMissing.calls.length, 5, 'today plus four days back, then fail closed');
  });

  it('does not treat HTTP 204 from the storage host as a missing daily file', async () => {
    const s3 = S3_BASE + TODAY + '?X-Amz-Signature=abc';
    const sam = scriptedSam({ [TODAY]: reply(303, { location: s3 }), [YESTERDAY]: reply(200, { body: zipFor(YESTERDAY) }) }, { [s3]: reply(204) });
    await assert.rejects(fetchSamExclusions({ fetchImpl: sam.fetchImpl, now: () => NOW }), { code: 'sam_http_error', httpStatus: 204 });
    assert.equal(sam.calls.length, 2, 'no lookback after a storage-host 204');
  });

  it('HTTP 429 from the public download fails closed without lookback', async () => {
    const sam = scriptedSam({ [TODAY]: reply(429), [YESTERDAY]: reply(200, { body: zipFor(YESTERDAY) }) });
    await assert.rejects(fetchSamExclusions({ fetchImpl: sam.fetchImpl, now: () => NOW }), { code: 'sam_http_error', httpStatus: 429 });
    assert.equal(sam.calls.length, 1);
  });

  it('follows the HTTP 303 only to the official storage folder', async () => {
    const s3 = S3_BASE + TODAY + '?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc';
    const ok = scriptedSam({ [TODAY]: reply(303, { location: s3 }) }, { [s3]: reply(200, { body: zipFor(TODAY) }) });
    const got = await fetchSamExclusions({ fetchImpl: ok.fetchImpl, now: () => NOW });
    assert.equal(got.parsed.rows, 2);
    assert.equal(got.sha256, createHash('sha256').update(zipFor(TODAY)).digest('hex'));
    for (const location of [
      'https://s3.amazonaws.com/falextracts/Exclusions/Public%20V2/' + TODAY,
      'https://sam.gov/api/prod/fileextractservices/v1/api/listfiles?domain=Exclusions',
      'https://evil.example.com/Exclusions/Public%20V2/' + TODAY,
    ]) {
      const bad = scriptedSam({ [TODAY]: reply(303, { location }) });
      await assert.rejects(fetchSamExclusions({ fetchImpl: bad.fetchImpl, now: () => NOW }), { code: 'sam_redirect_not_allowed' }, location);
      assert.equal(bad.calls.length, 1, location);
    }
  });

  it('works without SAM_GOV_API_KEY and ignores a configured key', async () => {
    const saved = process.env.SAM_GOV_API_KEY;
    delete process.env.SAM_GOV_API_KEY;
    try {
      const { fetchImpl, calls } = fakeSam();
      const got = await fetchSamExclusions({ fetchImpl, now: () => NOW });
      assert.equal(got.parsed.rows, 2);
      assert.equal(calls.length, 1);
    } finally {
      if (saved !== undefined) process.env.SAM_GOV_API_KEY = saved;
    }
  });
});
