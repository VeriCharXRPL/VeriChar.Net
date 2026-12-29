'use strict';

/**
 * Mainnet hardening: API security headers, rate limiting, JSON depth cap, OFAC SDN
 * dataset sync, escrow-expiry watchdog, oracle-liveness / signer-list drift monitor,
 * alert payload, and Mainnet readiness invariants. Live XRPL Testnet checks run only
 * when RUN_LIVE_TESTNET=1:
 *   RUN_LIVE_TESTNET=1 XRPL_WS_URL=wss://testnet.xrpl-labs.com node --test tests/mainnetHardening_test.js
 */

const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const xrpl = require('xrpl');

const { createApiServer } = require('../src/api');
const { resolveRequirePostQuantum } = require('../src/config');
const {
  SECURITY_HEADERS, MAX_JSON_DEPTH, createRateLimiter, createSlidingWindow, jsonNestingDepth,
  assertJsonDepth, JsonDepthError, clientIp, rateLimitHeaders,
} = require('../src/securityHeaders');
const {
  OfacSyncError, parseOfacSdnXrpAddresses, fetchOfacSdnXrpDataset, syncOfacLegacyDatasets,
  resolveSyncBaseUrl, OFAC_EXPORTS_BASE_URL,
} = require('../src/ofacDatasetSync');
const {
  RIPPLE_EPOCH_UNIX, LSF_DISABLE_MASTER, evaluateEscrowExpiries, evaluateOracleAccountHealth,
  buildAlertPayload, fetchOracleAccountState, fetchOwnedEscrows,
} = require('../src/monitoring');
const { MAINNET_GATES, evaluateMainnetReadiness } = require('../src/mainnetReadiness');
const { CLOSED } = require('../src/compliance');
const cron = require('../src/runScreeningCron');
const watch = require('../src/runMonitoringWatch');

const LIVE = process.env.RUN_LIVE_TESTNET === '1';
const ROOT = path.join(__dirname, '..', '..');
const SANCTIONED_XRP = 'rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66'; // published on OFAC's SDN list (entity 33854)
const TOKEN = 'hardening-test-token-0123456789abcdefghij';
const tokenRecords = [{
  tenantId: 'tenant-hardening',
  scopes: ['tenant:read', 'ledger:read'],
  keyHash: createHash('sha256').update(TOKEN).digest('hex'),
}];
const SIGNER_A = xrpl.Wallet.generate('ed25519').address;
const SIGNER_B = xrpl.Wallet.generate('ed25519').address;
const SIGNER_C = xrpl.Wallet.generate('ed25519').address;
const RELEASE = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';

function startServer(opts = {}) {
  const server = createApiServer({
    tokenRecords,
    openTestnetClient: async () => { throw new Error('no ledger in unit tests'); },
    applicationStore: { listPublicCharities: async () => [], ping: async () => true },
    xrplProbe: async () => ({ status: 'ok', validated_ledger: 1, server_state: 'full' }),
    monitoringEnv: {},
    railsEnv: {},
    rateLimiter: null,
    ...opts,
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
    resolve({ server, baseUrl: `http://127.0.0.1:${server.address().port}` });
  }));
}

function assertSecurityHeaders(response, label) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    assert.equal(response.headers.get(name), value, `${label}: ${name}`);
  }
  assert.equal(response.headers.get('cache-control'), 'no-store', `${label}: cache-control`);
}

const nested = (depth) => `${'['.repeat(depth)}${']'.repeat(depth)}`;

// ---------------------------------------------------------------------------------------
describe('API security headers on every response', () => {
  let server;
  let baseUrl;
  before(async () => ({ server, baseUrl } = await startServer()));
  after(() => new Promise((resolve) => server.close(resolve)));

  it('exact production values', () => {
    assert.equal(SECURITY_HEADERS['strict-transport-security'], 'max-age=31536000; includeSubDomains');
    assert.equal(SECURITY_HEADERS['x-content-type-options'], 'nosniff');
    assert.equal(SECURITY_HEADERS['x-frame-options'], 'DENY');
    assert.equal(SECURITY_HEADERS['referrer-policy'], 'no-referrer');
    assert.equal(SECURITY_HEADERS['permissions-policy'], 'geolocation=(), microphone=(), camera=(), payment=()');
    assert.equal(SECURITY_HEADERS['content-security-policy'], "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    assert.equal(SECURITY_HEADERS['cross-origin-opener-policy'], 'same-origin');
  });

  it('success, 404, 405, 401, 403, 400, and 204 preflight responses all carry them', async () => {
    const cases = [
      ['GET', '/healthz', 200],
      ['GET', '/v1/mainnet/readiness', 200],
      ['GET', '/v1/donation-rails', 200],
      ['GET', '/v1/monitoring/status', 503],
      ['POST', '/v1/mainnet/readiness', 405],
      ['GET', '/v1/tenant', 401],
      ['POST', '/v1/donations', 403],
      ['POST', '/v1/networks/mainnet/xaman/escrow-payload', 404],
      ['OPTIONS', '/v1/donations', 204],
    ];
    for (const [method, route, status] of cases) {
      const response = await fetch(`${baseUrl}${route}`, { method, headers: { 'content-type': 'application/json' }, body: method === 'POST' ? '{}' : undefined });
      assert.equal(response.status, status, `${method} ${route}`);
      assertSecurityHeaders(response, `${method} ${route}`);
      await response.arrayBuffer();
    }
    const bad = await fetch(`${baseUrl}/v1/wallet-proof/challenge`, { method: 'POST', body: '{not json' });
    assert.equal(bad.status, 400);
    assertSecurityHeaders(bad, 'invalid json');
  });

  it('unexpected handler errors answer a generic 500 with headers and no stack', async () => {
    const { server: s, baseUrl: b } = await startServer({
      applicationStore: { listPublicCharities: async () => { throw new Error('x'); }, ping: async () => true },
      xrplProbe: () => { throw new Error('boom: secret internals'); },
    });
    try {
      const response = await fetch(`${b}/v1/monitoring/status`);
      assert.equal(response.status, 500);
      assertSecurityHeaders(response, '500');
      const text = await response.text();
      assert.deepEqual(JSON.parse(text), { error: 'internal_error' });
      assert.ok(!text.includes('secret internals'));
    } finally {
      await new Promise((resolve) => s.close(resolve));
    }
  });
});

// ---------------------------------------------------------------------------------------
describe('JSON request depth cap', () => {
  let server;
  let baseUrl;
  before(async () => ({ server, baseUrl } = await startServer()));
  after(() => new Promise((resolve) => server.close(resolve)));

  it('jsonNestingDepth ignores brackets inside strings and escapes', () => {
    assert.equal(jsonNestingDepth('{}'), 1);
    assert.equal(jsonNestingDepth('"[[[["'), 0);
    assert.equal(jsonNestingDepth('{"a":"\\"[[[","b":[{"c":[]}]}'), 4);
    assert.equal(jsonNestingDepth(nested(13)), 13);
    assert.equal(MAX_JSON_DEPTH, 12);
    assert.throws(() => assertJsonDepth(nested(13)), JsonDepthError);
    assert.equal(assertJsonDepth(nested(12)), 12);
  });

  it('a body nested deeper than 12 returns 400 invalid_json_depth on every POST route', async () => {
    const deep = `{"a":${nested(12)}}`; // depth 13
    for (const route of ['/v1/wallet-proof/challenge', '/v1/networks/testnet/xaman/escrow-payload', '/v1/wallet-proof/verify', '/v1/applications', '/v1/networks/testnet/vendor-verification/verify']) {
      const response = await fetch(`${baseUrl}${route}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: deep });
      assert.equal(response.status, 400, route);
      assert.deepEqual(await response.json(), { error: 'invalid_json_depth' }, route);
      assertSecurityHeaders(response, route);
    }
  });

  it('depth 12 is parsed normally (route-level validation decides)', async () => {
    const ok = `{"a":${nested(11)}}`; // depth 12
    const response = await fetch(`${baseUrl}/v1/wallet-proof/challenge`, { method: 'POST', body: ok });
    assert.equal(response.status, 400);
    assert.notEqual((await response.json()).error, 'invalid_json_depth');
  });

  it('the 16 KiB size limit still applies', async () => {
    const response = await fetch(`${baseUrl}/v1/wallet-proof/challenge`, { method: 'POST', body: JSON.stringify({ a: 'x'.repeat(17 * 1024) }) });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'invalid_json_or_body_too_large');
  });
});

// ---------------------------------------------------------------------------------------
describe('sliding-window rate limiter', () => {
  it('allows within the window, refuses over it, and resets after the window', () => {
    let t = 1_000_000;
    const w = createSlidingWindow({ windowMs: 60_000, now: () => t });
    for (let i = 0; i < 3; i += 1) assert.equal(w.hit('ip', 3).allowed, true);
    const refused = w.hit('ip', 3);
    assert.equal(refused.allowed, false);
    assert.equal(refused.remaining, 0);
    assert.equal(refused.resetMs, 60_000);
    t += 30_000;
    assert.equal(w.hit('ip', 3).allowed, false);
    assert.equal(w.hit('other-ip', 3).allowed, true, 'keys are independent');
    t += 30_001;
    assert.equal(w.hit('ip', 3).allowed, true, 'window slid past the oldest hits');
  });

  it('bounds memory with maxKeys', () => {
    const w = createSlidingWindow({ windowMs: 1000, now: () => 0, maxKeys: 5 });
    for (let i = 0; i < 50; i += 1) w.hit(`k${i}`, 1);
    assert.ok(w.size() <= 5);
  });

  it('is disableable with RATE_LIMIT_DISABLED=true and configurable by env', () => {
    assert.equal(createRateLimiter({ env: { RATE_LIMIT_DISABLED: 'true' } }), null);
    const l = createRateLimiter({ env: { RATE_LIMIT_GENERAL_PER_WINDOW: '7', RATE_LIMIT_POST_PER_WINDOW: '3', RATE_LIMIT_WINDOW_MS: '5000' } });
    assert.equal(l.generalLimit, 7);
    assert.equal(l.postLimit, 3);
    assert.equal(l.windowMs, 5000);
    const d = createRateLimiter({ env: {} });
    assert.equal(d.generalLimit, 120);
    assert.equal(d.postLimit, 20);
  });

  it('keys on CF-Connecting-IP and never trusts the leftmost X-Forwarded-For', () => {
    const req = (headers) => ({ headers, socket: { remoteAddress: '10.0.0.9' } });
    assert.equal(clientIp(req({ 'cf-connecting-ip': '203.0.113.5', 'x-forwarded-for': '1.2.3.4' })), '203.0.113.5');
    assert.equal(clientIp(req({ 'x-forwarded-for': '1.2.3.4, 10.0.0.1' })), '10.0.0.9');
    assert.equal(clientIp(req({ 'cf-connecting-ip': '1.1.1.1, 2.2.2.2' })), '10.0.0.9');
    assert.deepEqual(rateLimitHeaders({ allowed: false, limit: 5, remaining: 0, resetMs: 1500 }),
      { 'x-ratelimit-limit': '5', 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '2', 'retry-after': '2' });
  });

  it('HTTP: X-RateLimit-* headers, 429 rate_limited with Retry-After, stricter POST budget, reset after the window', async () => {
    let t = 5_000_000;
    const rateLimiter = createRateLimiter({ env: {}, now: () => t, windowMs: 60_000, generalLimit: 5, postLimit: 2 });
    const { server, baseUrl } = await startServer({ rateLimiter });
    const get = (ip = '198.51.100.1') => fetch(`${baseUrl}/v1/mainnet/readiness`, { headers: { 'cf-connecting-ip': ip } });
    const post = (ip = '198.51.100.2') => fetch(`${baseUrl}/v1/wallet-proof/challenge`, { method: 'POST', headers: { 'cf-connecting-ip': ip }, body: '{}' });
    try {
      const first = await get();
      assert.equal(first.status, 200);
      assert.equal(first.headers.get('x-ratelimit-limit'), '5');
      assert.equal(first.headers.get('x-ratelimit-remaining'), '4');
      for (let i = 0; i < 4; i += 1) assert.equal((await get()).status, 200);
      const limited = await get();
      assert.equal(limited.status, 429);
      assert.deepEqual(await limited.json(), { error: 'rate_limited' });
      assert.equal(limited.headers.get('retry-after'), '60');
      assert.equal(limited.headers.get('x-ratelimit-remaining'), '0');
      assertSecurityHeaders(limited, '429');
      assert.equal((await get('198.51.100.99')).status, 200, 'another client is unaffected');

      assert.equal((await post()).status, 400);
      assert.equal((await post()).status, 400);
      const postLimited = await post();
      assert.equal(postLimited.status, 429);
      assert.equal(postLimited.headers.get('x-ratelimit-limit'), '2');

      assert.equal((await fetch(`${baseUrl}/healthz`, { headers: { 'cf-connecting-ip': '198.51.100.1' } })).status, 200, '/healthz is exempt');

      t += 60_001;
      assert.equal((await get()).status, 200, 'resets after the window');
      assert.equal((await post()).status, 400, 'POST budget resets too');
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

// ---------------------------------------------------------------------------------------
const ADVANCED_XML = `<?xml version="1.0" standalone="yes"?>
<Sanctions xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" Version="3" xmlns="https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/ADVANCED_XML">
  <DateOfIssue><Year>2026</Year><Month>11</Month><Day>28</Day></DateOfIssue>
  <ReferenceValueSets>
    <FeatureTypeValues>
      <FeatureType ID="344" FeatureTypeGroupID="1">Digital Currency Address - XBT</FeatureType>
      <FeatureType ID="907" FeatureTypeGroupID="1">Digital Currency Address - XRP</FeatureType>
    </FeatureTypeValues>
  </ReferenceValueSets>
  <DistinctParties>
    <DistinctParty FixedRef="33854" DeltaAction="">
      <Comment />
      <Profile ID="33854" PartySubTypeID="3">
        <Feature ID="44745" FeatureTypeID="344">
          <FeatureVersion ID="42464" ReliabilityID="1"><Comment /><VersionDetail DetailTypeID="1432">1JREAZ4ftXkhpiBNFTd8CbwbvvbJc4VE4q</VersionDetail></FeatureVersion>
        </Feature>
        <Feature ID="44746" FeatureTypeID="907">
          <FeatureVersion ID="42465" ReliabilityID="1"><Comment /><VersionDetail DetailTypeID="1432">${SANCTIONED_XRP}</VersionDetail></FeatureVersion>
          <IdentityReference IdentityID="25478" IdentityFeatureLinkTypeID="1" />
        </Feature>
      </Profile>
    </DistinctParty>
    <DistinctParty FixedRef="40001" DeltaAction="">
      <Profile ID="40001" PartySubTypeID="4">
        <Feature ID="50001" FeatureTypeID="907">
          <FeatureVersion ID="50002" ReliabilityID="1"><VersionDetail DetailTypeID="1432">${RELEASE}</VersionDetail></FeatureVersion>
        </Feature>
        <Feature ID="50003" FeatureTypeID="907">
          <FeatureVersion ID="50004" ReliabilityID="1"><VersionDetail DetailTypeID="1432">rNOTAVALIDADDRESSxxxxxxxxxxxx</VersionDetail></FeatureVersion>
        </Feature>
      </Profile>
    </DistinctParty>
  </DistinctParties>
</Sanctions>
`;

const CLASSIC_XML = `<?xml version="1.0" standalone="yes"?>
<sdnList xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/XML">
  <publshInformation><Publish_Date>11/28/2026</Publish_Date><Record_Count>2</Record_Count></publshInformation>
  <sdnEntry>
    <uid>33854</uid><lastName>CHATEX</lastName><sdnType>Entity</sdnType>
    <idList>
      <id><uid>1</uid><idType>Digital Currency Address - USDT</idType><idNumber>3LtcaPbCj87CwJHnRX3vh7c2y9RZQqeSy8</idNumber></id>
      <id><uid>2</uid><idType>Digital Currency Address - XRP</idType><idNumber>${SANCTIONED_XRP}</idNumber></id>
    </idList>
  </sdnEntry>
  <sdnEntry><uid>36216</uid><lastName>EXAMPLE TRADING LLC</lastName><sdnType>Entity</sdnType></sdnEntry>
</sdnList>
`;

const SDN_CSV = [
  '36216,"EXAMPLE TRADING LLC","-0- ","RUSSIA-EO14024",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Website www.example.test."',
  '33854,"CHATEX","-0- ","CYBER2",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Website chatex.com; Digital Currency Address - XBT 1JREAZ4ftXkhpiBNFTd8CbwbvvbJc4VE4q; alt. Digital Currency Address - XBT 1Cv..."',
  '\u001a',
].join('\r\n');
const SDN_COMMENTS_CSV = [
  `33854,"6909934d8a0e4a; Organization Established Date 2018; Digital Currency Address - USDT 3LtcaPbCj87CwJHnRX3vh7c2y9RZQqeSy8; Digital Currency Address - XRP ${SANCTIONED_XRP}."`,
  `40001,"Multi-line remark ${RELEASE}`,
  'continues here."',
].join('\r\n');
const ALT_CSV = '33854,1,"a.k.a.","CHATEX LTD",-0- \r\n';

function fakeResponse({ status = 200, body = '', url } = {}) {
  return { status, url, arrayBuffer: async () => new TextEncoder().encode(body).buffer };
}

describe('OFAC SDN digital-currency dataset sync', () => {
  it('parses SDN advanced XML: labeled XRP features with their SDN entity number', () => {
    const r = parseOfacSdnXrpAddresses(ADVANCED_XML);
    assert.equal(r.format, 'sdn_advanced_xml');
    assert.equal(r.entryCount, 2);
    assert.deepEqual(r.addresses, [
      { address: RELEASE, entityNumbers: ['40001'], labeled: true },
      { address: SANCTIONED_XRP, entityNumbers: ['33854'], labeled: true },
    ].sort((a, b) => (a.address < b.address ? -1 : 1)));
    assert.equal(r.sha256, createHash('sha256').update(ADVANCED_XML).digest('hex'));
    assert.equal(r.bytes, Buffer.byteLength(ADVANCED_XML));
  });

  it('parses classic SDN XML (idType Digital Currency Address - XRP)', () => {
    const r = parseOfacSdnXrpAddresses(Buffer.from(CLASSIC_XML));
    assert.equal(r.format, 'sdn_xml');
    assert.deepEqual(r.addresses, [{ address: SANCTIONED_XRP, entityNumbers: ['33854'], labeled: true }]);
  });

  it('parses legacy CSV remarks, multi-line quoted fields, and unlabeled checksum-valid r-addresses', () => {
    const comments = parseOfacSdnXrpAddresses(SDN_COMMENTS_CSV);
    assert.equal(comments.format, 'ofac_legacy_csv');
    assert.deepEqual(comments.addresses.find((a) => a.address === SANCTIONED_XRP), { address: SANCTIONED_XRP, entityNumbers: ['33854'], labeled: true });
    assert.deepEqual(comments.addresses.find((a) => a.address === RELEASE), { address: RELEASE, entityNumbers: ['40001'], labeled: false });
    assert.equal(comments.labeledCount, 1);
    assert.equal(parseOfacSdnXrpAddresses(SDN_CSV).entryCount, 0, 'BTC addresses are not XRP');
  });

  it('fails closed on empty or malformed datasets', () => {
    for (const bad of ['', '   \n', '<html><body>Service Unavailable</body></html>', 'not,a,dataset', '{"json":true}', '12,"unterminated']) {
      assert.throws(() => parseOfacSdnXrpAddresses(bad), (e) => e instanceof OfacSyncError && /ofac_dataset_(empty|malformed)/.test(e.code), JSON.stringify(bad));
    }
    assert.throws(() => parseOfacSdnXrpAddresses(42), OfacSyncError);
  });

  it('fetch records source URL, fetch time, SHA-256, entry count', async () => {
    const calls = [];
    const r = await fetchOfacSdnXrpDataset({
      fetchImpl: async (url, init) => { calls.push({ url, init }); return fakeResponse({ body: ADVANCED_XML, url }); },
      now: () => Date.UTC(2026, 10, 30, 12),
    });
    assert.equal(calls[0].url, `${OFAC_EXPORTS_BASE_URL}SDN_ADVANCED.XML`);
    assert.equal(calls[0].init.method, 'GET');
    assert.equal(r.sourceUrl, `${OFAC_EXPORTS_BASE_URL}SDN_ADVANCED.XML`);
    assert.equal(r.fetchedAt, '2026-11-30T12:00:00.000Z');
    assert.equal(r.sha256, createHash('sha256').update(ADVANCED_XML).digest('hex'));
    assert.equal(r.entryCount, 2);
  });

  it('fetch fails closed on HTTP non-200, empty body, malformed body, network error, and non-Treasury URLs or redirects', async () => {
    const cases = [
      [{ fetchImpl: async () => fakeResponse({ status: 503, body: ADVANCED_XML }) }, 'ofac_http_error'],
      [{ fetchImpl: async () => fakeResponse({ status: 304 }) }, 'ofac_http_error'],
      [{ fetchImpl: async () => fakeResponse({ body: '' }) }, 'ofac_dataset_empty'],
      [{ fetchImpl: async () => fakeResponse({ body: '<html>maintenance</html>' }) }, 'ofac_dataset_malformed'],
      [{ fetchImpl: async () => { throw new TypeError('fetch failed'); } }, 'ofac_fetch_failed'],
      [{ fetchImpl: async () => fakeResponse({ body: ADVANCED_XML }), url: 'http://sanctionslistservice.ofac.treas.gov/x' }, 'ofac_url_not_allowed'],
      [{ fetchImpl: async () => fakeResponse({ body: ADVANCED_XML }), url: 'https://ofac.treas.gov.evil.example/SDN.CSV' }, 'ofac_url_not_allowed'],
      [{ fetchImpl: async () => fakeResponse({ body: ADVANCED_XML, url: 'https://mirror.example/SDN_ADVANCED.XML' }) }, 'ofac_url_not_allowed'],
    ];
    for (const [opts, code] of cases) {
      await assert.rejects(fetchOfacSdnXrpDataset(opts), (e) => e instanceof OfacSyncError && e.code === code, code);
    }
    // Treasury's presigned published-exports bucket is allowed as a redirect target only.
    const s3 = 'https://wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com/Published/x/SDN_ADVANCED.XML?X-Amz-Expires=3600';
    const viaS3 = await fetchOfacSdnXrpDataset({ fetchImpl: async () => fakeResponse({ body: ADVANCED_XML, url: s3 }) });
    assert.equal(viaS3.sourceUrl, `${OFAC_EXPORTS_BASE_URL}SDN_ADVANCED.XML`, 'presigned URL is not recorded');
    await assert.rejects(fetchOfacSdnXrpDataset({ fetchImpl: async () => fakeResponse({ body: ADVANCED_XML }), url: s3 }), (e) => e.code === 'ofac_url_not_allowed');
    await assert.rejects(fetchOfacSdnXrpDataset({ fetchImpl: async () => fakeResponse({ body: ADVANCED_XML, url: 'https://evil.s3.us-gov-west-1.amazonaws.com/SDN.CSV' }) }), (e) => e.code === 'ofac_url_not_allowed');
    assert.throws(() => resolveSyncBaseUrl('https://localhost/'), OfacSyncError);
    assert.equal(resolveSyncBaseUrl(''), OFAC_EXPORTS_BASE_URL);
  });

  it('syncOfacLegacyDatasets fetches SDN.CSV, ALT.CSV, SDN_COMMENTS.CSV and aggregates XRP addresses', async () => {
    const bodies = { 'SDN.CSV': SDN_CSV, 'ALT.CSV': ALT_CSV, 'SDN_COMMENTS.CSV': SDN_COMMENTS_CSV };
    const { datasets, sync } = await syncOfacLegacyDatasets({
      fetchImpl: async (url) => fakeResponse({ body: bodies[url.split('/').pop()], url }),
      now: () => 0,
    });
    assert.deepEqual(Object.keys(datasets).sort(), ['ofacAlt', 'ofacSdn', 'ofacSdnComments']);
    assert.ok(Buffer.isBuffer(datasets.ofacSdn));
    assert.deepEqual(sync.xrpAddresses, [SANCTIONED_XRP]);
    assert.equal(sync.files.ofacSdnComments.sourceUrl, `${OFAC_EXPORTS_BASE_URL}SDN_COMMENTS.CSV`);
    assert.equal(sync.reportOnly, true);
    await assert.rejects(syncOfacLegacyDatasets({
      fetchImpl: async (url) => (url.endsWith('ALT.CSV') ? fakeResponse({ status: 500 }) : fakeResponse({ body: bodies[url.split('/').pop()], url })),
    }), (e) => e.code === 'ofac_http_error');
  });

  it('runScreeningCron --sync-ofac feeds downloaded OFAC files into screening (report-only) and fails closed on a bad download', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ofac-sync-'));
    const manifestPath = path.join(dir, 'manifest.json');
    fs.writeFileSync(manifestPath, JSON.stringify({ issuer: RELEASE, datasets: {}, charities: [], vendors: [], donorWallets: [{ id: 'd1', address: SANCTIONED_XRP }] }));
    const bodies = { 'SDN.CSV': SDN_CSV, 'ALT.CSV': ALT_CSV, 'SDN_COMMENTS.CSV': SDN_COMMENTS_CSV };
    const fetched = [];
    const lines = [];
    const ok = await cron.main(['--manifest', manifestPath, '--sync-ofac'], {
      env: { RENDER_GIT_COMMIT: 'a'.repeat(40) },
      now: () => Date.UTC(2026, 10, 30),
      log: (l) => lines.push(l),
      fetchImpl: async (url) => { fetched.push(url); return fakeResponse({ body: bodies[url.split('/').pop()], url }); },
    });
    assert.deepEqual(fetched.map((u) => u.split('/').pop()), ['SDN.CSV', 'ALT.CSV', 'SDN_COMMENTS.CSV']);
    assert.ok(ok.report, 'report produced');
    assert.ok(!ok.report.datasetProblems.some((p) => /ofac/i.test(p)), JSON.stringify(ok.report.datasetProblems));
    assert.equal(ok.report.ofacSync.xrpAddressCount, 1);
    assert.equal(JSON.parse(lines[0]).ofacSync.xrpAddressCount, 1);
    assert.notEqual(ok.code, 0, 'other datasets are missing, so the run still fails closed');

    const failed = await cron.main(['--manifest', manifestPath], {
      env: { RENDER_GIT_COMMIT: 'a'.repeat(40), OFAC_SDN_SYNC_URL: OFAC_EXPORTS_BASE_URL },
      log: () => {},
      fetchImpl: async () => fakeResponse({ status: 502 }),
    });
    assert.equal(failed.code, 1);
    assert.match(failed.error, /HTTP 502/);
    assert.deepEqual(cron.parseArgs(['--manifest', 'm', '--sync-ofac']), { readLedger: false, syncOfac: true, manifest: 'm' });
  });
});

// ---------------------------------------------------------------------------------------
describe('escrow-expiry watchdog', () => {
  const now = 1_800_000_000; // Unix seconds
  const ripple = (unix) => unix - RIPPLE_EPOCH_UNIX;

  it('classifies ok / warning / critical / expired_ready_for_cancel / invalid', () => {
    const r = evaluateEscrowExpiries([
      { index: 'A'.repeat(64), Account: RELEASE, CancelAfter: ripple(now + 3 * 86400) },
      { escrowId: 'B'.repeat(64), owner: RELEASE, offerSequence: 7, cancelAfter: ripple(now + 7200) },
      { index: 'C'.repeat(64), Account: RELEASE, CancelAfter: ripple(now + 600) },
      { index: 'D'.repeat(64), Account: RELEASE, cancelAfterUnix: now - 1 },
      { index: 'E'.repeat(64), Account: RELEASE },
    ], { nowUnixSeconds: now });
    assert.deepEqual(r.escrows.map((e) => e.status), ['ok', 'warning', 'critical', 'expired_ready_for_cancel', 'invalid']);
    assert.deepEqual(r.counts, { total: 5, ok: 1, warning: 1, critical: 1, expired_ready_for_cancel: 1, invalid: 1 });
    assert.equal(r.severity, 'critical');
    assert.equal(r.escrows[1].seconds_remaining, 7200);
    assert.equal(r.escrows[3].action, 'submit_permissionless_escrow_cancel');
    assert.equal(r.escrows[0].cancel_after_iso, new Date((now + 3 * 86400) * 1000).toISOString());
  });

  it('boundaries: exactly at thresholds, exactly at CancelAfter (not yet cancellable)', () => {
    const r = evaluateEscrowExpiries([
      { cancelAfterUnix: now + 86400 }, { cancelAfterUnix: now + 86401 }, { cancelAfterUnix: now + 3600 }, { cancelAfterUnix: now },
    ], { nowUnixSeconds: now });
    assert.deepEqual(r.escrows.map((e) => e.status), ['warning', 'ok', 'critical', 'critical']);
  });

  it('all ok -> ok; empty -> ok; non-array or bad thresholds fail closed', () => {
    assert.equal(evaluateEscrowExpiries([{ cancelAfterUnix: now + 999999 }], { nowUnixSeconds: now }).severity, 'ok');
    assert.equal(evaluateEscrowExpiries([], { nowUnixSeconds: now }).severity, 'ok');
    assert.equal(evaluateEscrowExpiries(null, { nowUnixSeconds: now }).severity, 'critical');
    assert.throws(() => evaluateEscrowExpiries([], { nowUnixSeconds: now, warnWithinSeconds: 10, criticalWithinSeconds: 20 }));
    assert.throws(() => evaluateEscrowExpiries([], { nowUnixSeconds: 5 }));
  });
});

// ---------------------------------------------------------------------------------------
describe('oracle liveness and signer-list drift', () => {
  const signerList = (quorum, entries) => [{
    LedgerEntryType: 'SignerList',
    SignerQuorum: quorum,
    SignerEntries: entries.map(([Account, SignerWeight]) => ({ SignerEntry: { Account, SignerWeight } })),
  }];
  const healthyInfo = { account_data: { Account: RELEASE, Flags: LSF_DISABLE_MASTER } };
  const expected = { expectedSigners: [SIGNER_A, SIGNER_B], expectedQuorum: 2 };
  const codes = (r) => r.alerts.map((a) => a.code).sort();

  it('healthy: 2-of-2, master disabled, exact signer set', () => {
    const r = evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1]]), ...expected });
    assert.equal(r.severity, 'ok');
    assert.equal(r.healthy, true);
    assert.equal(r.master_key_disabled, true);
    assert.equal(r.signer_quorum, 2);
    assert.deepEqual(r.alerts, []);
  });

  it('master key still enabled -> critical', () => {
    const r = evaluateOracleAccountHealth({ accountInfo: { account_data: { Account: RELEASE, Flags: 0 } }, signerLists: signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1]]), ...expected });
    assert.equal(r.severity, 'critical');
    assert.deepEqual(codes(r), ['master_key_enabled']);
  });

  it('missing signer, unexpected signer, and both -> critical', () => {
    const swapped = evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: signerList(2, [[SIGNER_A, 1], [SIGNER_C, 1]]), ...expected });
    assert.deepEqual(codes(swapped), ['signer_missing', 'unexpected_signer']);
    assert.deepEqual(swapped.alerts.find((a) => a.code === 'unexpected_signer').detail.accounts, [SIGNER_C]);
    const extra = evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1], [SIGNER_C, 1]]), ...expected });
    assert.deepEqual(codes(extra), ['unexpected_signer']);
    const missing = evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: signerList(1, [[SIGNER_A, 1]]), ...expected });
    assert.ok(codes(missing).includes('signer_missing'));
    assert.equal(missing.severity, 'critical');
  });

  it('quorum drift, single signer able to meet quorum, weight drift, regular key, missing/multiple lists -> critical', () => {
    assert.deepEqual(codes(evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: signerList(1, [[SIGNER_A, 1], [SIGNER_B, 1]]), ...expected })),
      ['quorum_drift', 'single_signer_can_meet_quorum']);
    assert.ok(codes(evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: signerList(2, [[SIGNER_A, 2], [SIGNER_B, 1]]), expectedSigners: [{ account: SIGNER_A, weight: 1 }, { account: SIGNER_B, weight: 1 }], expectedQuorum: 2 }))
      .includes('signer_weight_drift'));
    assert.deepEqual(codes(evaluateOracleAccountHealth({ accountInfo: { account_data: { Account: RELEASE, Flags: LSF_DISABLE_MASTER, RegularKey: SIGNER_C } }, signerLists: signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1]]), ...expected })),
      ['regular_key_set']);
    assert.deepEqual(codes(evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: [], ...expected })), ['signer_list_missing']);
    const two = [...signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1]]), ...signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1]])];
    assert.deepEqual(codes(evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: two, ...expected })), ['multiple_signer_lists']);
  });

  it('fails closed on missing account or invalid expectations; reads api_version 2 and legacy shapes', () => {
    assert.deepEqual(codes(evaluateOracleAccountHealth({ accountInfo: null, ...expected })), ['account_unavailable']);
    assert.ok(codes(evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1]]), expectedSigners: [], expectedQuorum: 2 })).includes('expected_config_invalid'));
    assert.ok(codes(evaluateOracleAccountHealth({ accountInfo: healthyInfo, signerLists: signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1]]), expectedSigners: [SIGNER_A, SIGNER_A], expectedQuorum: 2 })).includes('expected_config_invalid'));
    const v2 = evaluateOracleAccountHealth({ accountInfo: { ...healthyInfo, signer_lists: signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1]]) }, ...expected });
    assert.equal(v2.severity, 'ok');
    const legacy = evaluateOracleAccountHealth({ accountInfo: { account_data: { Account: RELEASE, account_flags: {}, signer_lists: signerList(2, [[SIGNER_A, 1], [SIGNER_B, 1]]) }, account_flags: { disableMasterKey: true } }, ...expected });
    assert.equal(legacy.severity, 'ok');
  });
});

// ---------------------------------------------------------------------------------------
describe('alert payload', () => {
  it('aggregates severities, whitelists fields, and carries no secrets', () => {
    const escrowExpiry = evaluateEscrowExpiries([{ index: 'A'.repeat(64), Account: RELEASE, cancelAfterUnix: 1_800_000_100, fulfillment: 'A0228020DEADBEEF' }], { nowUnixSeconds: 1_800_000_000 });
    const oracleHealth = evaluateOracleAccountHealth({ accountInfo: { account_data: { Account: RELEASE, Flags: 0 } }, signerLists: [], expectedSigners: [SIGNER_A, SIGNER_B], expectedQuorum: 2 });
    const payload = buildAlertPayload({
      operational: { body: { status: 'degraded', degraded_by: ['database_unavailable'], config: { database_url: true } } },
      escrowExpiry,
      oracleHealth,
      nowMs: Date.UTC(2026, 10, 30, 12),
      codeHash: '3c815ae2fb1eb4273b3a71f5b810e9f87632d7ea',
    });
    assert.equal(payload.severity, 'critical');
    assert.equal(payload.checked_at, '2026-11-30T12:00:00.000Z');
    assert.equal(payload.code_version, '3c815ae');
    assert.deepEqual(payload.alerts.map((a) => `${a.source}:${a.code}`).sort(), [
      'escrow_expiry:escrow_critical', 'operational:database_unavailable', 'oracle_health:master_key_enabled', 'oracle_health:signer_list_missing',
    ]);
    const text = JSON.stringify(payload);
    for (const banned of ['fulfillment', 'seed', 'secret', 'preimage', 'DEADBEEF', 'database_url']) assert.ok(!text.toLowerCase().includes(banned.toLowerCase()), banned);
  });

  it('ok when nothing is wrong; invalid snapshots fail closed', () => {
    assert.equal(buildAlertPayload({ escrowExpiry: evaluateEscrowExpiries([], {}), oracleHealth: [] }).severity, 'ok');
    assert.equal(buildAlertPayload({ escrowExpiry: 'nope' }).severity, 'critical');
    assert.equal(buildAlertPayload({ oracleHealth: [null] }).severity, 'critical');
  });

  it('runMonitoringWatch exits 0 ok / 3 critical / 1 error and never signs', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'watch-'));
    const cfg = path.join(dir, 'watch.json');
    fs.writeFileSync(cfg, JSON.stringify({ escrowOwners: [RELEASE], oracleAccounts: [{ account: RELEASE, expectedQuorum: 2, expectedSigners: [SIGNER_A, SIGNER_B] }] }));
    const requests = [];
    const fakeClient = (flags) => ({
      isConnected: () => true,
      disconnect: async () => {},
      request: async (req) => {
        requests.push(req.command);
        if (req.command === 'account_objects') return { result: { account_objects: [] } };
        return { result: { account_data: { Account: RELEASE, Flags: flags }, signer_lists: [{ SignerQuorum: 2, SignerEntries: [SIGNER_A, SIGNER_B].map((a) => ({ SignerEntry: { Account: a, SignerWeight: 1 } })) }] } };
      },
    });
    const ok = await watch.main(['--config', cfg], { env: {}, log: () => {}, connect: async () => fakeClient(LSF_DISABLE_MASTER) });
    assert.equal(ok.code, 0);
    const bad = await watch.main(['--config', cfg], { env: {}, log: () => {}, connect: async () => fakeClient(0) });
    assert.equal(bad.code, 3);
    const err = await watch.main([], { env: {}, log: () => {} });
    assert.equal(err.code, 1);
    assert.ok(requests.every((c) => c === 'account_objects' || c === 'account_info'), 'read-only commands only');
  });
});

// ---------------------------------------------------------------------------------------
describe('Mainnet readiness invariants after hardening', () => {
  let server;
  let baseUrl;
  before(async () => ({ server, baseUrl } = await startServer()));
  after(() => new Promise((resolve) => server.close(resolve)));

  it('ready_for_mainnet stays false; Mainnet closed in compliance and config', () => {
    const r = evaluateMainnetReadiness();
    assert.equal(r.ready_for_mainnet, false);
    assert.equal(r.mainnet_enabled, false);
    assert.equal(r.active_network, 'testnet');
    assert.equal(CLOSED.mainnet, false);
    assert.equal(r.guardrails.signing_seed_endpoints, 'none');
    assert.ok(r.blockers.includes('founder_signoff'));
  });

  it('external sign-offs stay pending and cite the new packets; no completion is claimed', () => {
    const byId = Object.fromEntries(MAINNET_GATES.map((g) => [g.id, g]));
    const cites = {
      independent_security_audit: 'SECURITY_AUDIT_SCOPE.md',
      penetration_test: 'SECURITY_AUDIT_SCOPE.md',
      key_ceremony_signer_custody: 'KEY_CEREMONY_PROTOCOL.md',
      privacy_review: 'PRIVACY_DATA_MAP.md',
      sanctions_screening: 'backend/src/ofacDatasetSync.js',
      production_monitoring: 'backend/src/runMonitoringWatch.js',
    };
    for (const [id, file] of Object.entries(cites)) {
      assert.equal(byId[id].status, 'pending_signoff', id);
      assert.ok(byId[id].evidence.includes(file), `${id} cites ${file}`);
      assert.ok(fs.existsSync(repoFile(file)), file);
      assert.ok(!/\b(audit|pentest|penetration test|ceremony|review) (is |was )?(complete|completed|passed)\b/i.test(byId[id].evidence), id);
    }
    for (const id of ['non_custodial_legal_opinion', 'charity_verification_signoff', 'oracle_partner_and_pod_pilot', 'founder_signoff', 'incident_response_runbook']) {
      assert.equal(byId[id].status, 'pending_signoff', id);
    }
    assert.equal(byId.live_intake_database_turnstile.status, 'verified_testnet');
    assert.match(byId.live_intake_database_turnstile.evidence, /0x4AAAAAAGaifTetgq1SppMC/);
  });

  it('packets name the solo founder and claim no completed audit, pentest, ceremony, or counsel review', () => {
    for (const doc of ['SECURITY_AUDIT_SCOPE.md', 'KEY_CEREMONY_PROTOCOL.md', 'PRIVACY_DATA_MAP.md']) {
      const text = fs.readFileSync(repoFile(doc), 'utf8');
      assert.ok(text.includes('Brianne Salato'), doc);
      assert.ok(/\b(not|no [^.]*?has) (yet )?(been )?(started|performed|completed|conducted)/i.test(text.slice(0, 1200)), `${doc} states status honestly up front`);
      assert.ok(!/\bour team\b|\bco-?founders?\b/i.test(text), `${doc}: solo founder`);
    }
  });

  it('all four product doors 403, Mainnet 404, credentials POST 405 (HTTP)', async () => {
    for (const route of ['/v1/donations', '/v1/receipts', '/v1/charities/abc/verify', '/v1/networks/testnet/transactions']) {
      const response = await fetch(`${baseUrl}${route}`, { method: 'POST', body: '{}' });
      assert.equal(response.status, 403, route);
      assert.equal((await response.json()).error, 'compliance_closed', route);
    }
    const mainnet = await fetch(`${baseUrl}/v1/networks/mainnet/accounts/${RELEASE}`, { headers: { authorization: `Bearer ${TOKEN}` } });
    assert.equal(mainnet.status, 404);
    assert.equal((await mainnet.json()).error, 'network_unavailable');
    const mainnetXaman = await fetch(`${baseUrl}/v1/networks/mainnet/xaman/escrow-payload`, { method: 'POST', body: '{}' });
    assert.equal(mainnetXaman.status, 404);
    const credentials = await fetch(`${baseUrl}/v1/networks/testnet/credentials`, { method: 'POST', body: '{}' });
    assert.equal(credentials.status, 405);
  });

  it('index.html keeps the Turnstile site key', () => {
    assert.ok(fs.readFileSync(repoFile('index.html'), 'utf8').includes('0x4AAAAAAGaifTetgq1SppMC'));
  });
});

// ---------------------------------------------------------------------------------------
describe('live XRPL Testnet: oracle liveness, signer-list drift, escrow-expiry watchdog', { skip: !LIVE && 'set RUN_LIVE_TESTNET=1' }, () => {
  const { connectClient } = require('../src/client');
  const { fundTestWallets } = require('./helpers/testnetFaucet');
  const { submitSignerListSet, disableMasterKey, DOUBLE_ORACLE_POLICY } = require('../src/multisig');
  const { createConditionalEscrow } = require('../src/escrow');
  let client;
  let release;
  let donor;
  const oracleA = xrpl.Wallet.generate('ed25519');
  const oracleB = xrpl.Wallet.generate('ed25519');

  before(async () => {
    client = await connectClient();
    [donor, release] = await fundTestWallets(client, 2);
  });
  after(async () => {
    if (client && client.isConnected()) await client.disconnect();
  });

  it('a fresh account (master key on, no signer list) is critical', async () => {
    const state = await fetchOracleAccountState(client, release.address);
    const r = evaluateOracleAccountHealth({ ...state, expectedSigners: [oracleA.address, oracleB.address], expectedQuorum: 2 });
    assert.equal(r.severity, 'critical');
    assert.deepEqual(r.alerts.map((a) => a.code).sort(), ['master_key_enabled', 'signer_list_missing']);
  });

  it('after SignerListSet 2-of-2 + asfDisableMaster: healthy; a drifted expectation is critical', async () => {
    const signers = [oracleA, oracleB].map((w) => ({ account: w.address, weight: DOUBLE_ORACLE_POLICY.signerWeight }));
    await submitSignerListSet(client, release, { account: release.address, signerQuorum: 2, signers });
    await disableMasterKey(client, release, { expectedSignerList: { signerQuorum: 2, signers } });
    const state = await fetchOracleAccountState(client, release.address);
    assert.ok(Number.isSafeInteger(state.validatedLedger));
    const healthy = evaluateOracleAccountHealth({ ...state, expectedSigners: signers, expectedQuorum: 2 });
    assert.equal(healthy.severity, 'ok', JSON.stringify(healthy.alerts));
    assert.equal(healthy.master_key_disabled, true);
    assert.equal(healthy.signer_quorum, 2);

    const intruder = xrpl.Wallet.generate().address;
    const drift = evaluateOracleAccountHealth({ ...state, expectedSigners: [oracleA.address, intruder], expectedQuorum: 3 });
    assert.equal(drift.severity, 'critical');
    assert.deepEqual(drift.alerts.map((a) => a.code).sort(), ['quorum_drift', 'signer_missing', 'unexpected_signer']);
    console.log(`live oracle account ${release.address} healthy at validated ledger ${state.validatedLedger}`);
  });

  it('reads a real escrow and flags it as warning inside the 24h window', async () => {
    const created = await createConditionalEscrow(client, donor, { destination: release.address, amountDrops: '1000000', cancelAfterSeconds: 7200 });
    const escrows = await fetchOwnedEscrows(client, donor.address);
    assert.ok(escrows.length >= 1);
    const r = evaluateEscrowExpiries(escrows, { nowUnixSeconds: Math.floor(Date.now() / 1000) });
    const mine = r.escrows.find((e) => e.cancel_after_unix === created.cancelAfter + RIPPLE_EPOCH_UNIX);
    assert.ok(mine, 'escrow found on ledger');
    assert.equal(mine.status, 'warning');
    const payload = buildAlertPayload({ escrowExpiry: r });
    assert.equal(payload.severity, 'warning');
    assert.ok(!JSON.stringify(payload).includes(created.fulfillment));
  });
});

describe('Mainnet hardening: REQUIRE_POST_QUANTUM fail-closed config', () => {
  it('enforces ML-KEM-768 hybrid release keys on Mainnet and on Testnet', () => {
    assert.equal(resolveRequirePostQuantum({}, 'testnet'), true);
    assert.equal(resolveRequirePostQuantum({ REQUIRE_POST_QUANTUM: 'true' }, 'testnet'), true);
    assert.throws(
      () => resolveRequirePostQuantum({ REQUIRE_POST_QUANTUM: 'false' }, 'testnet'),
      /cannot be disabled on Testnet/
    );
    assert.equal(resolveRequirePostQuantum({ NETWORK: 'mainnet', MAINNET_ENABLED: 'true' }, 'mainnet'), true);
    assert.equal(resolveRequirePostQuantum({ NETWORK: 'mainnet', MAINNET_ENABLED: 'true', REQUIRE_POST_QUANTUM: 'true' }, 'mainnet'), true);
    assert.throws(
      () => resolveRequirePostQuantum({ NETWORK: 'mainnet', MAINNET_ENABLED: 'true', REQUIRE_POST_QUANTUM: 'false' }, 'mainnet'),
      /cannot be disabled on Mainnet/
    );
    assert.throws(
      () => resolveRequirePostQuantum({ REQUIRE_POST_QUANTUM: 'yes' }, 'testnet'),
      /must be "true" or "false"/
    );
  });
});
