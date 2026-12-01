'use strict';

/**
 * Offline unit tests for the single-shot ops cadence runner.
 * Network is fully stubbed; no seeds, no live Treasury or XRPL calls.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  POLICY, DEFAULT_STATUS_URL, EXIT_CODES, parseArgs, assertStatusUrl, main,
} = require('../src/runOpsCadence');
const { OfacSyncError } = require('../src/ofacDatasetSync');
const { LSF_DISABLE_MASTER } = require('../src/monitoring');

const NOW = Date.UTC(2026, 11, 1, 8, 30, 0);
const SANCTIONED_XRP = 'rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66';
const xrpl = require('xrpl');
const RELEASE = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
const SIGNER_A = xrpl.Wallet.generate('ed25519').address;
const SIGNER_B = xrpl.Wallet.generate('ed25519').address;
const ADVANCED_XML = [
  '<?xml version="1.0"?>',
  '<Sanctions>',
  '  <ReferenceValueSets>',
  '    <FeatureTypeValues>',
  '      <FeatureType ID="42">Digital Currency Address - XRP</FeatureType>',
  '    </FeatureTypeValues>',
  '  </ReferenceValueSets>',
  '  <DistinctParties>',
  `    <DistinctParty FixedRef="33854">`,
  '      <Feature FeatureTypeID="42">',
  `        <VersionDetail>${SANCTIONED_XRP}</VersionDetail>`,
  '      </Feature>',
  '    </DistinctParty>',
  '  </DistinctParties>',
  '</Sanctions>',
].join('\n');
const ADVANCED_SHA = createHash('sha256').update(ADVANCED_XML).digest('hex');

function csvBody(name, body) {
  if (name.endsWith('SDN_COMMENTS.CSV')) {
    return `33854,"Digital Currency Address - XRP ${SANCTIONED_XRP};"`;
  }
  return body || '1,Example,Name\n';
}

function ofacFetch(url) {
  const text = String(url);
  if (text.includes('SDN_ADVANCED.XML')) {
    return { ok: true, status: 200, url: text, arrayBuffer: async () => Buffer.from(ADVANCED_XML) };
  }
  for (const file of ['SDN.CSV', 'ALT.CSV', 'SDN_COMMENTS.CSV']) {
    if (text.endsWith(file) || text.includes(`/${file}`)) {
      const raw = csvBody(file);
      return { ok: true, status: 200, url: text, arrayBuffer: async () => Buffer.from(raw) };
    }
  }
  return { ok: false, status: 404, url: text, arrayBuffer: async () => Buffer.from('') };
}

function statusBody(overrides = {}) {
  return {
    policy: 'verichar/monitoring/v1',
    status: 'ok',
    checked_at: '2026-12-01T08:22:11.609Z',
    code_version: '821c0fe',
    degraded_by: [],
    checks: { api: { status: 'ok' }, network: { status: 'ok', active_network: 'testnet' } },
    guardrails: { ready_for_mainnet: false, mainnet_enabled: false },
    warnings: ['mainnet_not_ready: 11 readiness gates pending sign-off'],
    ...overrides,
  };
}

function statusFetch(url, { httpStatus = 200, body = statusBody() } = {}) {
  return {
    status: httpStatus,
    json: async () => body,
    url,
  };
}

function combinedFetch({ ofac = ofacFetch, status = (url) => statusFetch(url) } = {}) {
  return async (url) => {
    const text = String(url);
    if (text.includes('ofac.treas.gov') || text.includes('treasury.gov')) return ofac(text);
    return status(text);
  };
}

function silent() {}

describe('ops cadence argument parsing and URL guardrails', () => {
  it('defaults to OFAC + status, and accepts skip / legacy / config flags', () => {
    assert.deepEqual(parseArgs([]), { syncOfac: true, probeStatus: true, syncOfacLegacy: false });
    assert.equal(parseArgs(['--skip-ofac']).syncOfac, false);
    assert.equal(parseArgs(['--skip-status']).probeStatus, false);
    assert.equal(parseArgs(['--sync-ofac-legacy']).syncOfacLegacy, true);
    assert.equal(parseArgs(['--status-url', DEFAULT_STATUS_URL]).statusUrl, DEFAULT_STATUS_URL);
    assert.equal(parseArgs(['--watch-config', 'watch.json']).watchConfig, 'watch.json');
    assert.equal(parseArgs(['--ofac-url', 'https://ofac.treasury.gov/x']).ofacUrl, 'https://ofac.treasury.gov/x');
    assert.throws(() => parseArgs(['--nope']), /unknown argument/);
    assert.throws(() => parseArgs(['--status-url']), /needs a value/);
  });

  it('allows only the production status URL or localhost, never credentials or other hosts', () => {
    assert.equal(assertStatusUrl(DEFAULT_STATUS_URL), DEFAULT_STATUS_URL);
    assert.match(assertStatusUrl('http://127.0.0.1:9/v1/monitoring/status'), /127\.0\.0\.1/);
    assert.throws(() => assertStatusUrl('https://evil.example/v1/monitoring/status'), /must be https:\/\/api\.verichar\.net/);
    assert.throws(() => assertStatusUrl('http://api.verichar.net/v1/monitoring/status'), /must be https:\/\/api\.verichar\.net/);
    assert.throws(() => assertStatusUrl('https://api.verichar.net/v1/other'), /must be https:\/\/api\.verichar\.net/);
    assert.throws(() => assertStatusUrl('https://user:pass@api.verichar.net/v1/monitoring/status'), /credentials/);
    assert.throws(() => assertStatusUrl('not a url'), /not a valid URL/);
  });
});

describe('ops cadence runner', () => {
  it('exits 0 with a secret-free summary when OFAC and the status probe succeed', async () => {
    const lines = [];
    const result = await main([], {
      env: { RENDER_GIT_COMMIT: '59177caabcdef' },
      now: () => NOW,
      log: (line) => lines.push(line),
      fetchImpl: combinedFetch(),
    });
    assert.equal(result.code, EXIT_CODES.ok);
    assert.equal(result.summary.policy, POLICY);
    assert.equal(result.summary.severity, 'ok');
    assert.equal(result.summary.checked_at, '2026-12-01T08:30:00.000Z');
    assert.equal(result.summary.code_version, '59177ca');
    assert.equal(result.summary.ofac.status, 'ok');
    assert.equal(result.summary.ofac.format, 'sdn_advanced_xml');
    assert.equal(result.summary.ofac.sha256, ADVANCED_SHA);
    assert.equal(result.summary.ofac.entryCount, 1);
    assert.equal(result.summary.ofac.labeledCount, 1);
    assert.deepEqual(result.summary.ofac.labeledAddresses, [{ address: SANCTIONED_XRP, entityNumbers: ['33854'] }]);
    assert.equal(result.summary.ofac_legacy.status, 'skipped');
    assert.equal(result.summary.status_probe.status, 'ok');
    assert.equal(result.summary.status_probe.httpStatus, 200);
    assert.equal(result.summary.status_probe.guardrails.ready_for_mainnet, false);
    assert.equal(result.summary.watch.status, 'skipped');
    assert.equal(result.summary.watch.reason, 'no_watch_config');
    const text = lines.join('\n');
    assert.equal(JSON.parse(text).severity, 'ok');
    for (const banned of ['seed', 'secret', 'privateKey', 'fulfillment', 'preimage', 'DATABASE_URL']) {
      assert.ok(!text.includes(banned), banned);
    }
  });

  it('includes legacy OFAC file provenance when --sync-ofac-legacy is set', async () => {
    const result = await main(['--sync-ofac-legacy', '--skip-status'], {
      env: {},
      now: () => NOW,
      log: silent,
      fetchImpl: combinedFetch(),
    });
    assert.equal(result.code, EXIT_CODES.ok);
    assert.equal(result.summary.ofac.status, 'ok');
    assert.equal(result.summary.ofac_legacy.status, 'ok');
    assert.equal(result.summary.ofac_legacy.xrpAddressCount, 1);
    assert.equal(result.summary.ofac_legacy.files.ofacSdnComments.xrpEntryCount, 1);
    assert.match(result.summary.ofac_legacy.files.ofacSdn.sha256, /^[a-f0-9]{64}$/);
    assert.equal(result.summary.status_probe.status, 'skipped');
  });

  it('exits 2 when the production status probe is degraded', async () => {
    const result = await main(['--skip-ofac'], {
      env: {},
      now: () => NOW,
      log: silent,
      fetchImpl: combinedFetch({
        status: (url) => statusFetch(url, {
          httpStatus: 503,
          body: statusBody({ status: 'degraded', degraded_by: ['database_unavailable'] }),
        }),
      }),
    });
    assert.equal(result.code, EXIT_CODES.warning);
    assert.equal(result.summary.severity, 'warning');
    assert.equal(result.summary.status_probe.status, 'degraded');
    assert.deepEqual(result.summary.status_probe.degraded_by, ['database_unavailable']);
  });

  it('fails closed (exit 1) when the official OFAC fetch fails', async () => {
    const result = await main(['--skip-status'], {
      env: {},
      now: () => NOW,
      log: silent,
      fetchImpl: async () => { throw new OfacSyncError('ofac_fetch_failed', 'OFAC fetch failed: network error'); },
    });
    assert.equal(result.code, EXIT_CODES.error);
    assert.equal(result.summary.severity, 'error');
    assert.equal(result.summary.ofac.status, 'error');
    assert.match(result.summary.ofac.error, /OFAC fetch failed|network error|ofac_fetch_failed/);
  });

  it('fails closed on a disallowed status URL or when the cadence would run nothing', async () => {
    const badUrl = await main(['--skip-ofac', '--status-url', 'https://evil.example/v1/monitoring/status'], {
      env: {}, now: () => NOW, log: silent, fetchImpl: combinedFetch(),
    });
    assert.equal(badUrl.code, EXIT_CODES.error);
    assert.match(badUrl.summary.status_probe.error, /must be https:\/\/api\.verichar\.net/);

    const empty = await main(['--skip-ofac', '--skip-status'], { env: {}, now: () => NOW, log: silent });
    assert.equal(empty.code, EXIT_CODES.error);
    assert.match(empty.summary.error, /cadence runs nothing/);
  });

  it('runs the watchdog, exits 0/3, and stays read-only', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ops-cadence-'));
    const cfg = path.join(dir, 'watch.json');
    fs.writeFileSync(cfg, JSON.stringify({
      escrowOwners: [RELEASE],
      oracleAccounts: [{ account: RELEASE, expectedQuorum: 2, expectedSigners: [SIGNER_A, SIGNER_B] }],
    }));
    const commands = [];
    const fakeClient = (flags) => ({
      isConnected: () => true,
      disconnect: async () => {},
      request: async (req) => {
        commands.push(req.command);
        if (req.command === 'account_objects') return { result: { account_objects: [] } };
        return {
          result: {
            account_data: { Account: RELEASE, Flags: flags },
            signer_lists: [{
              SignerQuorum: 2,
              SignerEntries: [SIGNER_A, SIGNER_B].map((a) => ({ SignerEntry: { Account: a, SignerWeight: 1 } })),
            }],
          },
        };
      },
    });

    const ok = await main(['--skip-ofac', '--skip-status', '--watch-config', cfg], {
      env: {},
      now: () => NOW,
      log: silent,
      connect: async () => fakeClient(LSF_DISABLE_MASTER),
    });
    assert.equal(ok.code, EXIT_CODES.ok);
    assert.equal(ok.summary.watch.status, 'ok');
    assert.equal(ok.summary.watch.severity, 'ok');
    assert.equal(ok.summary.watch.payload.policy, 'verichar/monitoring-alert/v1');

    const bad = await main(['--skip-ofac', '--skip-status', '--watch-config', cfg], {
      env: {},
      now: () => NOW,
      log: silent,
      connect: async () => fakeClient(0),
    });
    assert.equal(bad.code, EXIT_CODES.critical);
    assert.equal(bad.summary.severity, 'critical');
    assert.equal(bad.summary.watch.severity, 'critical');
    assert.ok(commands.every((c) => c === 'account_objects' || c === 'account_info'));
  });

  it('fails closed when the watch config is missing', async () => {
    const result = await main(['--skip-ofac', '--skip-status', '--watch-config', '/tmp/does-not-exist-watch.json'], {
      env: {}, now: () => NOW, log: silent,
    });
    assert.equal(result.code, EXIT_CODES.error);
    assert.equal(result.summary.watch.status, 'error');
  });
});
