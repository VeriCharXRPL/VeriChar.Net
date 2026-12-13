#!/usr/bin/env node
'use strict';

/**
 * VeriChar Mainnet preflight checker. Standalone, read-only, zero-custody, fail-closed.
 *
 *   npm run mainnet:preflight                 # Mainnet cutover readiness (default target)
 *   npm run mainnet:preflight -- --json       # machine-readable
 *   npm run mainnet:preflight -- --target=testnet
 *   npm run mainnet:preflight -- --offline    # no database connection (also: --skip-db)
 *   npm run mainnet:preflight -- --care-vouchers  # ALSO block on the Phase 2 care-voucher Mainnet gates
 *
 * What it does NOT do: it never opens an XRPL connection (Mainnet or Testnet), never signs or
 * submits a transaction, never writes to the database, never prints a secret value (output
 * carries only the variable NAME and a pass / fail / skip verdict), and it never turns
 * Mainnet on. Turning Mainnet on stays a reviewed source change (config.js / compliance.js)
 * after every gate in mainnetReadiness.js is signed off. This script only reports.
 *
 * Exit code: 0 only when every blocking check passes and (for the Mainnet target) every CORE gate
 * (the 24 Goods Mainnet gates) is closed; 1 otherwise; 2 for a usage error. The 10 Phase 2
 * care-voucher counsel gates are always listed and scoped as Care-Voucher Mainnet gates; they block
 * only with --care-vouchers (and then CLOSED.careVouchers must also be opened by a reviewed source
 * edit), so healthcare counsel never blocks ordinary goods gifts. Gates are read dynamically from
 * ../src/mainnetReadiness.js, so any gate added later is picked up with no change here (an
 * unrecognised gate id is a core gate, fail closed).
 * Keys: tracking encryption and blind-index keys are HKDF-SHA-256 subkeys of APPLICATION_DATA_KEY;
 * there are no separate TRACKING_* variables, and this script validates APPLICATION_DATA_KEY only.
 * Mainnet RPC: a dedicated provider endpoint (XRPL_MAINNET_DEDICATED_WSS_URL, validated like
 * config.js) is required for the Mainnet target; the shared public clusters alone do not pass.
 * The Testnet target checks environment alignment only; Mainnet gates are listed, not blocking.
 */

const fs = require('node:fs');
const path = require('node:path');

const { applicationDataKeyProblem, mainnetBootEnvProblems, DATABASE_SSL_OFF_VALUES } = require('../src/compliance');
const { validateDedicatedMainnetWssUrl } = require('../src/xrplEndpoint');

const MIGRATIONS_DIRECTORY = path.join(__dirname, '..', 'migrations');
const TARGETS = Object.freeze(['mainnet', 'testnet']);
const HEX_KEY = /^[a-fA-F0-9]{64}$/; // 32 bytes as 64 hex characters, as APPLICATION_DATA_KEY
// Migration 018 (Wave 4 DV privacy): delivery_shipping_tracking stores tracking_ciphertext / nonce / auth_tag
// plus tracking_blind_index and tracking_last4; the legacy tracking_number column is NULL once sealed.
const NO_PLAINTEXT_CONSTRAINT = 'delivery_shipping_tracking_no_plaintext';
const XRPL_CLASSIC_ADDRESS = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
const DEFAULT_TESTNET_WS = 'wss://s.altnet.rippletest.net:51233';
const FALLBACK_NETWORKS = Object.freeze({
  testnet: Object.freeze({ hosts: Object.freeze(['s.altnet.rippletest.net', 'clio.altnet.rippletest.net', 'testnet.honeycluster.io', 'testnet.xrpl-labs.com']), defaultWsUrl: DEFAULT_TESTNET_WS }),
  mainnet: Object.freeze({ hosts: Object.freeze(['xrplcluster.com', 's1.ripple.com', 's2.ripple.com']), defaultWsUrl: 'wss://xrplcluster.com' }),
});
// Known public hosts, used only to classify a URL (the backend allowlist in config.js decides what may run).
const KNOWN_MAINNET_HOSTS = Object.freeze(['xrplcluster.com', 's1.ripple.com', 's2.ripple.com', 'xrpl.ws']);
const TESTNET_HOST_MARKER = /(altnet|testnet|devnet|rippletest\.net)/i;
const LEGACY_TRACKING_KEY_ENV_NAMES = Object.freeze(['TRACKING_ENCRYPTION_KEY', 'TRACKING_BLIND_INDEX_KEY']);
const SEED_ENV_NAMES = Object.freeze(['WALLET_SEED', 'PARTY_SEED', 'FINISHER_SEED', 'VENDOR_SEED']);
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '0.0.0.0']);

const str = (env, name) => (typeof env[name] === 'string' ? env[name].trim() : '');
const check = (id, title, status, detail, { blocker = true, category = 'environment' } = {}) => ({
  id, category, title, status, blocker: status === 'fail' ? blocker : false, detail,
});
const pass = (id, title, detail, opts) => check(id, title, 'pass', detail, opts);
const fail = (id, title, detail, opts) => check(id, title, 'fail', detail, opts);
const skip = (id, title, detail, opts) => check(id, title, 'skip', detail, opts);

// ---------------------------------------------------------------------------
// Repo modules (dynamic, so new gates are picked up automatically).
// ---------------------------------------------------------------------------

/**
 * Load mainnetReadiness.js, compliance.js and config.js. config.js validates the process
 * environment at require time and throws on a Mainnet or unknown setup, which would hide the
 * gate list from a preflight run against a Mainnet-shaped environment. The static gate data does
 * not depend on the environment, so the NETWORK-related variables are pinned to safe Testnet
 * values for the require call only, then restored exactly. Nothing is connected or sent.
 */
function loadRepoModules({ srcDir = path.join(__dirname, '..', 'src') } = {}) {
  const pinned = {
    NETWORK: 'testnet', MAINNET_ENABLED: 'false', XRPL_WS_URL: DEFAULT_TESTNET_WS, API_TOKENS_JSON: '[]', API_CORS_ORIGINS: '[]',
    XRPL_MAINNET_DEDICATED_WSS_URL: undefined,
  };
  const saved = {};
  for (const k of Object.keys(pinned)) {
    saved[k] = Object.hasOwn(process.env, k) ? process.env[k] : undefined;
    if (pinned[k] === undefined) delete process.env[k]; else process.env[k] = pinned[k];
  }
  try {
    return {
      readiness: require(path.join(srcDir, 'mainnetReadiness.js')),
      compliance: require(path.join(srcDir, 'compliance.js')),
      config: require(path.join(srcDir, 'config.js')),
    };
  } finally {
    for (const k of Object.keys(pinned)) {
      if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
    }
  }
}

const networksOf = (modules) => {
  const n = modules && modules.config && modules.config.NETWORKS;
  return n && n.mainnet && n.testnet ? n : FALLBACK_NETWORKS;
};

// ---------------------------------------------------------------------------
// Gates
// ---------------------------------------------------------------------------

/**
 * Evaluate the gate list, split by scope. CORE gates (everything that is not a care-voucher counsel
 * gate) decide Goods Mainnet. The care-voucher counsel gates (readiness.CARE_COUNSEL_GATE_IDS, or a
 * gate tagged scope "care_vouchers") decide Care-Voucher Mainnet and block only with `careVouchers`.
 * Any open, malformed, or unevaluable gate is a blocker for its scope (fail closed; an unknown id is core).
 */
function evaluateGates(modules, { target = 'mainnet', careVouchers = false } = {}) {
  const coreBlocking = target === 'mainnet';
  const careBlocking = target === 'mainnet' && careVouchers === true;
  const readiness = modules && modules.readiness;
  const gates = readiness && Array.isArray(readiness.MAINNET_GATES) ? readiness.MAINNET_GATES : null;
  const emptyScope = (blocking) => ({ ok: false, blocking, total: 0, passed: 0, open: 0, blockers: [] });
  if (!gates || gates.length === 0) {
    return {
      ok: false, blocking: coreBlocking, total: 0, passed: 0, open: 0, blockers: [], gates: [],
      core: emptyScope(coreBlocking), care_vouchers: { ...emptyScope(careBlocking), ok: false },
      error: 'MAINNET_GATES could not be loaded or is empty (fail closed).',
    };
  }
  const careIds = new Set(Array.isArray(readiness.CARE_COUNSEL_GATE_IDS) ? readiness.CARE_COUNSEL_GATE_IDS : []);
  const scopeOf = (g) => (g && ((typeof g.id === 'string' && careIds.has(g.id)) || g.scope === 'care_vouchers') ? 'care_vouchers' : 'goods');

  let report = null;
  let evalError = null;
  if (typeof readiness.evaluateMainnetReadiness === 'function') {
    try { report = readiness.evaluateMainnetReadiness({ gates }); } catch (e) { evalError = e && e.name ? e.name : 'Error'; }
  } else {
    evalError = 'evaluateMainnetReadiness is not exported';
  }
  let careReport = null;
  let careEvalError = null;
  if (typeof readiness.evaluateCareVoucherReadiness === 'function') {
    try { careReport = readiness.evaluateCareVoucherReadiness({ gates }); } catch (e) { careEvalError = e && e.name ? e.name : 'Error'; }
  }
  const coreEvaluatorBlockers = new Set(report && Array.isArray(report.blockers) ? report.blockers : []);
  const careEvaluatorBlockers = new Set(careReport && Array.isArray(careReport.blockers) ? careReport.blockers : []);
  const rows = gates.map((g) => {
    const id = g && typeof g.id === 'string' ? g.id : null;
    const status = g && typeof g.status === 'string' ? g.status : 'malformed';
    const scope = scopeOf(g);
    const evaluatorOpen = scope === 'goods' ? (Boolean(evalError) || coreEvaluatorBlockers.has(id)) : (Boolean(careEvalError) || careEvaluatorBlockers.has(id));
    return { id, title: g && g.title ? g.title : null, category: g && g.category ? g.category : null, scope, status, closed: status === 'verified_testnet' && !evaluatorOpen };
  });
  const scopeSummary = (scope, blocking, extraOk) => {
    const inScope = rows.filter((r) => r.scope === scope);
    const blockers = inScope.filter((r) => !r.closed).map((r) => ({ id: r.id, title: r.title, category: r.category, scope, status: r.status }));
    return { ok: extraOk && blockers.length === 0, blocking, total: inScope.length, passed: inScope.length - blockers.length, open: blockers.length, blockers };
  };
  const core = scopeSummary('goods', coreBlocking, Boolean(report) && report.ready_for_mainnet === true);
  const care = scopeSummary('care_vouchers', careBlocking, true);
  const allBlockers = rows.filter((r) => !r.closed).map((r) => ({ id: r.id, title: r.title, category: r.category, scope: r.scope, status: r.status }));
  return {
    ok: core.ok,
    blocking: coreBlocking,
    total: rows.length,
    passed: rows.length - allBlockers.length,
    open: allBlockers.length,
    blockers: allBlockers,
    gates: rows,
    core,
    care_vouchers: care,
    ready_for_mainnet: Boolean(report && report.ready_for_mainnet === true),
    ...(evalError ? { error: 'Readiness evaluator failed (' + evalError + '); gates treated as open.' } : {}),
  };
}

function gateCheck(gates, target) {
  const title = 'Goods Mainnet readiness: core gates (mainnetReadiness.js CORE_MAINNET_GATES)';
  const c = gates.core;
  const detail = gates.error
    ? gates.error
    : c.passed + ' of ' + c.total + ' core gates closed; ' + c.open + ' open'
      + (target === 'mainnet' ? '' : ' (listed only: gates are not blocking for the Testnet target)');
  if (gates.ok) return pass('mainnet_gates', title, detail, { category: 'gates' });
  return check('mainnet_gates', title, 'fail', detail, { blocker: gates.blocking, category: 'gates' });
}

function careGateCheck(gates, target) {
  const title = 'Care-Voucher Mainnet readiness: Phase 2 counsel gates (mainnetReadiness.js CARE_VOUCHER_GATES)';
  const c = gates.care_vouchers;
  const base = c.passed + ' of ' + c.total + ' care-voucher counsel gates closed; ' + c.open + ' open';
  if (gates.error && c.total === 0) return skip('care_voucher_gates', title, gates.error, { category: 'gates' });
  if (c.ok && c.total > 0) return pass('care_voucher_gates', title, base, { category: 'gates' });
  if (c.blocking) return fail('care_voucher_gates', title, base + '; blocking because --care-vouchers was requested.', { category: 'gates' });
  return skip('care_voucher_gates', title, base + '. These block Care-Voucher Mainnet only, never Goods Mainnet'
    + (target === 'mainnet' ? ' (run with --care-vouchers to enforce them)' : ' (not blocking for the Testnet target)') + '.', { category: 'gates' });
}

function checkCompliance(modules, target) {
  const closed = modules && modules.compliance && modules.compliance.CLOSED;
  if (!closed || typeof closed !== 'object') {
    return fail('compliance_mainnet_door', 'compliance.js Mainnet door', 'compliance.js CLOSED could not be loaded (fail closed).', { category: 'gates' });
  }
  const doors = Object.keys(closed).sort();
  const open = doors.filter((d) => closed[d] !== false);
  const info = doors.length + ' doors; open: ' + (open.length ? open.join(', ') : 'none');
  if (target === 'mainnet') {
    return closed.mainnet === false
      ? fail('compliance_mainnet_door', 'compliance.js Mainnet door', 'CLOSED.mainnet is still false in source: Mainnet opens only by a reviewed source edit after every gate is signed off. ' + info, { category: 'gates' })
      : pass('compliance_mainnet_door', 'compliance.js Mainnet door', 'CLOSED.mainnet was opened by a source edit. ' + info, { category: 'gates' });
  }
  return closed.mainnet === false
    ? pass('compliance_mainnet_door', 'compliance.js Mainnet door', 'Mainnet door is closed, as expected for Testnet. ' + info, { category: 'gates' })
    : fail('compliance_mainnet_door', 'compliance.js Mainnet door', 'Mainnet door is open in source while the target is Testnet. ' + info, { category: 'gates' });
}

/**
 * compliance.js CLOSED.careVouchers. It must stay false until counsel signs off, so:
 *   - a door opened in source while any care-voucher gate is still open fails (always blocking);
 *   - with --care-vouchers on Mainnet, a door that is still false fails (opening it is a reviewed source edit);
 *   - otherwise a closed door is reported as expected and does not block Goods Mainnet.
 */
function checkCareVoucherDoor(modules, target, gates, { careVouchers = false } = {}) {
  const title = 'compliance.js care-voucher door (CLOSED.careVouchers)';
  const closed = modules && modules.compliance && modules.compliance.CLOSED;
  const value = closed && typeof closed === 'object' ? closed.careVouchers : undefined;
  if (value === undefined) return fail('compliance_care_vouchers_door', title, 'CLOSED.careVouchers could not be read from compliance.js (fail closed).', { category: 'gates' });
  const careOpenGates = gates && gates.care_vouchers ? gates.care_vouchers.open : 0;
  if (value !== false) {
    return careOpenGates > 0
      ? fail('compliance_care_vouchers_door', title, 'CLOSED.careVouchers is open in source while ' + careOpenGates + ' care-voucher counsel gate(s) are still open.', { category: 'gates' })
      : pass('compliance_care_vouchers_door', title, 'CLOSED.careVouchers was opened by a source edit and every care-voucher counsel gate is closed.', { category: 'gates' });
  }
  if (careVouchers && target === 'mainnet') {
    return fail('compliance_care_vouchers_door', title, 'CLOSED.careVouchers is still false in source: care vouchers open only by a reviewed source edit after every counsel gate is signed off.', { category: 'gates' });
  }
  return pass('compliance_care_vouchers_door', title, 'Closed in source, as required until counsel signs off. It does not block Goods Mainnet.', { category: 'gates' });
}

// ---------------------------------------------------------------------------
// Environment checks (values are never echoed)
// ---------------------------------------------------------------------------

function checkNetworkAlignment(env, target) {
  const title = 'NETWORK / MAINNET_ENABLED alignment with the ' + target + ' target';
  const raw = str(env, 'NETWORK');
  const network = raw === '' ? 'testnet' : raw;
  const enabled = str(env, 'MAINNET_ENABLED');
  if (network !== 'testnet' && network !== 'mainnet') return fail('network_alignment', title, 'NETWORK is not "testnet" or "mainnet"; the backend refuses to start.');
  if (target === 'mainnet') {
    if (raw !== 'mainnet') return fail('network_alignment', title, 'NETWORK is ' + (raw === '' ? 'unset (defaults to testnet)' : '"' + raw + '"') + ', not "mainnet".');
    if (enabled !== 'true') return fail('network_alignment', title, 'NETWORK=mainnet but MAINNET_ENABLED is not "true"; config.js refuses to start without it.');
    return pass('network_alignment', title, 'NETWORK=mainnet and MAINNET_ENABLED=true (the explicit sign-off switch is set).');
  }
  if (network !== 'testnet') return fail('network_alignment', title, 'NETWORK is "' + network + '", not "testnet".');
  if (enabled === 'true') return fail('network_alignment', title, 'MAINNET_ENABLED=true is set on a Testnet target.');
  return pass('network_alignment', title, 'NETWORK is testnet' + (raw === '' ? ' (unset default)' : '') + ' and MAINNET_ENABLED is not set.');
}

/** The dedicated Mainnet endpoint from the environment: unset, invalid (with a reason), or ok (url + host). */
function dedicatedEndpoint(env) {
  const raw = str(env, 'XRPL_MAINNET_DEDICATED_WSS_URL');
  if (raw === '') return { state: 'unset' };
  const v = validateDedicatedMainnetWssUrl(raw);
  return v.ok ? { state: 'ok', url: v.url, host: v.host } : { state: 'invalid', reason: v.reason };
}

/** Classify a WebSocket URL: protocol, host, and which network the host belongs to. */
function classifyXrplUrl(urlString, modules, { dedicatedHost = null } = {}) {
  let parsed;
  try { parsed = new URL(urlString); } catch { return { valid: false, reason: 'not a valid URL' }; }
  const networks = networksOf(modules);
  const host = parsed.hostname.toLowerCase();
  const isDedicated = dedicatedHost !== null && host === dedicatedHost;
  const isTestnet = networks.testnet.hosts.includes(host) || TESTNET_HOST_MARKER.test(host);
  const isMainnet = !isTestnet && (isDedicated || networks.mainnet.hosts.includes(host) || KNOWN_MAINNET_HOSTS.includes(host));
  return {
    valid: true, protocol: parsed.protocol, host, hasCredentials: Boolean(parsed.username || parsed.password),
    network: isTestnet ? 'testnet' : isMainnet ? 'mainnet' : 'unknown',
    dedicated: isDedicated && !isTestnet,
    allowlisted: { testnet: networks.testnet.hosts.includes(host), mainnet: networks.mainnet.hosts.includes(host) || (isDedicated && !isTestnet) },
  };
}

function checkXrplUrl(env, target, modules) {
  const title = 'XRPL WebSocket URL is a ' + target + ' wss: host (XRPL_WS_URL)';
  const networks = networksOf(modules);
  // The dedicated Mainnet endpoint only ever widens the Mainnet allowlist; Testnet never reads it.
  const ded = target === 'mainnet' ? dedicatedEndpoint(env) : { state: 'unset' };
  const provided = str(env, 'XRPL_WS_URL');
  const url = provided || (ded.state === 'ok' ? ded.url : networks[target].defaultWsUrl);
  const source = provided ? 'XRPL_WS_URL' : ded.state === 'ok' ? 'XRPL_MAINNET_DEDICATED_WSS_URL (XRPL_WS_URL unset)' : 'default for ' + target + ' (XRPL_WS_URL unset)';
  const c = classifyXrplUrl(url, modules, { dedicatedHost: ded.state === 'ok' ? ded.host : null });
  if (!c.valid) return fail('xrpl_ws_url', title, 'XRPL_WS_URL is ' + c.reason + '.');
  if (c.protocol !== 'wss:') return fail('xrpl_ws_url', title, 'Must use wss: (found ' + c.protocol + '); ws:, http: and https: are rejected.');
  if (c.hasCredentials) return fail('xrpl_ws_url', title, 'The URL must not embed credentials.');
  if (c.network !== target && c.network !== 'unknown') return fail('xrpl_ws_url', title, 'Host ' + c.host + ' is a ' + c.network + ' host but the target is ' + target + '.');
  if (c.network === 'unknown' || !c.allowlisted[target]) return fail('xrpl_ws_url', title, 'Host ' + c.host + ' is not on the backend ' + target + ' allowlist (config.js would refuse to start).');
  return pass('xrpl_ws_url', title, 'wss://' + c.host + ' is a ' + target + ' host (' + source + ').');
}

/**
 * Dedicated Mainnet RPC. Mainnet target: XRPL_MAINNET_DEDICATED_WSS_URL must be set and strictly valid
 * (wss:, no credentials, no localhost / private / link-local / unspecified IP, no Testnet / Devnet / Altnet
 * host), and XRPL_WS_URL (if set) must use the same host. The shared public clusters have no SLA and
 * are rate limited, so production Mainnet does not run on them alone (fail closed). Testnet target: the
 * variable is ignored by config.js and never loosens a Testnet check.
 */
function checkDedicatedRpc(env, target, modules) {
  const title = 'Dedicated Mainnet XRPL RPC (XRPL_MAINNET_DEDICATED_WSS_URL)';
  const id = 'xrpl_mainnet_dedicated_rpc';
  const ded = dedicatedEndpoint(env);
  if (target !== 'mainnet') {
    return skip(id, title, ded.state === 'unset'
      ? 'Not set (not used on Testnet).'
      : 'Set, but config.js ignores it on Testnet; it never loosens a Testnet check.');
  }
  if (ded.state === 'unset') {
    return fail(id, title, 'XRPL_MAINNET_DEDICATED_WSS_URL is not set. Production Mainnet needs a dedicated provider endpoint (wss:); the shared public clusters (xrplcluster.com, s1.ripple.com, s2.ripple.com) are rate limited and carry no SLA.');
  }
  if (ded.state === 'invalid') return fail(id, title, 'XRPL_MAINNET_DEDICATED_WSS_URL ' + ded.reason + '.');
  const provided = str(env, 'XRPL_WS_URL');
  if (provided !== '') {
    const c = classifyXrplUrl(provided, modules, { dedicatedHost: ded.host });
    if (!c.valid || !c.dedicated) {
      return fail(id, title, 'XRPL_WS_URL does not use the dedicated endpoint host (' + ded.host + '); leave XRPL_WS_URL unset or point it at the same host.');
    }
  }
  return pass(id, title, 'Valid dedicated Mainnet endpoint on host ' + ded.host + ' (path and token not shown); '
    + (provided === '' ? 'XRPL_WS_URL is unset and defaults to it.' : 'XRPL_WS_URL uses the same host.'));
}

function parseOriginList(value) {
  const v = String(value || '').trim();
  if (v === '') return { list: [], error: 'empty' };
  if (v.startsWith('[')) {
    try {
      const list = JSON.parse(v);
      return Array.isArray(list) ? { list } : { list: [], error: 'not a JSON array' };
    } catch { return { list: [], error: 'invalid JSON' }; }
  }
  return { list: v.split(',').map((s) => s.trim()).filter(Boolean) };
}

function originProblems(list, target) {
  const problems = [];
  const seen = new Set();
  if (list.length === 0) problems.push('no origins listed');
  for (const o of list) {
    if (typeof o !== 'string' || o === '') { problems.push('a non-string or empty entry'); continue; }
    if (o.includes('*')) { problems.push('wildcard origin'); continue; }
    let u;
    try { u = new URL(o); } catch { problems.push('an entry that is not a URL'); continue; }
    if (u.origin !== o) problems.push('an entry that is not an exact origin (no path, query, or trailing slash)');
    if (u.username || u.password) problems.push('an origin with credentials');
    const local = LOCAL_HOSTS.has(u.hostname);
    if (target === 'mainnet') {
      if (u.protocol !== 'https:') problems.push('a non-https origin');
      if (local) problems.push('a localhost origin');
    } else if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) {
      problems.push('an http origin that is not localhost');
    }
    if (seen.has(o)) problems.push('a duplicate origin');
    seen.add(o);
  }
  return [...new Set(problems)];
}

function checkOrigins(env, target) {
  const out = [];
  const title = 'CORS origins (API_CORS_ORIGINS, as read by config.js)';
  const raw = str(env, 'API_CORS_ORIGINS');
  if (raw === '') {
    out.push(fail('api_cors_origins', title, 'API_CORS_ORIGINS is not set (JSON array of exact https origins).'));
  } else {
    const { list, error } = parseOriginList(raw);
    const jsonOnly = !raw.startsWith('[') ? 'must be a JSON array like config.js requires' : null;
    const problems = error ? [error] : originProblems(list, target);
    if (jsonOnly) problems.unshift(jsonOnly);
    out.push(problems.length
      ? fail('api_cors_origins', title, 'Invalid: ' + problems.join('; ') + '.')
      : pass('api_cors_origins', title, list.length + ' exact ' + (target === 'mainnet' ? 'https ' : '') + 'origin(s), no wildcard.'));
  }
  // ALLOWED_ORIGINS is not read by backend/src; if an operator set it anyway, hold it to the same rules.
  if (str(env, 'ALLOWED_ORIGINS') !== '') {
    const { list, error } = parseOriginList(env.ALLOWED_ORIGINS);
    const problems = error ? [error] : originProblems(list, target);
    out.push(problems.length
      ? fail('allowed_origins_alias', 'ALLOWED_ORIGINS (not read by the backend; validated if set)', 'Invalid: ' + problems.join('; ') + '.')
      : pass('allowed_origins_alias', 'ALLOWED_ORIGINS (not read by the backend; validated if set)', list.length + ' origin(s) valid. The backend reads API_CORS_ORIGINS, not this name.'));
  }
  return out;
}

function checkDatabaseUrl(env, target) {
  const out = [];
  const title = 'DATABASE_URL is a Postgres URL';
  const raw = str(env, 'DATABASE_URL');
  let problem = null;
  if (raw === '') problem = 'DATABASE_URL is not set.';
  else {
    try {
      const u = new URL(raw);
      if (u.protocol !== 'postgres:' && u.protocol !== 'postgresql:') problem = 'must start with postgres:// or postgresql://.';
      else if (!u.hostname) problem = 'has no host.';
      else if (target === 'mainnet' && LOCAL_HOSTS.has(u.hostname)) problem = 'points at a local host, not the production database.';
      else if (target === 'mainnet' && /^(disable|allow|prefer)$/i.test(u.searchParams.get('sslmode') || '')) problem = 'sslmode does not require TLS.';
    } catch { problem = 'is not a valid URL.'; }
  }
  out.push(problem ? fail('database_url', title, problem) : pass('database_url', title, 'Valid Postgres URL (value not shown).'));
  const sslTitle = 'Database TLS is verified (DATABASE_SSL)';
  if (DATABASE_SSL_OFF_VALUES.has(str(env, 'DATABASE_SSL').toLowerCase())) {
    out.push(target === 'mainnet'
      ? fail('database_ssl', sslTitle, 'DATABASE_SSL disables TLS verification; not allowed on Mainnet.')
      : pass('database_ssl', sslTitle, 'DATABASE_SSL disables TLS (allowed for Testnet / local only).'));
  } else {
    out.push(pass('database_ssl', sslTitle, 'TLS with certificate verification (repo default).'));
  }
  return out;
}

/**
 * APPLICATION_DATA_KEY is the only application key variable. The carrier tracking encryption key and
 * blind-index key are HKDF-SHA-256 subkeys of it (shippingTracking.js deriveTrackingKeys), so there are no
 * TRACKING_ENCRYPTION_KEY / TRACKING_BLIND_INDEX_KEY variables to require. A valid key must be exactly
 * 64 hex characters and not low-entropy (same rule as compliance.js applicationDataKeyProblem, which the
 * Mainnet boot check also uses). The value is never printed.
 */
function checkKeys(env) {
  const title = 'APPLICATION_DATA_KEY (AES-256-GCM root key; HKDF-SHA-256 root of the tracking keys)';
  const problem = applicationDataKeyProblem(env.APPLICATION_DATA_KEY);
  const out = [];
  if (problem) {
    out.push(fail('application_data_key', title, 'APPLICATION_DATA_KEY ' + problem + ' (expected 32 random bytes as 64 hex characters).'));
  } else {
    out.push(pass('application_data_key', title, 'Present, 32 bytes as 64 hex characters, not low-entropy (value not shown).'));
  }
  const hkdfTitle = 'Tracking encryption + blind-index keys derive from APPLICATION_DATA_KEY (HKDF-SHA-256)';
  if (problem) {
    out.push(skip('tracking_keys_hkdf', hkdfTitle, 'Needs a valid APPLICATION_DATA_KEY.'));
  } else {
    try {
      const { deriveTrackingKeys } = require('../src/shippingTracking');
      const { encKey, indexKey } = deriveTrackingKeys(str(env, 'APPLICATION_DATA_KEY'));
      out.push(encKey.length === 32 && indexKey.length === 32 && !encKey.equals(indexKey)
        ? pass('tracking_keys_hkdf', hkdfTitle, 'Two distinct 32-byte subkeys derive (encryption, blind index); no separate TRACKING_* variable is needed.')
        : fail('tracking_keys_hkdf', hkdfTitle, 'HKDF derivation did not produce two distinct 32-byte subkeys.'));
    } catch (e) {
      out.push(fail('tracking_keys_hkdf', hkdfTitle, 'Subkey derivation failed (' + ((e && e.name) || 'Error') + '); failing closed.'));
    }
  }
  const stale = LEGACY_TRACKING_KEY_ENV_NAMES.filter((n) => str(env, n) !== '');
  if (stale.length) {
    out.push(skip('tracking_key_env_unused', 'No separate tracking key variables', stale.join(', ') + ' set but the backend never reads ' + (stale.length === 1 ? 'it' : 'them') + ' (names only): tracking keys are HKDF subkeys of APPLICATION_DATA_KEY. Remove ' + (stale.length === 1 ? 'it' : 'them') + '.'));
  }
  return out;
}

/** Mirror of the server's Mainnet boot refusal (compliance.js mainnetBootEnvProblems), shown as one check. */
function checkBootEnv(env) {
  const title = 'Mainnet boot environment (server.js assertMainnetStartAllowed)';
  const problems = mainnetBootEnvProblems(env);
  return problems.length
    ? fail('mainnet_boot_env', title, 'The server would refuse to start: ' + problems.join('; ') + '.')
    : pass('mainnet_boot_env', title, 'APPLICATION_DATA_KEY, DATABASE_URL, database TLS, TURNSTILE_SECRET_KEY and CARRIER_WEBHOOK_SECRET all satisfy the boot check.');
}

const nonEmptyJson = (env, name, kind) => {
  const v = str(env, name);
  if (v === '') return { state: 'unset' };
  try {
    const j = JSON.parse(v);
    if (kind === 'array') return Array.isArray(j) && j.length > 0 ? { state: 'ok', value: j } : { state: 'bad', why: 'must be a non-empty JSON array' };
    return { state: 'ok', value: j };
  } catch { return { state: 'bad', why: 'is not valid JSON' }; }
};

function checkOracleAndSecrets(env, target) {
  const out = [];
  const mainnet = target === 'mainnet';
  for (const [name, title] of [
    ['API_TOKENS_JSON', 'API tokens (hashes only) for reviewer / tenant access'],
    ['VENDOR_ORACLE_REGISTRY_JSON', 'Oracle config: Tier 1 vendor oracle registry'],
    ['VENDOR_POD_TRUSTED_RECEIVERS_JSON', 'Oracle config: Tier 2 proof-of-delivery trusted receivers'],
  ]) {
    const id = name.toLowerCase();
    const r = nonEmptyJson(env, name, 'array');
    if (r.state === 'ok') out.push(pass(id, title + ' (' + name + ')', 'Non-empty JSON array (' + r.value.length + ' entr' + (r.value.length === 1 ? 'y' : 'ies') + ').'));
    else if (r.state === 'bad') out.push(fail(id, title + ' (' + name + ')', name + ' ' + r.why + '.'));
    else out.push(mainnet ? fail(id, title + ' (' + name + ')', name + ' is not set (the verification gate is fail-closed until populated).') : skip(id, title + ' (' + name + ')', name + ' is not set.'));
  }
  const ctl = nonEmptyJson(env, 'VERICHAR_CONTROLLED_ADDRESSES_JSON', 'any');
  const ctlTitle = 'Oracle config: VeriChar-controlled addresses (VERICHAR_CONTROLLED_ADDRESSES_JSON)';
  if (ctl.state === 'unset') out.push(skip('verichar_controlled_addresses', ctlTitle, 'Not set (defaults to an empty list).'));
  else if (ctl.state === 'bad' || !Array.isArray(ctl.value) || ctl.value.some((a) => typeof a !== 'string' || !XRPL_CLASSIC_ADDRESS.test(a))) out.push(fail('verichar_controlled_addresses', ctlTitle, 'Must be a JSON array of classic XRPL addresses.'));
  else out.push(pass('verichar_controlled_addresses', ctlTitle, ctl.value.length + ' classic address(es).'));

  const secret = (name, minLen, title) => {
    const v = str(env, name);
    const id = name.toLowerCase();
    if (v === '') return mainnet ? fail(id, title, name + ' is not set.') : skip(id, title, name + ' is not set.');
    return v.length >= minLen ? pass(id, title, 'Present, at least ' + minLen + ' characters (value not shown).') : fail(id, title, name + ' is shorter than ' + minLen + ' characters.');
  };
  out.push(secret('TURNSTILE_SECRET_KEY', 16, 'Cloudflare Turnstile secret (TURNSTILE_SECRET_KEY)'));
  out.push(secret('CARRIER_WEBHOOK_SECRET', 32, 'Carrier webhook HMAC secret (CARRIER_WEBHOOK_SECRET)'));

  // Account security and rate limiting (server.js refuses Mainnet without them).
  const sec = [];
  if (str(env, 'ACCOUNT_SECURITY_ENFORCED') === 'false') sec.push('ACCOUNT_SECURITY_ENFORCED=false');
  if (str(env, 'RATE_LIMIT_DISABLED') === 'true') sec.push('RATE_LIMIT_DISABLED=true');
  const secTitle = 'Passcode + 2FA enforced and rate limiting on';
  if (sec.length === 0) out.push(pass('account_security_enforced', secTitle, 'Neither is disabled (enforced by default on Mainnet).'));
  else if (mainnet) out.push(fail('account_security_enforced', secTitle, sec.join(' and ') + '; the backend refuses to start on Mainnet.'));
  else out.push(skip('account_security_enforced', secTitle, sec.join(' and ') + ' (tolerated on Testnet only).'));

  // Delivery providers: a development "log" provider can never run in production.
  const prov = [];
  for (const [name, bad] of [['EMAIL_PROVIDER', 'log'], ['SMS_PROVIDER', 'log']]) {
    const v = str(env, name).toLowerCase();
    if (v === bad) prov.push(name + '=log');
    else if (v !== '' && !['disabled', 'cloudflare', 'twilio'].includes(v)) prov.push(name + ' is unknown');
  }
  if (str(env, 'EMAIL_PROVIDER').toLowerCase() === 'cloudflare'
    && !(/^[0-9a-f]{32}$/.test(str(env, 'CLOUDFLARE_EMAIL_ACCOUNT_ID')) && str(env, 'CLOUDFLARE_EMAIL_API_TOKEN') && str(env, 'EMAIL_FROM'))) prov.push('EMAIL_PROVIDER=cloudflare is missing its settings');
  if (str(env, 'SMS_PROVIDER').toLowerCase() === 'twilio'
    && !(/^AC[0-9a-f]{32}$/.test(str(env, 'TWILIO_ACCOUNT_SID')) && str(env, 'TWILIO_AUTH_TOKEN') && /^\+[1-9]\d{7,14}$/.test(str(env, 'TWILIO_FROM')))) prov.push('SMS_PROVIDER=twilio is missing its settings');
  out.push(prov.length
    ? fail('delivery_providers', 'Email / SMS providers are production-grade', prov.join('; ') + '.')
    : pass('delivery_providers', 'Email / SMS providers are production-grade', 'No development "log" provider and any configured provider is complete.'));

  // Zero custody: a signing seed has no place in the backend environment.
  const seeds = SEED_ENV_NAMES.filter((n) => str(env, n) !== '');
  out.push(seeds.length
    ? fail('zero_custody_no_seeds', 'Zero custody: no signing seed in this environment', 'Remove ' + seeds.join(', ') + ' (names only; values never read into output). VeriChar never holds a signing seed.')
    : pass('zero_custody_no_seeds', 'Zero custody: no signing seed in this environment', 'None of ' + SEED_ENV_NAMES.join(', ') + ' is set.'));

  // Care vouchers Testnet door must be shut on Mainnet.
  const cv = str(env, 'CARE_VOUCHERS_TESTNET').toLowerCase();
  const cvTitle = 'CARE_VOUCHERS_TESTNET is not enabled (fail closed)';
  if (mainnet) {
    out.push(cv === 'enabled'
      ? fail('care_vouchers_testnet', cvTitle, 'CARE_VOUCHERS_TESTNET=enabled must never be set on Mainnet.')
      : pass('care_vouchers_testnet', cvTitle, cv === '' ? 'Unset (closed).' : 'Set but not "enabled" (closed).'));
  } else {
    out.push(pass('care_vouchers_testnet', cvTitle, cv === 'enabled' ? 'Enabled: a Testnet-only pilot door.' : 'Closed.'));
  }
  return out;
}

// ---------------------------------------------------------------------------
// Database (read-only)
// ---------------------------------------------------------------------------

const IDENT = '"?([A-Za-z_][A-Za-z0-9_]*)"?';
const stripSql = (sql) => sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ');

/**
 * The repo has no schema_migrations table: migrate.js re-runs every idempotent file on boot.
 * "Applied" is therefore proven by the artifacts each file creates: tables, ADD COLUMN IF NOT
 * EXISTS columns and named indexes, minus anything a later file drops.
 */
function parseMigrationArtifacts(directory = MIGRATIONS_DIRECTORY) {
  const files = fs.readdirSync(directory).filter((f) => f.endsWith('.sql')).sort();
  const tables = new Map();
  const columns = new Map();
  const indexes = new Map();
  for (const file of files) {
    const sql = stripSql(fs.readFileSync(path.join(directory, file), 'utf8'));
    const events = [];
    const push = (re, fn) => { for (const m of sql.matchAll(re)) events.push({ at: m.index, run: () => fn(m) }); };
    push(new RegExp('CREATE\\s+TABLE\\s+IF\\s+NOT\\s+EXISTS\\s+(?:public\\.)?' + IDENT, 'gi'), (m) => tables.set(m[1].toLowerCase(), file));
    push(new RegExp('DROP\\s+TABLE\\s+IF\\s+EXISTS\\s+(?:public\\.)?' + IDENT, 'gi'), (m) => {
      const t = m[1].toLowerCase();
      tables.delete(t);
      for (const [k, v] of columns) if (v.table === t) columns.delete(k);
      for (const [k, v] of indexes) if (v.table === t) indexes.delete(k);
    });
    push(new RegExp('CREATE\\s+(?:UNIQUE\\s+)?INDEX\\s+IF\\s+NOT\\s+EXISTS\\s+' + IDENT + '\\s+ON\\s+(?:ONLY\\s+)?(?:public\\.)?' + IDENT, 'gi'),
      (m) => indexes.set(m[1].toLowerCase(), { file, table: m[2].toLowerCase() }));
    push(new RegExp('DROP\\s+INDEX\\s+IF\\s+EXISTS\\s+(?:public\\.)?' + IDENT, 'gi'), (m) => indexes.delete(m[1].toLowerCase()));
    push(new RegExp('ALTER\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?(?:ONLY\\s+)?(?:public\\.)?' + IDENT + '([^;]*)', 'gi'), (m) => {
      const t = m[1].toLowerCase();
      for (const a of m[2].matchAll(new RegExp('ADD\\s+COLUMN\\s+IF\\s+NOT\\s+EXISTS\\s+' + IDENT, 'gi'))) columns.set(t + '.' + a[1].toLowerCase(), { file, table: t });
      for (const d of m[2].matchAll(new RegExp('DROP\\s+COLUMN\\s+IF\\s+EXISTS\\s+' + IDENT, 'gi'))) columns.delete(t + '.' + d[1].toLowerCase());
    });
    events.sort((a, b) => a.at - b.at).forEach((e) => e.run());
  }
  return {
    files,
    latest: files.length ? files[files.length - 1] : null,
    tables: [...tables].map(([name, file]) => ({ kind: 'table', name, file })),
    columns: [...columns].map(([name, v]) => ({ kind: 'column', name, file: v.file })),
    indexes: [...indexes].map(([name, v]) => ({ kind: 'index', name, file: v.file })),
  };
}

const SQL_TABLES = 'SELECT tablename AS name FROM pg_catalog.pg_tables WHERE schemaname = current_schema()';
const SQL_COLUMNS = 'SELECT table_name || \'.\' || column_name AS name FROM information_schema.columns WHERE table_schema = current_schema()';
const SQL_INDEXES = 'SELECT indexname AS name FROM pg_catalog.pg_indexes WHERE schemaname = current_schema()';
// Migration 018: a sealed row has tracking_number NULL and tracking_blind_index set; ANY non-NULL tracking_number is plaintext.
const SQL_PLAINTEXT_TRACKING = 'SELECT count(*) FILTER (WHERE tracking_number IS NOT NULL)::int AS plaintext, count(*) FILTER (WHERE tracking_blind_index IS NOT NULL)::int AS encrypted, count(*)::int AS total FROM delivery_shipping_tracking';
const SQL_NO_PLAINTEXT_CONSTRAINT = 'SELECT convalidated FROM pg_catalog.pg_constraint WHERE conname = \'' + NO_PLAINTEXT_CONSTRAINT + '\' AND conrelid = \'delivery_shipping_tracking\'::regclass';

/**
 * Read-only checks against an injected query function: { rows } = await query(sql).
 * Only SELECTs are issued. Any error fails closed; error messages are never echoed (only a code).
 */
async function checkDatabase({ query, migrationsDirectory = MIGRATIONS_DIRECTORY }) {
  const out = [];
  let artifacts;
  try {
    artifacts = parseMigrationArtifacts(migrationsDirectory);
  } catch {
    return [fail('db_migrations_applied', 'Latest migrations are applied', 'Could not read the migrations directory.', { category: 'database' })];
  }
  const names = async (sql) => new Set((await query(sql)).rows.map((r) => String(r.name).toLowerCase()));
  let have;
  try {
    have = { table: await names(SQL_TABLES), column: await names(SQL_COLUMNS), index: await names(SQL_INDEXES) };
  } catch (e) {
    return [fail('db_migrations_applied', 'Latest migrations are applied', 'Database query failed (' + ((e && (e.code || e.name)) || 'error') + '); failing closed.', { category: 'database' })];
  }
  const expected = [...artifacts.tables, ...artifacts.columns, ...artifacts.indexes];
  const missing = expected.filter((a) => !have[a.kind].has(a.name));
  const latestMissing = missing.filter((a) => a.file === artifacts.latest);
  const migTitle = 'Migrations ' + (artifacts.files[0] || '?').slice(0, 3) + '-' + (artifacts.latest || '?').slice(0, 3) + ' are applied (schema artifacts present)';
  if (artifacts.files.length === 0) out.push(fail('db_migrations_applied', migTitle, 'No migration files found on disk.', { category: 'database' }));
  else if (missing.length) {
    const sample = missing.slice(0, 8).map((a) => a.file.slice(0, 3) + ':' + a.kind + ' ' + a.name).join(', ');
    out.push(fail('db_migrations_applied', migTitle, missing.length + ' of ' + expected.length + ' expected artifacts missing' + (latestMissing.length ? ' (including latest ' + artifacts.latest + ')' : '') + ': ' + sample + (missing.length > 8 ? ', …' : '') + '. Run npm run db:migrate.', { category: 'database' }));
  } else out.push(pass('db_migrations_applied', migTitle, 'All ' + expected.length + ' expected tables, columns, and indexes exist; latest is ' + artifacts.latest + '.', { category: 'database' }));

  const tTitle = 'Zero plaintext carrier tracking numbers (delivery_shipping_tracking)';
  try {
    const r = (await query(SQL_PLAINTEXT_TRACKING)).rows[0] || {};
    const plaintext = Number(r.plaintext);
    if (!Number.isInteger(plaintext)) out.push(fail('db_tracking_plaintext', tTitle, 'Could not read a plaintext row count; failing closed.', { category: 'database' }));
    else if (plaintext > 0) out.push(fail('db_tracking_plaintext', tTitle, plaintext + ' of ' + Number(r.total) + ' row(s) still hold a plaintext tracking_number (migration 018 leaves legacy rows until the app seals them: vendorStore.encryptLegacyTrackingNumbers(), see the DB migration runbook). Seal or purge them before Mainnet. No row contents were read.', { category: 'database' }));
    else out.push(pass('db_tracking_plaintext', tTitle, '0 plaintext rows of ' + Number(r.total) + ' total (' + (Number.isInteger(Number(r.encrypted)) ? Number(r.encrypted) : 0) + ' sealed with AES-256-GCM + blind index).', { category: 'database' }));
    // Migration 018 adds delivery_shipping_tracking_no_plaintext as NOT VALID and validates it once no legacy row is left.
    const cTitle = 'Zero-plaintext constraint is validated (' + NO_PLAINTEXT_CONSTRAINT + ')';
    const cr = (await query(SQL_NO_PLAINTEXT_CONSTRAINT)).rows;
    if (cr.length === 0) out.push(fail('db_tracking_no_plaintext_constraint', cTitle, 'Constraint is missing; migration 018 has not been applied. Run npm run db:migrate.', { category: 'database' }));
    else if (cr[0].convalidated !== true) out.push(fail('db_tracking_no_plaintext_constraint', cTitle, 'Constraint exists but is NOT VALID (legacy plaintext rows existed when 018 ran). Seal them, then re-run npm run db:migrate to validate it.', { category: 'database' }));
    else out.push(pass('db_tracking_no_plaintext_constraint', cTitle, 'Validated: Postgres refuses any plaintext tracking_number.', { category: 'database' }));
  } catch (e) {
    out.push(fail('db_tracking_plaintext', tTitle, 'Tracking table could not be read (' + ((e && (e.code || e.name)) || 'error') + '); failing closed.', { category: 'database' }));
  }
  return out;
}

/** Open a short-lived, read-only pg connection and return { query, close }. */
async function openReadOnlyClient(env, { timeoutMs = 5000 } = {}) {
  const { Client } = require('pg');
  const client = new Client({
    connectionString: str(env, 'DATABASE_URL'),
    ssl: str(env, 'DATABASE_SSL') === 'false' ? false : { rejectUnauthorized: true },
    connectionTimeoutMillis: timeoutMs,
    query_timeout: timeoutMs,
    statement_timeout: timeoutMs,
    options: '-c default_transaction_read_only=on',
  });
  await client.connect();
  return { query: (sql) => client.query(sql), close: () => client.end() };
}

async function runDatabaseChecks({ env, offline, query, openClient = openReadOnlyClient, migrationsDirectory }) {
  const skipTitle = 'Live database checks (migrations, plaintext tracking rows)';
  if (offline) return [skip('db_live', skipTitle, 'Skipped (--offline / --skip-db): migrations and tracking rows were NOT verified.', { category: 'database' })];
  if (typeof query === 'function') return checkDatabase({ query, migrationsDirectory });
  if (str(env, 'DATABASE_URL') === '') return [skip('db_live', skipTitle, 'Skipped: DATABASE_URL is not set.', { category: 'database' })];
  let client;
  try {
    client = await openClient(env);
  } catch (e) {
    return [fail('db_live', skipTitle, 'Could not connect read-only (' + ((e && (e.code || e.name)) || 'error') + '); failing closed.', { category: 'database' })];
  }
  try {
    return await checkDatabase({ query: client.query, migrationsDirectory });
  } finally {
    try { await client.close(); } catch { /* closing a read-only client; nothing to recover */ }
  }
}

// ---------------------------------------------------------------------------
// Orchestration, output, CLI
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const opts = { json: false, target: 'mainnet', offline: false, careVouchers: false, help: false, errors: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--offline' || a === '--skip-db') opts.offline = true;
    else if (a === '--care-vouchers') opts.careVouchers = true;
    else if (a === '--help' || a === '-h') opts.help = true;
    else if (a.startsWith('--target=') || a === '--target') {
      const v = a === '--target' ? argv[++i] : a.slice('--target='.length);
      if (TARGETS.includes(v)) opts.target = v; else opts.errors.push('--target must be "mainnet" or "testnet"');
    } else opts.errors.push('unknown argument ' + JSON.stringify(a.slice(0, 40)));
  }
  return opts;
}

/**
 * Run every check. Pure with respect to the network: no XRPL connection is ever made. The
 * database is only touched through a read-only client (or the injected query function).
 */
async function runPreflight({
  target = 'mainnet', env = process.env, offline = false, careVouchers = false, query, openClient, migrationsDirectory, modules, loadModules = loadRepoModules, now = () => new Date(),
} = {}) {
  if (!TARGETS.includes(target)) throw new Error('target must be "mainnet" or "testnet"');
  let mods = modules;
  let loadError = null;
  if (!mods) {
    try { mods = loadModules(); } catch (e) { loadError = (e && e.name) || 'Error'; mods = null; }
  }
  const checks = [];
  const unloaded = (blocking) => ({ ok: false, blocking, total: 0, passed: 0, open: 0, blockers: [] });
  const gates = mods
    ? evaluateGates(mods, { target, careVouchers })
    : { ...unloaded(target === 'mainnet'), gates: [], core: unloaded(target === 'mainnet'), care_vouchers: unloaded(target === 'mainnet' && careVouchers), error: 'Repo modules failed to load (' + loadError + ').' };
  checks.push(gateCheck(gates, target));
  checks.push(careGateCheck(gates, target));
  checks.push(checkCompliance(mods, target));
  checks.push(checkCareVoucherDoor(mods, target, gates, { careVouchers }));
  checks.push(checkNetworkAlignment(env, target));
  checks.push(checkXrplUrl(env, target, mods));
  checks.push(checkDedicatedRpc(env, target, mods));
  checks.push(...checkDatabaseUrl(env, target));
  checks.push(...checkOrigins(env, target));
  checks.push(...checkKeys(env));
  if (target === 'mainnet') checks.push(checkBootEnv(env));
  checks.push(...checkOracleAndSecrets(env, target));
  checks.push(...await runDatabaseChecks({ env, offline, query, openClient, migrationsDirectory }));

  const count = (s) => checks.filter((c) => c.status === s).length;
  const blockers = checks.filter((c) => c.blocker);
  const ok = blockers.length === 0;
  return {
    ok,
    target,
    summary: {
      checks: { total: checks.length, pass: count('pass'), fail: count('fail'), skip: count('skip') },
      blocking_failures: blockers.length,
      gates: {
        total: gates.total, passed: gates.passed, open: gates.open, blocking: gates.blocking,
        core: { total: gates.core.total, passed: gates.core.passed, open: gates.core.open, blocking: gates.core.blocking },
        care_vouchers: { total: gates.care_vouchers.total, passed: gates.care_vouchers.passed, open: gates.care_vouchers.open, blocking: gates.care_vouchers.blocking },
      },
      verdict: ok
        ? (target === 'mainnet' ? 'CLEAR: every blocking check and every Mainnet gate passed. This does not open Mainnet; that stays a reviewed source change.' : 'CLEAR: the Testnet environment checks passed.')
        : 'NOT READY: ' + blockers.length + ' blocking check(s) failed' + (gates.core.open && gates.blocking ? ', ' + gates.core.open + ' core gate(s) open' : '') + (gates.care_vouchers.open && gates.care_vouchers.blocking ? ', ' + gates.care_vouchers.open + ' care-voucher gate(s) open' : '') + '.',
      skipped_note: count('skip') ? count('skip') + ' check(s) skipped; skipped checks are not verified.' : null,
    },
    checks,
    care_vouchers_evaluated: careVouchers === true,
    gates: {
      total: gates.total, passed: gates.passed, open: gates.open, blocking: gates.blocking, blockers: gates.blockers, all: gates.gates,
      core: gates.core, care_vouchers: gates.care_vouchers,
      ...(gates.error ? { error: gates.error } : {}),
    },
    timestamp: now().toISOString(),
  };
}

const TAG = { pass: '[PASS]', fail: '[FAIL]', skip: '[SKIP]' };

function renderText(report) {
  const lines = ['VeriChar Mainnet preflight (target: ' + report.target + ')', 'Read-only. No XRPL connection, no transaction, no secret printed.', ''];
  for (const c of report.checks) lines.push(TAG[c.status] + ' ' + c.title + '\n       ' + c.detail);
  const g = report.gates;
  lines.push('', 'Gates: ' + g.passed + ' of ' + g.total + ' closed, ' + g.open + ' open');
  lines.push('  Goods Mainnet (core): ' + g.core.passed + ' of ' + g.core.total + ' closed, ' + g.core.open + ' open' + (g.core.blocking ? ' (blocking)' : ' (not blocking for this target)'));
  lines.push('  Care-Voucher Mainnet (Phase 2 counsel): ' + g.care_vouchers.passed + ' of ' + g.care_vouchers.total + ' closed, ' + g.care_vouchers.open + ' open'
    + (g.care_vouchers.blocking ? ' (blocking: --care-vouchers)' : ' (not blocking; blocks care vouchers only)'));
  for (const b of g.blockers) lines.push('  - OPEN ' + (b.scope === 'care_vouchers' ? '[care] ' : '[goods] ') + b.id + ' [' + b.status + ']' + (b.title ? ' ' + String(b.title).slice(0, 90) : ''));
  const s = report.summary.checks;
  lines.push('', 'Checks: ' + s.pass + ' pass, ' + s.fail + ' fail, ' + s.skip + ' skip');
  if (report.summary.skipped_note) lines.push(report.summary.skipped_note);
  lines.push('VERDICT: ' + report.summary.verdict);
  return lines.join('\n') + '\n';
}

const USAGE = 'Usage: npm run mainnet:preflight -- [--target=mainnet|testnet] [--json] [--offline|--skip-db] [--care-vouchers]\n';

async function main(argv = process.argv.slice(2), { env = process.env, stdout = process.stdout, stderr = process.stderr } = {}) {
  const opts = parseArgs(argv);
  if (opts.help) { stdout.write(USAGE); return 0; }
  if (opts.errors.length) { stderr.write(opts.errors.join('; ') + '\n' + USAGE); return 2; }
  const report = await runPreflight({ target: opts.target, env, offline: opts.offline, careVouchers: opts.careVouchers });
  stdout.write(opts.json ? JSON.stringify(report, null, 2) + '\n' : renderText(report));
  return report.ok ? 0 : 1;
}

if (require.main === module) {
  require('dotenv').config(); // same .env loading as config.js, before any check reads the environment
  main().then((code) => { process.exitCode = code; }).catch((e) => {
    process.stderr.write('Preflight crashed (' + ((e && e.name) || 'Error') + '); treating as NOT READY.\n');
    process.exitCode = 1;
  });
}

module.exports = {
  TARGETS, MIGRATIONS_DIRECTORY, HEX_KEY, NO_PLAINTEXT_CONSTRAINT,
  loadRepoModules, evaluateGates, gateCheck, careGateCheck, checkCompliance, checkCareVoucherDoor, checkNetworkAlignment, classifyXrplUrl, dedicatedEndpoint, checkXrplUrl, checkDedicatedRpc, checkBootEnv,
  checkOrigins, checkDatabaseUrl, checkKeys, checkOracleAndSecrets, parseMigrationArtifacts, checkDatabase,
  runDatabaseChecks, parseArgs, runPreflight, renderText, main,
};
