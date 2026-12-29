'use strict';

/**
 * Read-only operational health for GET /v1/monitoring/status (and any uptime monitor).
 *
 * Checks, each bounded so the endpoint stays fast:
 * - api:      this process is answering.
 * - network:  the active XRPL network (testnet or mainnet, from config.js NETWORK) is a known
 *             network and the configured XRPL RPC (config.js XRPL_WS_URL) is a wss: endpoint
 *             on that network's host allowlist. Mainnet is NOT degraded just for being Mainnet.
 * - database: when DATABASE_URL is set, a `SELECT 1` through applicationStore.ping().
 * - xrpl:     the configured network's WebSocket answers server_info within the timeout. The result is
 *             cached briefly so a public endpoint cannot be used to open many connections.
 * - config:   which production settings are present, as booleans ONLY. A value, a length,
 *             or a prefix of a secret is never read into the response.
 *
 * `status` is `ok` only when every required check passes; otherwise `degraded` and the API
 * answers 503 so an external monitor alerts. Nothing here writes, signs, or opens a
 * product door. Distinct from monitor.js, which watches XRPL account transactions.
 */

const { evaluateMainnetReadiness } = require('./mainnetReadiness');
const { NETWORK, XRPL_WS_URL, NETWORKS, XRPL_MAINNET_DEDICATED } = require('./config');
const { validateDedicatedMainnetWssUrl } = require('./xrplEndpoint');
const { getApplicationDataKey } = require('./applicationData');
const { assertNoSecretKeys } = require('./auditMemo');
const { XRPL_EPOCH_OFFSET_SECONDS } = require('./xrplEpoch');

const POLICY = 'verichar/monitoring/v1';
const DEFAULT_TIMEOUT_MS = 2500;
const XRPL_CACHE_MS = 30_000;

function present(env, name) {
  return typeof env[name] === 'string' && env[name].trim().length > 0;
}

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('timeout')), ms);
  });
  return Promise.race([Promise.resolve().then(() => promise), timeout]).finally(() => clearTimeout(timer));
}

/** True when the setting parses to a non-empty JSON array ("[]" counts as not configured). */
function nonEmptyJsonArray(env, name) {
  if (!present(env, name)) return false;
  try {
    const parsed = JSON.parse(env[name]);
    return Array.isArray(parsed) && parsed.length > 0;
  } catch {
    return false;
  }
}

/** Boolean presence (and key-format validity) only. Never returns a value. */
function configPresence(env = process.env) {
  let applicationDataKeyValid = false;
  if (present(env, 'APPLICATION_DATA_KEY')) {
    try { getApplicationDataKey(env.APPLICATION_DATA_KEY); applicationDataKeyValid = true; } catch { applicationDataKeyValid = false; }
  }
  return {
    database_url: present(env, 'DATABASE_URL'),
    application_data_key: present(env, 'APPLICATION_DATA_KEY'),
    application_data_key_valid: applicationDataKeyValid,
    turnstile_secret_key: present(env, 'TURNSTILE_SECRET_KEY'),
    api_tokens: nonEmptyJsonArray(env, 'API_TOKENS_JSON'),
    vendor_oracle_registry: nonEmptyJsonArray(env, 'VENDOR_ORACLE_REGISTRY_JSON'),
    vendor_pod_trusted_receivers: nonEmptyJsonArray(env, 'VENDOR_POD_TRUSTED_RECEIVERS_JSON'),
  };
}

async function probeDatabase({ env, applicationStore, timeoutMs }) {
  if (!present(env, 'DATABASE_URL')) return { status: 'not_configured' };
  if (!applicationStore || typeof applicationStore.ping !== 'function') return { status: 'unavailable' };
  const started = Date.now();
  try {
    const ok = await withTimeout(applicationStore.ping(), timeoutMs);
    return ok === true ? { status: 'ok', latency_ms: Date.now() - started } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}


/**
 * Which XRPL network a WebSocket RPC URL belongs to, by the config.js host allowlists, plus the
 * operator's dedicated Mainnet RPC host (config.js XRPL_MAINNET_DEDICATED) when one is configured.
 * `dedicated` may be the config object ({ host }), a dedicated wss: URL string (validated with
 * xrplEndpoint.js), or null. Returns 'testnet', 'mainnet', or 'unknown' (not wss:, credentials in
 * the URL, unparsable, or a host on no allowlist). Never returns the URL itself.
 */
function classifyRpcNetwork(wsUrl, dedicated = XRPL_MAINNET_DEDICATED) {
  let parsed;
  try {
    parsed = new URL(wsUrl);
  } catch {
    return 'unknown';
  }
  if (parsed.protocol !== 'wss:' || parsed.username || parsed.password) return 'unknown';
  for (const name of ['testnet', 'mainnet']) {
    if (NETWORKS[name].hosts.includes(parsed.hostname)) return name;
  }
  const dedicatedHost = dedicatedHostOf(dedicated);
  if (dedicatedHost !== null && parsed.hostname === dedicatedHost) return 'mainnet';
  return 'unknown';
}

/** Host of a dedicated Mainnet endpoint ({ host } or a URL string that passes validation), else null. */
function dedicatedHostOf(dedicated) {
  if (!dedicated) return null;
  if (typeof dedicated === 'object') return typeof dedicated.host === 'string' && dedicated.host !== '' ? dedicated.host.toLowerCase() : null;
  const v = validateDedicatedMainnetWssUrl(dedicated);
  return v.ok ? v.host : null;
}

/**
 * Resolve the active network and the RPC it is configured to use. Defaults are the running
 * process's config.js values (NETWORK / XRPL_WS_URL), which already refuse to boot Mainnet
 * unless every gate is signed off. Tests may inject `network` / `xrplWsUrl`, or pass them in
 * `env` (NETWORK / XRPL_WS_URL). An injected network without an injected RPC uses that
 * network's default RPC.
 */
function resolveActiveNetwork({ network, xrplWsUrl, env }) {
  const envNetwork = typeof env?.NETWORK === 'string' && env.NETWORK.trim() !== '' ? env.NETWORK.trim() : undefined;
  const active = typeof network === 'string' ? network : (envNetwork ?? NETWORK);
  const envUrl = typeof env?.XRPL_WS_URL === 'string' && env.XRPL_WS_URL.trim() !== '' ? env.XRPL_WS_URL.trim() : undefined;
  let url;
  if (typeof xrplWsUrl === 'string') url = xrplWsUrl;
  else if (envUrl !== undefined) url = envUrl;
  else if (active === NETWORK) url = XRPL_WS_URL;
  else url = Object.hasOwn(NETWORKS, active) ? NETWORKS[active].defaultWsUrl : '';
  // An injected env that names XRPL_MAINNET_DEDICATED_WSS_URL is classified against that value;
  // otherwise the running process's validated config.js endpoint is used.
  const dedicated = env && typeof env === 'object' && Object.hasOwn(env, 'XRPL_MAINNET_DEDICATED_WSS_URL')
    ? env.XRPL_MAINNET_DEDICATED_WSS_URL
    : XRPL_MAINNET_DEDICATED;
  return { active, rpcNetwork: classifyRpcNetwork(url, dedicated) };
}

/** One server_info round trip on a fresh client for the configured network, closed afterwards. */
async function probeXrplOnce({ openTestnetClient, timeoutMs }) {
  const started = Date.now();
  let client;
  let settled = false;
  const close = async (c) => {
    try {
      if (c?.isConnected?.()) await c.disconnect();
    } catch {
      // Closing failed; the probe result already stands.
    }
  };
  try {
    const result = await withTimeout((async () => {
      client = await openTestnetClient();
      // A connection that only opens after the timeout is closed at once.
      if (settled) { await close(client); throw new Error('timeout'); }
      const response = await client.request({ command: 'server_info' });
      const info = response?.result?.info || {};
      const seq = info.validated_ledger?.seq;
      return {
        status: Number.isSafeInteger(seq) ? 'ok' : 'unavailable',
        validated_ledger: Number.isSafeInteger(seq) ? seq : null,
        server_state: typeof info.server_state === 'string' ? info.server_state : null,
      };
    })(), timeoutMs);
    return { ...result, latency_ms: Date.now() - started };
  } catch {
    return { status: 'unavailable', validated_ledger: null, server_state: null };
  } finally {
    settled = true;
    await close(client);
  }
}

/** Cache the XRPL probe so repeated public requests reuse one recent result. */
function createXrplProbe({ openTestnetClient, timeoutMs = DEFAULT_TIMEOUT_MS, cacheMs = XRPL_CACHE_MS, now = Date.now } = {}) {
  let cached = null;
  let inflight = null;
  return async function probe() {
    if (cached && now() - cached.at < cacheMs) return { ...cached.value, cached: true };
    if (!inflight) {
      inflight = probeXrplOnce({ openTestnetClient, timeoutMs }).then((value) => {
        cached = { at: now(), value };
        inflight = null;
        return value;
      });
    }
    return { ...(await inflight), cached: false };
  };
}

/**
 * @param {{ env?: object, applicationStore?: object, xrplProbe?: Function|null,
 *   skipXrpl?: boolean, timeoutMs?: number, now?: Function, codeHash?: string,
 *   network?: 'testnet'|'mainnet', xrplWsUrl?: string }} [opts]
 * @returns {Promise<{ httpStatus: number, body: object }>}
 */
async function evaluateOperationalStatus({
  env = process.env,
  applicationStore,
  xrplProbe = null,
  skipXrpl = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  now = Date.now,
  codeHash = env.RENDER_GIT_COMMIT,
  network: injectedNetwork,
  xrplWsUrl,
} = {}) {
  const readiness = evaluateMainnetReadiness();
  const config = configPresence(env);
  const [database, xrpl] = await Promise.all([
    probeDatabase({ env, applicationStore, timeoutMs }),
    skipXrpl || !xrplProbe ? Promise.resolve({ status: 'skipped' }) : xrplProbe(),
  ]);

  const { active: network, rpcNetwork } = resolveActiveNetwork({ network: injectedNetwork, xrplWsUrl, env });
  const knownNetwork = network === 'testnet' || network === 'mainnet';
  const rpcMatches = knownNetwork && rpcNetwork === network;
  const degradedBy = [];
  if (!knownNetwork) degradedBy.push('network_unknown');
  else if (!rpcMatches) degradedBy.push(`xrpl_rpc_not_${network}`);
  if (database.status !== 'ok') degradedBy.push(`database_${database.status}`);
  if (xrpl.status === 'unavailable') degradedBy.push(network === 'mainnet' ? 'xrpl_mainnet_unavailable' : 'xrpl_testnet_unavailable');
  if (!config.application_data_key_valid) degradedBy.push('application_data_key_missing_or_invalid');
  if (!config.turnstile_secret_key) degradedBy.push('turnstile_secret_key_missing');

  const warnings = [];
  if (!config.vendor_oracle_registry) warnings.push('vendor_oracle_registry_empty: Tier 1 releases fail closed');
  if (!config.vendor_pod_trusted_receivers) warnings.push('vendor_pod_trusted_receivers_empty: Tier 2 releases fail closed');
  if (!config.api_tokens) warnings.push('api_tokens_not_configured: tenant and reviewer routes refuse every request');
  if (!readiness.ready_for_mainnet) {
    warnings.push(`mainnet_not_ready: ${readiness.summary.pending_signoff} readiness gates pending sign-off`);
  }

  const status = degradedBy.length === 0 ? 'ok' : 'degraded';
  const version = typeof codeHash === 'string' && /^[a-fA-F0-9]{7,64}$/.test(codeHash) ? codeHash.slice(0, 7).toLowerCase() : null;
  return {
    httpStatus: status === 'ok' ? 200 : 503,
    body: {
      policy: POLICY,
      status,
      checked_at: new Date(now()).toISOString(),
      code_version: version,
      degraded_by: degradedBy,
      checks: {
        api: { status: 'ok' },
        network: {
          status: rpcMatches ? 'ok' : 'unavailable',
          active_network: knownNetwork ? network : 'unknown',
          rpc_network: rpcNetwork,
        },
        database,
        xrpl_testnet: xrpl,
        // Same probe result under a network-neutral key (xrpl_testnet is kept for older callers).
        xrpl: { ...xrpl, network: knownNetwork ? network : 'unknown' },
      },
      config,
      guardrails: { ...readiness.guardrails, ready_for_mainnet: readiness.ready_for_mainnet, mainnet_enabled: readiness.mainnet_enabled },
      warnings,
    },
  };
}


// ---------------------------------------------------------------------------------------
// Escrow-expiry watchdog, oracle-liveness / signer-list drift monitor, alert payload.
// Pure, read-only, fail-closed. No private key, seed, or signature is accepted or produced.
//
// XRPL facts (xrpl.org):
// - Escrow CancelAfter is seconds since the Ripple Epoch (2000-01-01T00:00:00Z =
//   Unix 946684800). EscrowCancel succeeds only once the parent ledger close time is
//   strictly after CancelAfter; any account may submit it and XRP returns to the Owner.
//   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/escrow
// - lsfDisableMaster = 0x00100000 on AccountRoot Flags (set by AccountSet asfDisableMaster).
//   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/accountroot
// - SignerList: SignerQuorum, SignerEntries[].SignerEntry { Account, SignerWeight }.
//   account_info with signer_lists: true (api_version 2 returns result.signer_lists).
//   https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/signerlist
// ---------------------------------------------------------------------------------------

const RIPPLE_EPOCH_UNIX = XRPL_EPOCH_OFFSET_SECONDS;
const LSF_DISABLE_MASTER = 0x00100000;
const SEVERITY_RANK = Object.freeze({ ok: 0, warning: 1, critical: 2 });
const CLASSIC_ADDRESS_RE = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;

function worstSeverity(list) {
  return list.reduce((worst, s) => (SEVERITY_RANK[s] > SEVERITY_RANK[worst] ? s : worst), 'ok');
}

function cancelAfterUnixOf(escrow) {
  if (Number.isSafeInteger(escrow?.cancelAfterUnix)) return escrow.cancelAfterUnix;
  const ripple = Number.isSafeInteger(escrow?.CancelAfter) ? escrow.CancelAfter : escrow?.cancelAfter;
  return Number.isSafeInteger(ripple) && ripple >= 0 ? ripple + RIPPLE_EPOCH_UNIX : null;
}

/**
 * Flag escrows approaching or past CancelAfter. Accepts ledger Escrow entries
 * ({ Account, CancelAfter, index }), findExpiredEscrows() items ({ owner, offerSequence,
 * cancelAfter, escrowId }) — both in Ripple-epoch seconds — or { cancelAfterUnix }.
 *
 * Per-escrow status: ok | warning (within warnWithinSeconds) | critical (within
 * criticalWithinSeconds) | expired_ready_for_cancel (anyone may submit EscrowCancel; the
 * XRP can only return to the donor) | invalid (no usable CancelAfter: fail closed, critical,
 * because VeriChar requires CancelAfter on every donation escrow).
 * @returns {{ severity: string, checked_at_unix: number, counts: object, escrows: object[] }}
 */
function evaluateEscrowExpiries(escrows, {
  nowUnixSeconds = Math.floor(Date.now() / 1000),
  warnWithinSeconds = 86400,
  criticalWithinSeconds = 3600,
} = {}) {
  if (!Number.isSafeInteger(nowUnixSeconds) || nowUnixSeconds < RIPPLE_EPOCH_UNIX) {
    throw new Error('nowUnixSeconds must be a Unix timestamp in seconds');
  }
  if (!Number.isSafeInteger(warnWithinSeconds) || !Number.isSafeInteger(criticalWithinSeconds)
    || criticalWithinSeconds < 0 || warnWithinSeconds < criticalWithinSeconds) {
    throw new Error('thresholds must be integers with warnWithinSeconds >= criticalWithinSeconds >= 0');
  }
  if (!Array.isArray(escrows)) {
    return {
      severity: 'critical',
      checked_at_unix: nowUnixSeconds,
      counts: { total: 0, ok: 0, warning: 0, critical: 0, expired_ready_for_cancel: 0, invalid: 1 },
      escrows: [{ id: null, owner: null, status: 'invalid', severity: 'critical', reason: 'escrow_list_unavailable' }],
    };
  }
  const counts = { total: escrows.length, ok: 0, warning: 0, critical: 0, expired_ready_for_cancel: 0, invalid: 0 };
  const out = escrows.map((escrow) => {
    const id = typeof escrow?.escrowId === 'string' ? escrow.escrowId
      : typeof escrow?.index === 'string' ? escrow.index : null;
    const owner = typeof escrow?.owner === 'string' ? escrow.owner
      : typeof escrow?.Account === 'string' ? escrow.Account : null;
    const offerSequence = Number.isSafeInteger(escrow?.offerSequence) ? escrow.offerSequence : null;
    const cancelAfterUnix = cancelAfterUnixOf(escrow);
    if (cancelAfterUnix === null) {
      counts.invalid += 1;
      return { id, owner, offer_sequence: offerSequence, status: 'invalid', severity: 'critical', reason: 'no_cancel_after' };
    }
    const secondsRemaining = cancelAfterUnix - nowUnixSeconds;
    let status;
    let severity;
    if (secondsRemaining < 0) { status = 'expired_ready_for_cancel'; severity = 'warning'; }
    else if (secondsRemaining <= criticalWithinSeconds) { status = 'critical'; severity = 'critical'; }
    else if (secondsRemaining <= warnWithinSeconds) { status = 'warning'; severity = 'warning'; }
    else { status = 'ok'; severity = 'ok'; }
    counts[status] += 1;
    return {
      id,
      owner,
      offer_sequence: offerSequence,
      cancel_after_unix: cancelAfterUnix,
      cancel_after_iso: new Date(cancelAfterUnix * 1000).toISOString(),
      seconds_remaining: secondsRemaining,
      status,
      severity,
      action: status === 'expired_ready_for_cancel'
        ? 'submit_permissionless_escrow_cancel'
        : status === 'ok' ? null : 'oracles_confirm_or_prepare_cancel',
    };
  });
  return { severity: worstSeverity(out.map((e) => e.severity)), checked_at_unix: nowUnixSeconds, counts, escrows: out };
}

function normalizeExpectedSigners(expectedSigners) {
  if (!Array.isArray(expectedSigners) || expectedSigners.length === 0) return null;
  const list = [];
  for (const s of expectedSigners) {
    const account = typeof s === 'string' ? s : s?.account;
    const weight = typeof s === 'string' || s?.weight === undefined ? null : s.weight;
    if (typeof account !== 'string' || !CLASSIC_ADDRESS_RE.test(account)) return null;
    if (weight !== null && (!Number.isSafeInteger(weight) || weight < 1 || weight > 65535)) return null;
    list.push({ account, weight });
  }
  if (new Set(list.map((s) => s.account)).size !== list.length) return null;
  return list;
}

/**
 * Oracle release-account liveness and signer-list drift. Healthy only when: the account
 * exists, lsfDisableMaster is set, no RegularKey is set, exactly one signer list exists,
 * SignerQuorum === expectedQuorum, the signer set equals expectedSigners exactly (and
 * weights when given), and no single signer can meet the quorum alone.
 * Any deviation is `critical`. Missing or malformed inputs fail closed (critical).
 * @param {{ accountInfo: object, signerLists?: object[], expectedSigners: (string|{account:string,weight?:number})[],
 *   expectedQuorum: number }} input
 */
function evaluateOracleAccountHealth({ accountInfo, signerLists, expectedSigners, expectedQuorum } = {}) {
  const alerts = [];
  const critical = (code, detail) => alerts.push({ code, severity: 'critical', ...(detail ? { detail } : {}) });
  const expected = normalizeExpectedSigners(expectedSigners);
  const quorumOk = Number.isSafeInteger(expectedQuorum) && expectedQuorum > 0;
  if (!expected || !quorumOk) critical('expected_config_invalid');

  const accountData = accountInfo?.account_data || accountInfo || null;
  const account = typeof accountData?.Account === 'string' ? accountData.Account : null;
  if (!account) {
    critical('account_unavailable');
    return { severity: 'critical', healthy: false, account: null, master_key_disabled: null, signer_quorum: null, signers: [], alerts };
  }

  let masterDisabled;
  if (Number.isSafeInteger(accountData.Flags)) masterDisabled = (accountData.Flags & LSF_DISABLE_MASTER) !== 0;
  else if (typeof accountInfo?.account_flags?.disableMasterKey === 'boolean') masterDisabled = accountInfo.account_flags.disableMasterKey;
  else masterDisabled = null;
  if (masterDisabled !== true) critical(masterDisabled === false ? 'master_key_enabled' : 'master_key_state_unknown');
  if (typeof accountData.RegularKey === 'string' && accountData.RegularKey) critical('regular_key_set', { regular_key: accountData.RegularKey });

  const lists = Array.isArray(signerLists) ? signerLists
    : Array.isArray(accountInfo?.signer_lists) ? accountInfo.signer_lists
      : Array.isArray(accountData?.signer_lists) ? accountData.signer_lists : null;
  let signerQuorum = null;
  let signers = [];
  if (!lists || lists.length === 0) {
    critical('signer_list_missing');
  } else {
    if (lists.length > 1) critical('multiple_signer_lists');
    const list = lists[0];
    signerQuorum = Number.isSafeInteger(list?.SignerQuorum) ? list.SignerQuorum : null;
    signers = Array.isArray(list?.SignerEntries)
      ? list.SignerEntries.map((e) => ({ account: e?.SignerEntry?.Account, weight: e?.SignerEntry?.SignerWeight }))
      : [];
    if (signers.length === 0) critical('signer_list_empty');
    if (quorumOk && signerQuorum !== expectedQuorum) critical('quorum_drift', { expected: expectedQuorum, actual: signerQuorum });
    if (expected) {
      const actualSet = new Set(signers.map((s) => s.account));
      const expectedSet = new Set(expected.map((s) => s.account));
      const missing = [...expectedSet].filter((a) => !actualSet.has(a)).sort();
      const unexpected = [...actualSet].filter((a) => !expectedSet.has(a)).sort();
      if (missing.length) critical('signer_missing', { accounts: missing });
      if (unexpected.length) critical('unexpected_signer', { accounts: unexpected });
      for (const e of expected) {
        const actual = signers.find((s) => s.account === e.account);
        if (actual && e.weight !== null && actual.weight !== e.weight) {
          critical('signer_weight_drift', { account: e.account, expected: e.weight, actual: actual.weight });
        }
      }
    }
    if (signerQuorum !== null) {
      const total = signers.reduce((sum, s) => sum + (Number.isSafeInteger(s.weight) ? s.weight : 0), 0);
      if (total < signerQuorum) critical('quorum_unreachable', { total_weight: total, quorum: signerQuorum });
      if (signers.some((s) => Number.isSafeInteger(s.weight) && s.weight >= signerQuorum)) critical('single_signer_can_meet_quorum');
    }
  }
  const severity = worstSeverity(alerts.map((a) => a.severity));
  return {
    severity,
    healthy: severity === 'ok',
    account,
    master_key_disabled: masterDisabled,
    signer_quorum: signerQuorum,
    signers: signers.map((s) => ({ account: s.account, weight: s.weight })).sort((a, b) => (a.account < b.account ? -1 : 1)),
    alerts,
  };
}

/** Read-only: validated account_info with signer lists for evaluateOracleAccountHealth. */
async function fetchOracleAccountState(client, account) {
  if (typeof account !== 'string' || !CLASSIC_ADDRESS_RE.test(account)) throw new Error('account must be a classic XRPL address');
  const response = await client.request({
    command: 'account_info', account, ledger_index: 'validated', signer_lists: true, api_version: 2,
  });
  const result = response.result;
  return {
    accountInfo: { account_data: result.account_data, account_flags: result.account_flags },
    signerLists: result.signer_lists || result.account_data?.signer_lists || [],
    validatedLedger: Number.isSafeInteger(result.ledger_index) ? result.ledger_index : null,
  };
}

/** Read-only: every Escrow entry funded by owner (account_objects, paginated, validated). */
async function fetchOwnedEscrows(client, owner, { maxPages = 100 } = {}) {
  if (typeof owner !== 'string' || !CLASSIC_ADDRESS_RE.test(owner)) throw new Error('owner must be a classic XRPL address');
  const escrows = [];
  let marker;
  for (let page = 0; page < maxPages; page += 1) {
    const response = await client.request({
      command: 'account_objects', account: owner, type: 'escrow', ledger_index: 'validated', limit: 400,
      ...(marker === undefined ? {} : { marker }),
    });
    for (const entry of response.result?.account_objects || []) {
      if (entry.LedgerEntryType === 'Escrow' && entry.Account === owner) {
        escrows.push({ index: String(entry.index).toUpperCase(), Account: entry.Account, CancelAfter: entry.CancelAfter });
      }
    }
    marker = response.result?.marker;
    if (marker === undefined) return escrows;
  }
  throw new Error('too many escrow pages');
}

const SAFE_DETAIL_KEYS = new Set(['expected', 'actual', 'accounts', 'account', 'regular_key', 'total_weight', 'quorum']);

function safeDetail(detail) {
  if (!detail || typeof detail !== 'object') return undefined;
  const out = {};
  for (const [k, v] of Object.entries(detail)) {
    if (!SAFE_DETAIL_KEYS.has(k)) continue;
    if (Array.isArray(v)) out[k] = v.filter((x) => typeof x === 'string' && CLASSIC_ADDRESS_RE.test(x));
    else if (typeof v === 'number' || v === null) out[k] = v;
    else if (typeof v === 'string' && CLASSIC_ADDRESS_RE.test(v)) out[k] = v;
  }
  return Object.keys(out).length ? out : undefined;
}

/**
 * Secret-free alert payload for an uptime monitor or webhook router. Only whitelisted
 * fields (codes, severities, public XRPL addresses, numbers, timestamps) are copied.
 * @param {{ operational?: object, escrowExpiry?: object, oracleHealth?: object|object[],
 *   nowMs?: number, codeHash?: string }} snapshot
 * @returns {{ policy: string, severity: 'ok'|'warning'|'critical', alerts: object[],
 *   checked_at: string, code_version: string|null }}
 */
function buildAlertPayload(snapshot = {}) {
  const alerts = [];
  const op = snapshot.operational?.body || snapshot.operational;
  if (op && typeof op === 'object') {
    for (const code of Array.isArray(op.degraded_by) ? op.degraded_by : []) {
      if (typeof code === 'string') alerts.push({ source: 'operational', code, severity: 'critical' });
    }
    if (op.status && op.status !== 'ok' && !(op.degraded_by || []).length) {
      alerts.push({ source: 'operational', code: 'operational_degraded', severity: 'critical' });
    }
  }
  const esc = snapshot.escrowExpiry;
  if (esc && Array.isArray(esc.escrows)) {
    for (const e of esc.escrows) {
      if (e.severity === 'ok') continue;
      alerts.push({
        source: 'escrow_expiry',
        code: e.status === 'invalid' ? (e.reason || 'escrow_invalid') : `escrow_${e.status}`,
        severity: SEVERITY_RANK[e.severity] !== undefined ? e.severity : 'critical',
        subject: {
          escrow_id: typeof e.id === 'string' && /^[A-F0-9]{64}$/i.test(e.id) ? e.id.toUpperCase() : null,
          owner: typeof e.owner === 'string' && CLASSIC_ADDRESS_RE.test(e.owner) ? e.owner : null,
          offer_sequence: Number.isSafeInteger(e.offer_sequence) ? e.offer_sequence : null,
          seconds_remaining: Number.isSafeInteger(e.seconds_remaining) ? e.seconds_remaining : null,
        },
      });
    }
  } else if (esc !== undefined) {
    alerts.push({ source: 'escrow_expiry', code: 'escrow_snapshot_invalid', severity: 'critical' });
  }
  const oracles = snapshot.oracleHealth === undefined ? []
    : Array.isArray(snapshot.oracleHealth) ? snapshot.oracleHealth : [snapshot.oracleHealth];
  for (const o of oracles) {
    if (!o || !Array.isArray(o.alerts)) {
      alerts.push({ source: 'oracle_health', code: 'oracle_snapshot_invalid', severity: 'critical' });
      continue;
    }
    for (const a of o.alerts) {
      const detail = safeDetail(a.detail);
      alerts.push({
        source: 'oracle_health',
        code: typeof a.code === 'string' ? a.code : 'oracle_alert',
        severity: SEVERITY_RANK[a.severity] !== undefined ? a.severity : 'critical',
        subject: { account: typeof o.account === 'string' && CLASSIC_ADDRESS_RE.test(o.account) ? o.account : null },
        ...(detail ? { detail } : {}),
      });
    }
  }
  const codeHash = snapshot.codeHash;
  const nowMs = Number.isFinite(snapshot.nowMs) ? snapshot.nowMs : Date.now();
  const payload = {
    policy: 'verichar/monitoring-alert/v1',
    severity: worstSeverity(alerts.map((a) => a.severity)),
    alerts,
    checked_at: new Date(nowMs).toISOString(),
    code_version: typeof codeHash === 'string' && /^[a-fA-F0-9]{7,64}$/.test(codeHash) ? codeHash.slice(0, 7).toLowerCase() : null,
  };
  assertNoSecretKeys(payload, 'alert');
  return payload;
}


// Non-sensitive operational telemetry counters (event counts only; never stores addresses, EINs, or secrets).
const PROTOCOL_COUNTER_KEYS = Object.freeze([
  'credential_window_too_short',
  'credential_not_accepted',
  'shipping_cutoff_reached',
  'shipment_delayed_in_transit',
  'rollover_prompt_triggered',
]);
const protocolCounters = Object.fromEntries(PROTOCOL_COUNTER_KEYS.map((k) => [k, 0]));

function recordProtocolCounter(name) {
  if (Object.prototype.hasOwnProperty.call(protocolCounters, name)) {
    protocolCounters[name] += 1;
    return protocolCounters[name];
  }
  return 0;
}

function getProtocolCounters() {
  return { ...protocolCounters };
}

function resetProtocolCounters() {
  for (const k of PROTOCOL_COUNTER_KEYS) protocolCounters[k] = 0;
}

module.exports = {
  recordProtocolCounter,
  getProtocolCounters,
  resetProtocolCounters,
  POLICY,
  RIPPLE_EPOCH_UNIX,
  LSF_DISABLE_MASTER,
  evaluateEscrowExpiries,
  evaluateOracleAccountHealth,
  fetchOracleAccountState,
  fetchOwnedEscrows,
  buildAlertPayload,
  DEFAULT_TIMEOUT_MS,
  XRPL_CACHE_MS,
  configPresence,
  createXrplProbe,
  evaluateOperationalStatus,
  classifyRpcNetwork,
};
