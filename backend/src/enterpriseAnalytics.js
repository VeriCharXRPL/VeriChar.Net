'use strict';

/**
 * Corporate & Enterprise Analytics: the verifiable report schema and a stateless proof-
 * bundle builder. Read-only and non-custodial.
 *
 * Whitepaper v0.9 §5: giving is free for donors, charities, and vendors; Enterprise SaaS
 * (audit-ready CSR / impact reporting, compliance workflows, exports) is the revenue model.
 * This module is the honest backbone of that offer:
 *   - ANALYTICS_SCHEMA describes every field of a report line and where it can be checked
 *     on the XRP Ledger. It contains no metrics: giving is not live, so there is nothing
 *     real to count, and VeriChar does not publish invented numbers.
 *   - buildProofBundle() turns a caller's own list of escrow references into a
 *     deterministic JSON + CSV bundle that maps each amount from the corporate wallet to
 *     an EscrowCreate and then an EscrowFinish (vendor paid) or an EscrowCancel (returned).
 *     It refuses personal data and secrets, makes no network calls, and stores nothing.
 *     Every hash can be re-checked by anyone with the XRPL `tx` method.
 *
 * Checked against xrpl.org: escrow transactions and the `tx` method, Memos common field,
 * Credentials (XLS-70), transaction hashes (64 hex characters).
 */

const xrpl = require('xrpl');
const { assertNoSecretKeys, hashCanonical } = require('./auditMemo');
const { VENDOR_TIERS } = require('./applicationData');
const { CREDENTIAL_TYPE } = require('./organizationCredential');

const VERSION = 1;
const POLICY = 'verichar/enterprise-proof-bundle/v1';
const STATES = Object.freeze(['locked', 'released', 'returned']);
const { NETWORK, NETWORK_CONFIG } = require('./config');
// Proof links follow the deployment's fail-closed NETWORK switch (config.js), never a hardcoded network.
const EXPLORER = NETWORK_CONFIG.explorer + 'transactions/';
const TX_HASH_RE = /^[A-F0-9]{64}$/;
const HASH_RE = /^[a-f0-9]{64}$/;
const REF_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const DROPS_RE = /^(0|[1-9]\d{0,17})$/;
const VALUE_RE = /^(0|[1-9]\d{0,15})(\.\d{1,15})?$/;
const CURRENCY_RE = /^([A-Z0-9]{3}|[A-F0-9]{40})$/;
const MEMO_EVENT_RE = /^verichar\/[a-z0-9-]{1,40}$/;
const SCALE = 15;
const MAX_LINES = 500;
// Keys that would carry personal data. Proof bundles hold ledger references and hashes only.
const PII_KEYS = new Set([
  'name', 'email', 'phone', 'address', 'street', 'ein', 'ssn', 'tin', 'taxid', 'tax_id', 'dob',
  'birthdate', 'employee_name', 'employee_email', 'donor_name', 'contact', 'contactname', 'contactemail',
]);

const deepFreeze = (o) => {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o)) deepFreeze(v);
  }
  return o;
};

const field = (type, description, verify) => ({ type, description, verify_on_xrpl: verify });

const ANALYTICS_SCHEMA = deepFreeze({
  version: VERSION,
  policy: POLICY,
  network: NETWORK,
  giving_live: false,
  pricing_note: 'Giving is free for donors, charities, and vendors (0% VeriChar fee). Enterprise analytics is the paid, transparent revenue model.',
  live_metrics: null,
  live_metrics_note: 'No live metrics are published. Giving is not live, so any number shown before launch would be invented.',
  capabilities: [
    {
      id: 'esg_csr_impact_reporting',
      title: 'Cryptographically verifiable ESG / CSR impact reporting',
      status: 'implemented_testnet',
      detail: 'Every grant or matched gift links to its EscrowCreate, EscrowFinish, or EscrowCancel transaction hashes and hash-only verichar/* audit memos. buildProofBundle() is implemented and tested; the hosted portal is on the roadmap.',
    },
    {
      id: 'credential_audit_trail',
      title: 'Real-time compliance and credential audit trail',
      status: 'implemented_testnet',
      detail: `Status of each recipient charity's and vendor's XRPL Credential (type ${CREDENTIAL_TYPE}), its expiration, and any CredentialDelete auto-revocation, read from one validated ledger (credentialLifecycle.js). Screening evidence is the dataset hashes (IRS EO BMF, Pub 78, auto-revocation, OFAC SDN, SAM.gov exclusions) in the audit memo.`,
    },
    {
      id: 'board_auditor_exports',
      title: 'Board- and auditor-ready exports',
      status: 'implemented_testnet',
      detail: 'Deterministic JSON and CSV proof bundles mapping each amount from the corporate wallet to verified vendor delivery or return. Zero PII; the bundle hash lets an auditor confirm nothing changed.',
    },
    {
      id: 'employee_giving_matching',
      title: 'Employee giving and matching programs',
      status: 'roadmap',
      detail: 'The company matches with its own conditional escrow to the same vendor. Delivery must be verified for 100% of the match; an undelivered need returns the match automatically after CancelAfter. Employees appear only as a salted hash reference chosen by the company.',
    },
    {
      id: 'hosted_portal',
      title: 'Hosted enterprise portal and API access',
      status: 'roadmap',
      detail: 'Not live. Join the early-access waitlist as a corporation.',
    },
  ],
  report_line: {
    line_ref: field('string ≤64 [A-Za-z0-9._:-]', 'Company-internal grant or match reference. Must not contain personal data.', null),
    program: field('"grant" | "employee_match" | "employee_gift"', 'Kind of gift.', null),
    employee_ref_hash: field('64 lowercase hex | null', 'Salted SHA-256 the company computes. Never a name or email.', null),
    need_hash: field('64 lowercase hex', 'SHA-256 of the canonical need listing (item, quantity, price, vendor).', 'Matches the verichar/escrow-create memo data hash.'),
    charity_account: field('classic XRPL address', 'Charity that listed the need. Receives nothing.', 'Credential entry (ledger_entry credential).'),
    vendor_account: field('classic XRPL address', 'Escrow Destination. The only account that can be paid.', 'Escrow Destination field.'),
    vendor_tier: field('"oracle_integrated" | "proof_of_delivery"', 'How delivery was confirmed.', 'verichar/vendor-* memo.'),
    amount: field('{ currency: "XRP", drops } | { currency, issuer, value }', 'Escrowed amount (XRP in drops, or an issued token such as RLUSD under TokenEscrow).', 'EscrowCreate Amount.'),
    escrow: field('{ owner, sequence, create_tx, finish_tx, cancel_tx }', 'Donor/corporate escrow and its outcome.', 'tx method on each hash; Escrow ledger entry while locked.'),
    state: field('"locked" | "released" | "returned"', 'Derived: released needs finish_tx, returned needs cancel_tx, never both.', 'EscrowFinish or EscrowCancel validated result.'),
    audit_memos: field('[{ event: "verichar/<event>", data_hash }]', 'Hash-only memos attached to the transactions.', 'Memos field on each transaction.'),
  },
  totals: 'Per currency: locked, released (paid to vendors), returned (back to the giver).',
  exports: ['application/json', 'text/csv'],
  guarantees: [
    'Read-only and stateless: nothing is stored, signed, or submitted.',
    'Zero PII: personal-data keys and secret keys are rejected.',
    'Testnet only until every Mainnet readiness gate is signed off.',
  ],
});

class ProofBundleError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ProofBundleError';
  }
}
const fail = (m) => { throw new ProofBundleError(m); };

function assertNoPii(value, path = 'bundle') {
  if (value === null || typeof value !== 'object') return;
  if (Array.isArray(value)) { value.forEach((v, i) => assertNoPii(v, `${path}[${i}]`)); return; }
  for (const key of Object.keys(value)) {
    if (PII_KEYS.has(key.toLowerCase())) fail(`personal data not accepted: ${path}.${key}`);
    assertNoPii(value[key], `${path}.${key}`);
  }
}

function toScaled(value) {
  const [whole, frac = ''] = value.split('.');
  return BigInt(whole) * 10n ** BigInt(SCALE) + BigInt((frac + '0'.repeat(SCALE)).slice(0, SCALE));
}
function fromScaled(n) {
  const s = n.toString().padStart(SCALE + 1, '0');
  const whole = s.slice(0, -SCALE);
  const frac = s.slice(-SCALE).replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole;
}

function txHash(value, where) {
  if (value == null) return null;
  if (typeof value !== 'string' || !TX_HASH_RE.test(value.toUpperCase())) fail(`invalid transaction hash: ${where}`);
  return value.toUpperCase();
}

function normalizeLine(raw, i) {
  const at = `lines[${i}]`;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail(`${at} must be an object`);
  if (typeof raw.line_ref !== 'string' || !REF_RE.test(raw.line_ref)) fail(`${at}.line_ref invalid`);
  if (!['grant', 'employee_match', 'employee_gift'].includes(raw.program)) fail(`${at}.program invalid`);
  const employeeRef = raw.employee_ref_hash ?? null;
  if (employeeRef !== null && (typeof employeeRef !== 'string' || !HASH_RE.test(employeeRef))) fail(`${at}.employee_ref_hash invalid`);
  if (raw.program !== 'grant' && employeeRef === null) fail(`${at}.employee_ref_hash required for employee programs`);
  if (typeof raw.need_hash !== 'string' || !HASH_RE.test(raw.need_hash)) fail(`${at}.need_hash invalid`);
  for (const k of ['charity_account', 'vendor_account']) {
    if (typeof raw[k] !== 'string' || !xrpl.isValidClassicAddress(raw[k])) fail(`${at}.${k} invalid`);
  }
  if (!VENDOR_TIERS.has(raw.vendor_tier)) fail(`${at}.vendor_tier invalid`);

  const a = raw.amount;
  let amount;
  if (!a || typeof a !== 'object') fail(`${at}.amount invalid`);
  if (a.currency === 'XRP') {
    if (typeof a.drops !== 'string' || !DROPS_RE.test(a.drops) || a.drops === '0') fail(`${at}.amount.drops invalid`);
    amount = { currency: 'XRP', drops: a.drops };
  } else {
    if (typeof a.currency !== 'string' || !CURRENCY_RE.test(a.currency) || a.currency === 'XRP') fail(`${at}.amount.currency invalid`);
    if (typeof a.issuer !== 'string' || !xrpl.isValidClassicAddress(a.issuer)) fail(`${at}.amount.issuer invalid`);
    if (typeof a.value !== 'string' || !VALUE_RE.test(a.value) || toScaled(a.value) === 0n) fail(`${at}.amount.value invalid`);
    amount = { currency: a.currency, issuer: a.issuer, value: a.value };
  }

  const e = raw.escrow;
  if (!e || typeof e !== 'object') fail(`${at}.escrow invalid`);
  if (typeof e.owner !== 'string' || !xrpl.isValidClassicAddress(e.owner)) fail(`${at}.escrow.owner invalid`);
  if (!Number.isInteger(e.sequence) || e.sequence < 1 || e.sequence > 0xFFFFFFFF) fail(`${at}.escrow.sequence invalid`);
  const escrow = {
    owner: e.owner,
    sequence: e.sequence,
    create_tx: txHash(e.create_tx, `${at}.escrow.create_tx`),
    finish_tx: txHash(e.finish_tx, `${at}.escrow.finish_tx`),
    cancel_tx: txHash(e.cancel_tx, `${at}.escrow.cancel_tx`),
  };
  if (!escrow.create_tx) fail(`${at}.escrow.create_tx required`);
  if (escrow.finish_tx && escrow.cancel_tx) fail(`${at}.escrow cannot be both finished and cancelled`);
  if (e.owner === raw.vendor_account) fail(`${at}.escrow.owner must not be the vendor`);
  const state = escrow.finish_tx ? 'released' : escrow.cancel_tx ? 'returned' : 'locked';

  const memos = raw.audit_memos ?? [];
  if (!Array.isArray(memos) || memos.length > 16) fail(`${at}.audit_memos invalid`);
  const auditMemos = memos.map((m, j) => {
    if (!m || typeof m.event !== 'string' || !MEMO_EVENT_RE.test(m.event)
      || typeof m.data_hash !== 'string' || !HASH_RE.test(m.data_hash)) fail(`${at}.audit_memos[${j}] invalid`);
    return { event: m.event, data_hash: m.data_hash };
  });

  return {
    line_ref: raw.line_ref,
    program: raw.program,
    employee_ref_hash: employeeRef,
    need_hash: raw.need_hash,
    charity_account: raw.charity_account,
    vendor_account: raw.vendor_account,
    vendor_tier: raw.vendor_tier,
    amount,
    escrow,
    state,
    audit_memos: auditMemos,
    explorer: Object.fromEntries(['create_tx', 'finish_tx', 'cancel_tx']
      .filter((k) => escrow[k]).map((k) => [k, `${EXPLORER}${escrow[k]}`])),
  };
}

const csvCell = (v) => {
  const s = v == null ? '' : String(v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

const CSV_COLUMNS = Object.freeze([
  'line_ref', 'program', 'employee_ref_hash', 'need_hash', 'charity_account', 'vendor_account', 'vendor_tier',
  'currency', 'issuer', 'amount', 'state', 'escrow_owner', 'escrow_sequence', 'create_tx', 'finish_tx', 'cancel_tx',
]);

/**
 * Build a deterministic, PII-free proof bundle from the caller's own escrow references.
 * @param {{ organization_ref: string, period: { from: string, to: string }, lines: object[] }} input
 */
function buildProofBundle(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) fail('input must be an object');
  try { assertNoSecretKeys(input, 'bundle'); } catch { fail('secret fields not accepted'); }
  assertNoPii(input);
  if (typeof input.organization_ref !== 'string' || !REF_RE.test(input.organization_ref)) fail('organization_ref invalid');
  const from = input.period?.from;
  const to = input.period?.to;
  const dateRe = /^\d{4}-\d{2}-\d{2}$/;
  if (!dateRe.test(from || '') || !dateRe.test(to || '') || Number.isNaN(Date.parse(from)) || Number.isNaN(Date.parse(to)) || from > to) {
    fail('period invalid');
  }
  if (!Array.isArray(input.lines) || input.lines.length === 0 || input.lines.length > MAX_LINES) fail(`lines must hold 1-${MAX_LINES} entries`);
  const lines = input.lines.map(normalizeLine);
  const seen = new Set();
  for (const l of lines) {
    const key = `${l.escrow.owner}:${l.escrow.sequence}`;
    if (seen.has(key)) fail(`duplicate escrow ${key}`);
    seen.add(key);
  }
  lines.sort((x, y) => (x.line_ref < y.line_ref ? -1 : x.line_ref > y.line_ref ? 1 : 0));

  const sums = new Map();
  for (const l of lines) {
    const key = l.amount.currency === 'XRP' ? 'XRP' : `${l.amount.currency}.${l.amount.issuer}`;
    if (!sums.has(key)) sums.set(key, { locked: 0n, released: 0n, returned: 0n, count: 0 });
    const s = sums.get(key);
    s[l.state] += l.amount.currency === 'XRP' ? BigInt(l.amount.drops) : toScaled(l.amount.value);
    s.count += 1;
  }
  const totals = [...sums.keys()].sort().map((key) => {
    const s = sums.get(key);
    const fmt = key === 'XRP' ? (n) => n.toString() : fromScaled;
    return {
      asset: key,
      unit: key === 'XRP' ? 'drops' : 'value',
      lines: s.count,
      locked: fmt(s.locked),
      released_to_vendors: fmt(s.released),
      returned_to_giver: fmt(s.returned),
    };
  });
  const byState = Object.fromEntries(STATES.map((st) => [st, lines.filter((l) => l.state === st).length]));
  const body = {
    policy: POLICY,
    v: VERSION,
    network: NETWORK,
    organization_ref: input.organization_ref,
    period: { from, to },
    lines,
    totals,
    by_state: byState,
  };
  const csv = [CSV_COLUMNS.join(','), ...lines.map((l) => [
    l.line_ref, l.program, l.employee_ref_hash, l.need_hash, l.charity_account, l.vendor_account, l.vendor_tier,
    l.amount.currency, l.amount.issuer || '', l.amount.currency === 'XRP' ? l.amount.drops : l.amount.value, l.state,
    l.escrow.owner, l.escrow.sequence, l.escrow.create_tx, l.escrow.finish_tx, l.escrow.cancel_tx,
  ].map(csvCell).join(','))].join('\n');
  return {
    ...body,
    bundle_hash: hashCanonical(body),
    csv,
    stored: false,
    signed_by_verichar: false,
    note: 'Re-check every transaction hash with the XRPL tx method. This bundle is a proof index, not a tax receipt or an audit opinion.',
  };
}

function getAnalyticsSchema() {
  return ANALYTICS_SCHEMA;
}

module.exports = {
  VERSION,
  POLICY,
  STATES,
  CSV_COLUMNS,
  ANALYTICS_SCHEMA,
  ProofBundleError,
  buildProofBundle,
  getAnalyticsSchema,
};
