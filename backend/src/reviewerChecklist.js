'use strict';

const { isTestnetSandboxEin, TESTNET_SANDBOX_NOTE } = require('./testnetSandboxEin');

/**
 * The VeriChar Verified checklist a reviewer must complete before a charity application
 * can move to `verified`. Every item comes from the published standard
 * (verificationStandards.js charity.verichar_verified, and the homepage Verified tier);
 * nothing here adds a requirement that is not documented there.
 *
 * Three kinds of evidence:
 * - registry:  the latest automated screen (publicRegistryCheck.evaluatePublicRegistries
 *              over the IRS / OFAC snapshots in Postgres) must pass that check. The screen
 *              must be recent and have every dataset loaded, or the item is incomplete.
 * - wallet:    a successful Charity Portal sign-in, which is the wallet-ownership proof
 *              bound to the application's EIN, XRPL account, domain, and a one-time nonce.
 * - manual:    the reviewer records a result, an https evidence link, and a note. Each
 *              record keeps the reviewer id and timestamp in the append-only trail.
 *
 * Pure: same inputs, same result. A pass here is VeriChar's own review of dated public
 * records. It is not an IRS determination, a legal sanctions clearance, or a tax receipt.
 */

const SCREENING_MAX_AGE_DAYS = 7;
const NOTE_MAX = 2000;
const URL_MAX = 500;

const CHECKLIST = Object.freeze([
  {
    key: 'eo_bmf',
    kind: 'registry',
    label: 'IRS EO BMF: listed under this EIN with subsection 03 (501(c)(3))',
    standard: 'checks.eo_bmf',
    reasons: ['eo_bmf_not_found', 'eo_bmf_not_501c3'],
  },
  {
    key: 'pub78',
    kind: 'registry',
    label: 'IRS Publication 78: eligible to receive deductible contributions',
    standard: 'checks.pub78',
    reasons: ['pub78_not_listed'],
  },
  {
    key: 'auto_revocation',
    kind: 'registry',
    label: 'Not on the IRS Automatic Revocation list (reinstatements respected)',
    standard: 'checks.auto_revocation',
    reasons: ['irs_auto_revoked'],
  },
  {
    key: 'ofac',
    kind: 'registry',
    label: 'OFAC SDN screen clear: legal name and XRPL account',
    standard: 'checks.ofac',
    reasons: ['ofac_sdn_name_match', 'ofac_sdn_xrpl_address_match'],
  },
  {
    key: 'wallet',
    kind: 'wallet',
    label: 'XRPL wallet-ownership proof bound to the EIN and account (Charity Portal sign-in)',
    standard: 'checks.wallet / requests.xrpl_account',
  },
  {
    key: 'legal_name',
    kind: 'manual',
    label: 'Legal name matches the IRS record exactly',
    standard: 'requests.legal_name',
    results: ['pass'],
  },
  {
    key: 'website_domain',
    kind: 'manual',
    label: 'Official website: domain control shown by a DNS TXT or /.well-known/ token',
    standard: 'requests.website / checks.domain',
    results: ['pass'],
  },
  {
    key: 'state_ag_registration',
    kind: 'manual',
    label: 'State attorney general charitable-solicitation registration (or documented exemption)',
    standard: 'requests.state_registration / checks.state',
    results: ['pass', 'exempt'],
  },
  {
    key: 'sos_good_standing',
    kind: 'manual',
    label: 'Secretary of State good standing',
    standard: 'requests.state_registration / checks.state',
    results: ['pass'],
  },
  {
    key: 'form_990',
    kind: 'manual',
    label: 'Most recent Form 990, 990-EZ, 990-PF, or 990-N reviewed and current',
    standard: 'requests.filings / checks.form_990',
    results: ['pass'],
  },
  {
    key: 'officer_contact',
    kind: 'manual',
    label: 'Authorized officer contact confirmed',
    standard: 'requests.contact',
    results: ['pass'],
  },
].map((item) => Object.freeze({ ...item, reasons: item.reasons && Object.freeze(item.reasons), results: item.results && Object.freeze(item.results) })));

const MANUAL_KEYS = Object.freeze(CHECKLIST.filter((i) => i.kind === 'manual').map((i) => i.key));
const MANUAL_RESULTS = Object.freeze(['pass', 'fail', 'exempt']);
// Identity data problems make every registry item unusable.
const IDENTITY_REASONS = Object.freeze(['invalid_ein', 'invalid_legal_name', 'invalid_xrpl_address']);

class ChecklistInputError extends Error {
  constructor(code, field) {
    super(code);
    this.name = 'ChecklistInputError';
    this.code = code;
    this.field = field;
  }
}

function plainText(value, field, max, { required = true } = {}) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new ChecklistInputError('missing_field', field);
    return '';
  }
  if (typeof value !== 'string') throw new ChecklistInputError('invalid_field', field);
  const text = value.trim();
  if (required && text.length < 3) throw new ChecklistInputError('missing_field', field);
  if (text.length > max) throw new ChecklistInputError('field_too_long', field);
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text)) throw new ChecklistInputError('invalid_field', field);
  return text;
}

function evidenceUrl(value) {
  const text = plainText(value, 'evidenceUrl', URL_MAX);
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new ChecklistInputError('invalid_evidence_url', 'evidenceUrl');
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || !parsed.hostname.includes('.')) {
    throw new ChecklistInputError('invalid_evidence_url', 'evidenceUrl');
  }
  return parsed.toString();
}

/** Validate a reviewer's manual check record. Unknown fields are refused. */
function validateManualCheck(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new ChecklistInputError('invalid_body');
  for (const key of Object.keys(body)) {
    if (!['item', 'result', 'evidenceUrl', 'note'].includes(key)) throw new ChecklistInputError('unknown_field', key);
  }
  if (!MANUAL_KEYS.includes(body.item)) throw new ChecklistInputError('invalid_item', 'item');
  if (!MANUAL_RESULTS.includes(body.result)) throw new ChecklistInputError('invalid_result', 'result');
  const item = CHECKLIST.find((i) => i.key === body.item);
  if (body.result === 'exempt' && !item.results.includes('exempt')) throw new ChecklistInputError('invalid_result', 'result');
  return {
    item: body.item,
    result: body.result,
    evidenceUrl: evidenceUrl(body.evidenceUrl),
    note: plainText(body.note, 'note', NOTE_MAX),
  };
}

function validateNote(value, { required }) {
  return plainText(value, 'note', NOTE_MAX, { required });
}

function iso(value) {
  if (!value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/**
 * @param {object} input
 * @param {{ createdAt, reasons: string[], datasetProblems?: string[], checks?: object }|null} input.screening
 * @param {{ at, account }|null} input.walletProof
 * @param {string|null} input.applicationAccount classic address on the application
 * @param {Object<string, { result, evidenceUrl, note?, reviewerId, createdAt }>} input.manualChecks latest per item
 * @param {number} input.nowMs
 */
function evaluateChecklist({ screening, walletProof, applicationAccount, manualChecks = {}, nowMs, ein = null, network = undefined }) {
  // Testnet-only sandbox EIN: the four automatic registry checks pass on Testnet only.
  const sandbox = isTestnetSandboxEin(ein, network);
  const screeningAgeDays = screening?.createdAt ? (nowMs - new Date(screening.createdAt).getTime()) / 86_400_000 : null;
  let screeningState = 'ok';
  if (!screening) screeningState = 'screening_required';
  else if ((screening.datasetProblems || []).length || (screening.reasons || []).some((r) => r.startsWith('dataset_'))) {
    screeningState = 'datasets_not_loaded';
  } else if (screeningAgeDays > SCREENING_MAX_AGE_DAYS || screeningAgeDays < -0.01) screeningState = 'screening_stale';
  else if ((screening.reasons || []).some((r) => IDENTITY_REASONS.includes(r))) screeningState = 'identity_data_invalid';

  const items = CHECKLIST.map((item) => {
    const base = { key: item.key, kind: item.kind, label: item.label, standard: item.standard };
    if (item.kind === 'registry') {
      if (sandbox) {
        return { ...base, status: 'complete', detail: 'testnet_sandbox', sandboxNote: TESTNET_SANDBOX_NOTE, recordedAt: iso(screening?.createdAt) };
      }
      if (screeningState !== 'ok') return { ...base, status: 'incomplete', detail: screeningState, recordedAt: iso(screening?.createdAt) };
      const hits = (screening.reasons || []).filter((r) => item.reasons.includes(r));
      return {
        ...base,
        status: hits.length ? 'failed' : 'complete',
        detail: hits.length ? hits.join(',') : 'pass',
        recordedAt: iso(screening.createdAt),
        reviewerId: screening.reviewerId || null,
      };
    }
    if (item.kind === 'wallet') {
      const matches = walletProof?.at && walletProof.account && applicationAccount && walletProof.account === applicationAccount;
      return {
        ...base,
        status: matches ? 'complete' : 'incomplete',
        detail: matches ? 'portal_sign_in' : 'charity_has_not_signed_in',
        recordedAt: matches ? iso(walletProof.at) : null,
      };
    }
    const record = manualChecks[item.key];
    if (!record) return { ...base, status: 'incomplete', detail: 'not_recorded', recordedAt: null };
    const ok = item.results.includes(record.result) && typeof record.evidenceUrl === 'string' && record.evidenceUrl.startsWith('https://');
    return {
      ...base,
      status: ok ? 'complete' : (record.result === 'fail' ? 'failed' : 'incomplete'),
      detail: record.result,
      evidenceUrl: record.evidenceUrl || null,
      recordedAt: iso(record.createdAt),
      reviewerId: record.reviewerId || null,
    };
  });
  const missing = items.filter((i) => i.status !== 'complete').map((i) => i.key);
  return {
    complete: missing.length === 0,
    missing,
    screeningState,
    screeningMaxAgeDays: SCREENING_MAX_AGE_DAYS,
    items,
    note: 'VeriChar review of dated public records. Not an IRS determination, a legal sanctions clearance, or a tax receipt.',
  };
}

module.exports = {
  CHECKLIST,
  MANUAL_KEYS,
  MANUAL_RESULTS,
  SCREENING_MAX_AGE_DAYS,
  ChecklistInputError,
  validateManualCheck,
  validateNote,
  evaluateChecklist,
};
