'use strict';

/**
 * The published VeriChar oracle rule book: load, validate, fingerprint, and render.
 *
 * The rule book lives in the public repo at oracle-rules/<version>.json (the source of
 * truth) with a generated, human-readable oracle-rules/<version>.md beside it. Its
 * fingerprint (rulesHash) is SHA-256 of the exact bytes of the JSON file. The file must
 * be written as JSON.stringify(book, null, 2) plus a newline, so anyone can rebuild the
 * same bytes and the same hash from the parsed rules.
 *
 * Rules never change silently: a change is a new version file. A version is in force
 * only after VeriChar's published log account anchors its rulesHash with a
 * verichar/oracle-rules memo (oracleMemo.js).
 *
 * CLI:
 *   node src/oracleRuleBook.js check   validate every version and check the .md files are current
 *   node src/oracleRuleBook.js write   regenerate the .md files from the .json files
 */

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

const RULE_BOOK_DIR = path.join(__dirname, '..', '..', 'oracle-rules');
const RULE_BOOK_SCHEMA = 'verichar-oracle-rule-book/1';
const VERSION_RE = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;
const RULE_COUNT = 37;
const GROUPS = Object.freeze(['gift', 'signers', 'evidence', 'invoice', 'decision', 'release']);
const STAGES = Object.freeze(['proof', 'decision', 'release']);
const WHERE = Object.freeze(['ledger', 'server', 'device', 'charity']);
const STATUSES = Object.freeze(['active', 'pending', 'attestation']);
const BOOK_STATUSES = Object.freeze(['draft', 'published', 'retired']);
const CODE_RE = /^[a-z][a-z0-9_]{2,47}$/;
const DECISION_RE = /^Q\d{1,2}$/;
const XRPL_DOC_RE = /^https:\/\/xrpl\.org\/[a-z0-9/_.-]+$/;
const INVOICE_TOTAL_POLICIES = Object.freeze(['equal', 'at_most']);

class RuleBookError extends Error {
  constructor(message) {
    super(message);
    this.name = 'RuleBookError';
  }
}
const bad = (message) => { throw new RuleBookError(message); };

const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');
const isStringArray = (v) => Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === 'string' && s.length > 0);
const subsetOf = (list, allowed) => list.every((x) => allowed.includes(x)) && new Set(list).size === list.length;

/** The exact bytes a rule book file must have. */
function serializeRuleBook(book) {
  return JSON.stringify(book, null, 2) + '\n';
}

function validateRule(rule, index, seenCodes) {
  const expectedId = 'R' + (index + 1);
  if (!rule || typeof rule !== 'object' || Array.isArray(rule)) bad(expectedId + ' is not an object');
  if (rule.id !== expectedId) bad('rule ' + index + ' must have id ' + expectedId);
  if (!GROUPS.includes(rule.group)) bad(rule.id + ' has an unknown group');
  if (typeof rule.title !== 'string' || rule.title.length < 10 || rule.title.length > 400) bad(rule.id + ' needs a title');
  if (!isStringArray(rule.failCodes)) bad(rule.id + ' needs failCodes');
  for (const code of rule.failCodes) {
    if (!CODE_RE.test(code)) bad(rule.id + ' has a malformed fail code ' + code);
    if (seenCodes.has(code)) bad('fail code ' + code + ' is used by more than one rule');
    seenCodes.add(code);
  }
  if (!isStringArray(rule.where) || !subsetOf(rule.where, WHERE)) bad(rule.id + ' has an unknown "where"');
  if (!isStringArray(rule.stages) || !subsetOf(rule.stages, STAGES)) bad(rule.id + ' has an unknown stage');
  if (!STATUSES.includes(rule.status)) bad(rule.id + ' has an unknown status');
  if (rule.status === 'pending') {
    if (!isStringArray(rule.pendingOn) || !rule.pendingOn.every((q) => DECISION_RE.test(q))) bad(rule.id + ' is pending but names no open decision');
  } else if (rule.pendingOn !== undefined) {
    bad(rule.id + ' is not pending but has pendingOn');
  }
  if (rule.sources !== undefined && (!isStringArray(rule.sources) || !rule.sources.every((u) => XRPL_DOC_RE.test(u)))) {
    bad(rule.id + ' sources must be xrpl.org pages');
  }
  if (rule.note !== undefined && (typeof rule.note !== 'string' || rule.note.length === 0)) bad(rule.id + ' note must be text');
  const allowed = ['id', 'group', 'title', 'failCodes', 'where', 'stages', 'status', 'pendingOn', 'sources', 'note'];
  const extra = Object.keys(rule).filter((k) => !allowed.includes(k));
  if (extra.length) bad(rule.id + ' has unexpected fields: ' + extra.join(', '));
}

/** Strictly validate a parsed rule book. Throws RuleBookError. */
function validateRuleBook(book) {
  if (!book || typeof book !== 'object' || Array.isArray(book)) bad('rule book must be an object');
  if (book.schema !== RULE_BOOK_SCHEMA) bad('unknown rule book schema');
  if (typeof book.version !== 'string' || !VERSION_RE.test(book.version)) bad('version must be MAJOR.MINOR.PATCH with at most 3 digits each');
  if (!BOOK_STATUSES.includes(book.status)) bad('unknown rule book status');
  if (typeof book.statusNote !== 'string' || book.statusNote.length === 0) bad('statusNote is required');
  if (book.network !== 'testnet' && book.network !== 'mainnet') bad('network must be testnet or mainnet');
  if (book.supersedes !== null && (typeof book.supersedes !== 'string' || !VERSION_RE.test(book.supersedes))) bad('supersedes must be null or a version');
  if (typeof book.failClosed !== 'string' || book.failClosed.length === 0) bad('failClosed must be stated');
  const p = book.parameters;
  if (!p || typeof p !== 'object' || Array.isArray(p)) bad('parameters are required');
  if (!Number.isInteger(p.statementLifetimeSeconds) || p.statementLifetimeSeconds < 60 || p.statementLifetimeSeconds > 86400) bad('statementLifetimeSeconds out of range');
  if (!Number.isInteger(p.publishSkewSeconds) || p.publishSkewSeconds < 0 || p.publishSkewSeconds > 300) bad('publishSkewSeconds out of range');
  if (!INVOICE_TOTAL_POLICIES.includes(p.invoiceTotalPolicy)) bad('unknown invoiceTotalPolicy');
  if (typeof p.allowDisputeWithdrawal !== 'boolean') bad('allowDisputeWithdrawal must be true or false');
  for (const key of ['listingCurrencies', 'invoiceKinds', 'deliveryKinds', 'otherKinds', 'fileHashes', 'disputeReasons']) {
    if (!isStringArray(p[key])) bad('parameters.' + key + ' must be a list');
  }
  if (p.fileHashes.join(',') !== 'sha256,sha3-256') bad('fileHashes must be sha256 and sha3-256');
  if (typeof p.confirmAttestation !== 'string' || p.confirmAttestation.length < 10) bad('confirmAttestation is required');
  if (!Array.isArray(book.rules) || book.rules.length !== RULE_COUNT) bad('the rule book must list rules R1 to R' + RULE_COUNT);
  const seenCodes = new Set();
  book.rules.forEach((rule, i) => validateRule(rule, i, seenCodes));
  if (!Array.isArray(book.openDecisions)) bad('openDecisions must be a list');
  const ruleIds = new Set(book.rules.map((r) => r.id));
  for (const d of book.openDecisions) {
    if (!d || !DECISION_RE.test(d.id) || typeof d.topic !== 'string' || !isStringArray(d.affects) || !d.affects.every((id) => ruleIds.has(id))) {
      bad('malformed open decision');
    }
  }
  const decisionIds = new Set(book.openDecisions.map((d) => d.id));
  for (const rule of book.rules) {
    for (const q of rule.pendingOn || []) if (!decisionIds.has(q)) bad(rule.id + ' is pending on ' + q + ', which is not listed in openDecisions');
  }
  if (!isStringArray(book.limits)) bad('limits must be listed');
  return book;
}

function ruleBookPath(version, ext = 'json', dir = RULE_BOOK_DIR) {
  if (typeof version !== 'string' || !VERSION_RE.test(version)) bad('invalid rule book version');
  return path.join(dir, version + '.' + ext);
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const v of Object.values(value)) deepFreeze(v);
  }
  return value;
}

/**
 * Load and verify one rule book version.
 * @returns {{ book: object, bytes: Buffer, rulesHash: string, path: string }}
 */
function loadRuleBook(version, { dir = RULE_BOOK_DIR } = {}) {
  const file = ruleBookPath(version, 'json', dir);
  const bytes = fs.readFileSync(file);
  const text = bytes.toString('utf8');
  let book;
  try {
    book = JSON.parse(text);
  } catch {
    bad('rule book ' + version + ' is not JSON');
  }
  validateRuleBook(book);
  if (book.version !== version) bad('rule book file ' + version + ' names version ' + book.version);
  if (serializeRuleBook(book) !== text) bad('rule book ' + version + ' is not in canonical layout (JSON.stringify(book, null, 2) + newline)');
  return { book: deepFreeze(book), bytes, rulesHash: sha256Hex(bytes), path: file };
}

function listRuleBookVersions({ dir = RULE_BOOK_DIR } = {}) {
  return fs.readdirSync(dir)
    .filter((f) => f.endsWith('.json'))
    .map((f) => f.slice(0, -5))
    .filter((v) => VERSION_RE.test(v))
    .sort((a, b) => {
      const pa = a.split('.').map(Number);
      const pb = b.split('.').map(Number);
      return pa[0] - pb[0] || pa[1] - pb[1] || pa[2] - pb[2];
    });
}

const GROUP_TITLES = Object.freeze({
  gift: 'The gift on the ledger',
  signers: 'Who signed',
  evidence: 'The evidence bundle',
  invoice: 'The invoice summary against the need',
  decision: "The charity's decision",
  release: 'Release',
});
const STATUS_LABELS = Object.freeze({ active: 'Active', pending: 'Not built yet (fails closed)', attestation: 'Signed attestation' });
const BT = String.fromCharCode(96);
const code = (text) => BT + text + BT;
const cell = (text) => String(text).replace(/\|/g, '\\|').replace(/\n/g, ' ');

/** The generated, human-readable copy of a rule book. */
function renderRuleBookMarkdown(book, rulesHash) {
  const lines = [];
  lines.push('# VeriChar oracle rule book ' + book.version);
  lines.push('');
  lines.push('<!-- Generated from ' + book.version + '.json by backend/src/oracleRuleBook.js. Do not edit by hand. -->');
  lines.push('');
  lines.push('- Status: **' + book.status + '**. ' + book.statusNote);
  lines.push('- Network: ' + book.network);
  lines.push('- Fingerprint (SHA-256 of ' + code(book.version + '.json') + '): ' + code(rulesHash));
  lines.push('- Supersedes: ' + (book.supersedes || 'none'));
  lines.push('');
  lines.push('**Fail closed.** ' + book.failClosed);
  lines.push('');
  lines.push("Where a rule is checked: **ledger** (read from a validated XRPL ledger), **server** (the VeriChar oracle, open source), **device** (the vendor's or charity's browser, same open-source code), **charity** (a human judgment the charity signs).");
  lines.push('');
  for (const group of GROUPS) {
    const rules = book.rules.filter((r) => r.group === group);
    if (!rules.length) continue;
    lines.push('## ' + GROUP_TITLES[group]);
    lines.push('');
    lines.push('| # | Rule | Fail codes | Where | Stage | Status |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const r of rules) {
      const status = STATUS_LABELS[r.status] + (r.pendingOn ? ' (waits on ' + r.pendingOn.join(', ') + ')' : '');
      lines.push('| ' + [r.id, cell(r.title), r.failCodes.map(code).join(', '), r.where.join(', '), r.stages.join(', '), status].join(' | ') + ' |');
    }
    lines.push('');
    const noted = rules.filter((x) => x.note || x.sources);
    for (const r of noted) {
      const bits = [];
      if (r.note) bits.push(r.note);
      if (r.sources) bits.push('Sources: ' + r.sources.join(', '));
      lines.push('- **' + r.id + ':** ' + bits.join(' '));
    }
    if (noted.length) lines.push('');
  }
  lines.push('## Parameters');
  lines.push('');
  lines.push('| Parameter | Value |');
  lines.push('| --- | --- |');
  for (const [k, v] of Object.entries(book.parameters)) {
    lines.push('| ' + code(k) + ' | ' + cell(Array.isArray(v) ? v.join(', ') : String(v)) + ' |');
  }
  lines.push('');
  lines.push('## Open decisions this version waits on');
  lines.push('');
  lines.push('| Decision | Topic | Rules affected | Draft value |');
  lines.push('| --- | --- | --- | --- |');
  for (const d of book.openDecisions) {
    lines.push('| ' + [d.id, cell(d.topic), d.affects.join(', '), cell(d.draftValue || 'none; the affected rules fail closed until decided')].join(' | ') + ' |');
  }
  lines.push('');
  lines.push('## What these rules cannot check');
  lines.push('');
  for (const l of book.limits) lines.push('- ' + l);
  lines.push('');
  return lines.join('\n');
}

function checkAll({ dir = RULE_BOOK_DIR, write = false } = {}) {
  const versions = listRuleBookVersions({ dir });
  if (!versions.length) bad('no rule book versions found in ' + dir);
  const results = [];
  for (const version of versions) {
    const { book, rulesHash } = loadRuleBook(version, { dir });
    const md = renderRuleBookMarkdown(book, rulesHash);
    const mdPath = ruleBookPath(version, 'md', dir);
    if (write) {
      fs.writeFileSync(mdPath, md);
    } else {
      const current = fs.existsSync(mdPath) ? fs.readFileSync(mdPath, 'utf8') : null;
      if (current !== md) bad(version + '.md is out of date; run: npm run oracle:rules -- write');
    }
    results.push({ version, status: book.status, rulesHash });
  }
  return results;
}

if (require.main === module) {
  const mode = process.argv[2] || 'check';
  if (mode !== 'check' && mode !== 'write') {
    console.error('usage: node src/oracleRuleBook.js [check|write]');
    process.exit(2);
  }
  try {
    for (const r of checkAll({ write: mode === 'write' })) {
      console.log('rule book ' + r.version + ' (' + r.status + ') sha256 ' + r.rulesHash + (mode === 'write' ? ' (md written)' : ' ok'));
    }
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}

module.exports = {
  RULE_BOOK_DIR,
  RULE_BOOK_SCHEMA,
  RULE_COUNT,
  VERSION_RE,
  STAGES,
  INVOICE_TOTAL_POLICIES,
  RuleBookError,
  serializeRuleBook,
  validateRuleBook,
  loadRuleBook,
  listRuleBookVersions,
  renderRuleBookMarkdown,
  checkAll,
};
