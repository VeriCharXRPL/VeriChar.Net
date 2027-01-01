'use strict';

/**
 * Corporate / Enterprise audit trail: universal search and audit-ready exports over the
 * company's OWN gifts. Tenant isolation is by ledger fact: an enterprise sees only escrows
 * whose owner (the account that signed EscrowCreate) is its signed-in enterprise account.
 * Mounted by api.js behind a FULL enterprise account session (passcode + 2-step), always.
 *
 *   GET /v1/enterprise/trail/search   ?q=&from=&to=&created_from=&created_to=&uploaded_from=&uploaded_to=&status=&sort=&limit=&offset=
 *   GET /v1/enterprise/trail/export   same filters + format=json | csv | irs_csv
 *
 * Every record carries: the gift's dates (EscrowCreate close time when known, the time
 * VeriChar recorded it, release / completion), upload timestamps (vendor proof uploaded and
 * signed, charity decision, carrier tracking attached), compliance screening stamps (the
 * charity's latest IRS EO BMF / Pub 78 / Auto-Revocation / OFAC SDN screen, the vendor's
 * current OFAC + SAM.gov screen, and the screening datasets' freshness), and verifiable XRPL
 * proof links built from NETWORK_CONFIG (never a hardcoded network). Read-only: nothing is
 * signed, submitted, or moved. No GPS, photo metadata, full tracking numbers, contact
 * details, keys, preimages, or fulfillments are ever included.
 *
 * CSV follows RFC 4180 (CRLF, quoted fields, doubled quotes) and neutralizes spreadsheet
 * formulas: a cell starting with = + - @ (even after leading whitespace), or with TAB, CR or
 * LF, is prefixed with an apostrophe (OWASP "CSV Injection"). An IRS-ready export with no rows still
 * carries the IRC §170(f)(8) / "not a tax receipt" substantiation notice (one labelled row).
 *
 * Every export response carries X-VeriChar-Export-Hash: for format=json it is the body's
 * export_hash (SHA-256 of the canonical record set); for format=csv and irs_csv it is the SHA-256
 * of the exact CSV bytes downloaded (so `sha256sum` of the file matches).
 */

const { createHash } = require('node:crypto');
const { NETWORK, NETWORK_CONFIG } = require('./config');
const { hashCanonical } = require('./auditMemo');
const { decryptPrivateData, getApplicationDataKey } = require('./applicationData');
const { presentShipmentSummary } = require('./shippingTracking');
const { XRPL_EPOCH_OFFSET_SECONDS } = require('./xrplEpoch');
const { protectedApplication, PROTECTED_CHARITY } = require('./charityBio');

const VERSION = 1;
const POLICY = 'verichar/enterprise-audit-trail/v1';
const MAX_RECORDS = 5000;
const MAX_VENDOR_SCREENS = 50;
const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;
const SORTS = Object.freeze(['created_desc', 'created_asc', 'uploaded_desc', 'uploaded_asc', 'amount_desc', 'amount_asc']);
const FORMATS = Object.freeze(['json', 'csv', 'irs_csv']);
const ESCROW_STATUSES = Object.freeze(['funded', 'released', 'refunded']);
const DELIVERY_STATUSES = Object.freeze([
  'awaiting_vendor_proof', 'awaiting_charity_confirmation', 'charity_confirmed_awaiting_release', 'disputed',
  'released_after_charity_confirmation', 'released_without_recorded_confirmation', 'refunded_to_donor',
]);
const TX_EXPLORER = `${NETWORK_CONFIG.explorer}transactions/`;
const LEDGER_EXPLORER = `${NETWORK_CONFIG.explorer}ledgers/`;
const SUBSTANTIATION_NOTICE = 'Substantiation record prepared for the taxpayer\'s tax advisor (IRC §170(f)(8) / Form 990 review). '
  + 'It indexes facts anyone can re-check on the XRP Ledger and in the IRS EO BMF. It is not a tax receipt, not tax advice, not an appraisal, '
  + 'and not the charity\'s contemporaneous written acknowledgment. Donors and corporations must obtain the contemporaneous written '
  + 'acknowledgment from the 501(c)(3) charity and consult their CPA or tax advisor. VeriChar never held these funds and charged no fee.';
const IRS_CSV_COLUMNS = Object.freeze([
  'Charity Legal Name',
  'Verified EIN',
  'IRS EO BMF Subsection/Deductibility Status',
  'Gift Created Date',
  'Release/Completion Date',
  'Upload/Ingest Date',
  'Amount',
  'Delivery Verification Status',
  'OFAC/IRS/SAM Screening Timestamp & Status',
  'XRPL EscrowCreate/EscrowFinish Tx Hashes & Ledger Indexes',
  'Substantiation Notice',
]);
const CSV_COLUMNS = Object.freeze([
  'record_id', 'gift_created_at', 'gift_recorded_at', 'uploaded_at', 'proof_uploaded_at', 'proof_signed_at',
  'charity_decided_at', 'tracking_attached_at', 'completed_at', 'charity_name', 'charity_legal_name', 'charity_ein',
  'need_id', 'need_item', 'vendor_name', 'vendor_address', 'currency', 'amount_xrp', 'amount_drops', 'destination_tag',
  'cancel_after', 'escrow_owner', 'escrow_sequence', 'escrow_status', 'delivery_status', 'carrier', 'carrier_status',
  'carrier_delivered_at', 'irs_eo_bmf', 'pub78', 'auto_revocation', 'ofac_sdn', 'charity_screened_at', 'vendor_screening',
  'vendor_screening_list', 'vendor_screened_at', 'create_tx_hash', 'create_ledger_index', 'create_tx_url',
  'close_tx_hash', 'close_ledger_index', 'close_tx_url',
]);

class TrailQueryError extends Error {
  constructor(code, param) {
    super(code);
    this.name = 'TrailQueryError';
    this.code = code;
    this.param = param || null;
  }
}

// ------------------------------------------------------------------ query

function parseDate(value, param, { endOfDay = false } = {}) {
  if (typeof value !== 'string' || value.length > 40) throw new TrailQueryError('invalid_date', param);
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(value);
  if (!dateOnly && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})$/.test(value)) throw new TrailQueryError('invalid_date', param);
  const ms = Date.parse(dateOnly ? `${value}T00:00:00.000Z` : value);
  if (!Number.isFinite(ms)) throw new TrailQueryError('invalid_date', param);
  return dateOnly && endOfDay ? ms + 86_400_000 - 1 : ms;
}

/** Parse URLSearchParams into a validated trail query. Throws TrailQueryError (400). */
function parseTrailQuery(params, { allowFormat = false } = {}) {
  const allowed = new Set(['q', 'from', 'to', 'created_from', 'created_to', 'uploaded_from', 'uploaded_to', 'status', 'sort', 'limit', 'offset',
    ...(allowFormat ? ['format'] : [])]);
  for (const key of params.keys()) if (!allowed.has(key)) throw new TrailQueryError('unknown_parameter', key);
  for (const key of allowed) if (params.getAll(key).length > 1) throw new TrailQueryError('repeated_parameter', key);
  const get = (k) => (params.has(k) ? params.get(k) : undefined);
  const alias = (a, b) => {
    const x = get(a); const y = get(b);
    if (x !== undefined && y !== undefined && x !== y) throw new TrailQueryError('conflicting_parameters', `${a},${b}`);
    return y !== undefined ? [y, b] : [x, a];
  };
  const q = (get('q') || '').trim();
  if (q.length > 200) throw new TrailQueryError('query_too_long', 'q');
  const tokens = q ? q.toLowerCase().split(/\s+/) : [];
  if (tokens.length > 8) throw new TrailQueryError('too_many_terms', 'q');
  const [cf, cfName] = alias('from', 'created_from');
  const [ct, ctName] = alias('to', 'created_to');
  const out = {
    q,
    tokens,
    createdFrom: cf === undefined || cf === '' ? null : parseDate(cf, cfName),
    createdTo: ct === undefined || ct === '' ? null : parseDate(ct, ctName, { endOfDay: true }),
    uploadedFrom: get('uploaded_from') ? parseDate(get('uploaded_from'), 'uploaded_from') : null,
    uploadedTo: get('uploaded_to') ? parseDate(get('uploaded_to'), 'uploaded_to', { endOfDay: true }) : null,
    status: get('status') || null,
    sort: get('sort') || 'created_desc',
    limit: DEFAULT_LIMIT,
    offset: 0,
    format: allowFormat ? (get('format') || 'json') : null,
  };
  if (out.createdFrom != null && out.createdTo != null && out.createdFrom > out.createdTo) throw new TrailQueryError('invalid_date_range', 'created');
  if (out.uploadedFrom != null && out.uploadedTo != null && out.uploadedFrom > out.uploadedTo) throw new TrailQueryError('invalid_date_range', 'uploaded');
  if (out.status && !ESCROW_STATUSES.includes(out.status) && !DELIVERY_STATUSES.includes(out.status)) throw new TrailQueryError('invalid_status', 'status');
  if (!SORTS.includes(out.sort)) throw new TrailQueryError('invalid_sort', 'sort');
  if (allowFormat && !FORMATS.includes(out.format)) throw new TrailQueryError('invalid_format', 'format');
  if (get('limit') !== undefined) {
    if (!/^\d{1,3}$/.test(get('limit')) || Number(get('limit')) < 1 || Number(get('limit')) > MAX_LIMIT) throw new TrailQueryError('invalid_limit', 'limit');
    out.limit = Number(get('limit'));
  }
  if (get('offset') !== undefined) {
    if (!/^\d{1,6}$/.test(get('offset'))) throw new TrailQueryError('invalid_offset', 'offset');
    out.offset = Number(get('offset'));
  }
  return out;
}

function echoQuery(query) {
  const iso = (ms) => (ms == null ? null : new Date(ms).toISOString());
  return {
    q: query.q || null,
    createdFrom: iso(query.createdFrom),
    createdTo: iso(query.createdTo),
    uploadedFrom: iso(query.uploadedFrom),
    uploadedTo: iso(query.uploadedTo),
    status: query.status,
    sort: query.sort,
  };
}

// ------------------------------------------------------------------ records

function dropsToXrp(drops) {
  const d = BigInt(drops);
  const frac = (d % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '');
  return frac ? `${d / 1_000_000n}.${frac}` : (d / 1_000_000n).toString();
}

const txUrl = (hash) => (hash ? `${TX_EXPLORER}${hash}` : null);
const ledgerUrl = (index) => (Number.isInteger(index) ? `${LEDGER_EXPLORER}${index}` : null);

function normalizeEin(taxId) {
  const d = typeof taxId === 'string' ? taxId.replace(/\D/g, '') : '';
  return d.length === 9 ? `${d.slice(0, 2)}-${d.slice(2)}` : null;
}

function pickProof(proofs) {
  for (const status of ['confirmed', 'pending', 'disputed']) {
    const p = proofs.find((x) => x.status === status);
    if (p) return p;
  }
  return proofs.slice().sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1))[0] || null;
}

function deliveryStatus(escrow, proof, nowMs) {
  if (escrow.status === 'refunded') return 'refunded_to_donor';
  if (escrow.status === 'released') return escrow.releasedWithConfirmedProof ? 'released_after_charity_confirmation' : 'released_without_recorded_confirmation';
  if (!proof) return 'awaiting_vendor_proof';
  if (proof.status === 'confirmed') return 'charity_confirmed_awaiting_release';
  if (proof.status === 'disputed') return 'disputed';
  if (proof.status === 'pending' && Date.parse(proof.expiresAt) > nowMs) return 'awaiting_charity_confirmation';
  return 'awaiting_vendor_proof';
}

function charityScreeningStamp(screening) {
  if (!screening) {
    return { screenedAt: null, eligible: null, irsEoBmf: 'not_screened', subsectionCode: null, pub78: 'not_screened', deductibilityStatus: null,
      autoRevocation: 'not_screened', ofacSdn: 'not_screened', reasons: [] };
  }
  const c = screening.checks || {};
  const eo = c.eoBmf;
  const ofac = c.ofacSdn;
  return {
    screenedAt: screening.createdAt,
    eligible: screening.eligible === true,
    irsEoBmf: !eo ? 'not_screened' : !eo.found ? 'not_found' : eo.subsectionCode === '03' ? 'listed_501c3' : 'listed_not_501c3',
    subsectionCode: eo && eo.subsectionCode ? String(eo.subsectionCode) : null,
    pub78: !c.pub78 ? 'not_screened' : c.pub78.listed ? 'listed' : 'not_listed',
    deductibilityStatus: c.pub78 && c.pub78.deductibilityStatus ? String(c.pub78.deductibilityStatus) : null,
    autoRevocation: !c.autoRevocation ? 'not_screened' : c.autoRevocation.activeRevocations > 0 ? 'revoked' : 'not_revoked',
    ofacSdn: !ofac ? 'not_screened'
      : ((ofac.nameMatches || []).length || (ofac.xrplAddressMatches || []).length) ? 'possible_match_review' : 'clear',
    reasons: Array.isArray(screening.reasons) ? screening.reasons.slice(0, 20) : [],
  };
}

/**
 * Loader over the existing stores. Every read is scoped to ONE escrow owner (the tenant).
 */
function createTrailLoader({
  deliveryStore, portalStore, vendorStore = null, resolveCharity, applicationDataKey, reviewStore = null,
  screeningGate = null, getScreeningDatasets = null, now = Date.now,
}) {
  let dataKey = null;
  try { dataKey = getApplicationDataKey(applicationDataKey); } catch { dataKey = null; }

  async function datasetStamps(nowMs) {
    if (typeof getScreeningDatasets !== 'function') return { configured: false, datasets: [] };
    try {
      const status = await getScreeningDatasets(nowMs);
      const datasets = (status && Array.isArray(status.datasets) ? status.datasets : []).map((d) => ({
        key: d.key, label: d.label || d.key, loaded: Boolean(d.loaded), fetchedAt: d.fetchedAt || null, state: d.state || (d.loaded ? 'unknown' : 'missing'),
      })).sort((a, b) => (a.key < b.key ? -1 : 1));
      return { configured: true, datasets };
    } catch {
      return { configured: true, datasets: [], error: 'screening_status_unavailable' };
    }
  }

  async function load(owner) {
    const nowMs = now();
    if (typeof deliveryStore.expireProofs === 'function') await deliveryStore.expireProofs(nowMs);
    const escrows = (await deliveryStore.listEscrowsByOwner(owner, { limit: MAX_RECORDS })).filter((e) => e.owner === owner);
    const ids = escrows.map((e) => e.id);
    const proofs = ids.length ? await deliveryStore.listProofsForEscrows(ids) : [];
    const shipments = vendorStore && ids.length ? await vendorStore.listShipmentsForEscrows(ids) : [];
    const shipmentBy = new Map(shipments.map((s) => [s.escrowId, s]));
    const needs = new Map();
    const charities = new Map();
    const screenings = new Map();
    const vendorScreens = new Map();
    const datasets = await datasetStamps(nowMs);

    async function needFor(id) {
      if (!needs.has(id)) needs.set(id, await portalStore.getNeed(id));
      return needs.get(id);
    }
    async function charityFor(applicationId) {
      if (!charities.has(applicationId)) {
        const app = applicationId ? await resolveCharity(applicationId) : null;
        if (protectedApplication(app)) {
          charities.set(applicationId, {
            name: PROTECTED_CHARITY, legalName: null, ein: null,
            verificationStatus: app.status || null, flaggedAt: app.flagged_at || null, protectedCharity: true,
          });
          return charities.get(applicationId);
        }
        let legalName = null;
        let ein = null;
        if (app && dataKey) {
          try {
            const pd = decryptPrivateData(app, dataKey);
            legalName = pd.organizationName || null;
            ein = normalizeEin(pd.taxId);
          } catch { /* stays null: never guessed */ }
        }
        charities.set(applicationId, app ? {
          id: app.id, name: app.public_name || legalName || '', legalName, ein, verificationStatus: app.status || null, flaggedAt: app.flagged_at || null,
        } : null);
      }
      return charities.get(applicationId);
    }
    async function screeningFor(applicationId) {
      if (!screenings.has(applicationId)) {
        let s = null;
        if (reviewStore && typeof reviewStore.latestScreening === 'function' && applicationId) {
          try { s = await reviewStore.latestScreening(applicationId); } catch { s = null; }
        }
        screenings.set(applicationId, charityScreeningStamp(s));
      }
      return screenings.get(applicationId);
    }
    async function vendorScreenFor(address, name) {
      const key = `${address}|${name}`;
      if (!vendorScreens.has(key)) {
        let stamp;
        if (!screeningGate) stamp = { status: 'not_configured', list: null, checkedAt: null };
        else if (vendorScreens.size >= MAX_VENDOR_SCREENS) stamp = { status: 'not_checked_limit', list: null, checkedAt: null };
        else {
          try {
            const g = await screeningGate.check({ vendorAddress: address, vendorName: name });
            stamp = g && g.ok ? { status: 'clear', list: null, checkedAt: new Date(nowMs).toISOString() }
              : { status: g && g.status === 403 ? 'hit_review' : (g && g.error === 'screening_stale' ? 'stale_data' : 'unavailable'), list: (g && g.list) || (g && g.status === 403 ? 'ofac_sdn' : null), checkedAt: new Date(nowMs).toISOString() };
          } catch {
            stamp = { status: 'unavailable', list: null, checkedAt: new Date(nowMs).toISOString() };
          }
        }
        vendorScreens.set(key, stamp);
      }
      return vendorScreens.get(key);
    }

    const records = [];
    for (const escrow of escrows) {
      const need = await needFor(escrow.needId);
      const charity = need ? await charityFor(need.applicationId) : null;
      const mine = proofs.filter((p) => p.escrowId === escrow.id);
      const proof = pickProof(mine);
      const shipment = shipmentBy.get(escrow.id) || null;
      const uploads = {
        giftRecordedAt: escrow.linkedAt,
        proofUploadedAt: proof ? proof.createdAt : null,
        proofSignedAt: proof ? proof.submittedAt : null,
        charityDecidedAt: proof ? proof.decidedAt : null,
        trackingAttachedAt: shipment ? shipment.attachedAt : null,
      };
      const uploadTimes = Object.values(uploads).filter(Boolean).sort();
      const vendorName = need ? need.vendorName : null;
      records.push({
        recordId: escrow.id,
        giftCreatedAt: escrow.createdOnLedgerAt || escrow.linkedAt,
        giftCreatedAtSource: escrow.createdOnLedgerAt ? 'ledger_close_time' : 'recorded_by_verichar',
        completedAt: escrow.status === 'funded' ? null : escrow.closedAt,
        uploadedAt: uploadTimes[uploadTimes.length - 1] || escrow.linkedAt,
        uploads,
        charity: charity ? { ...(charity.protectedCharity ? {} : { id: charity.id }), name: charity.name, legalName: charity.legalName, ein: charity.ein, verificationStatus: charity.verificationStatus, flaggedAt: charity.flaggedAt } : null,
        need: need ? { id: need.id, item: need.item, quantity: need.quantity, destinationTag: need.destinationTag } : { id: escrow.needId, item: null, quantity: null, destinationTag: null },
        vendor: { name: vendorName, address: escrow.destination },
        amount: { currency: 'XRP', drops: String(escrow.amountDrops), xrp: dropsToXrp(escrow.amountDrops) },
        escrow: {
          owner: escrow.owner,
          sequence: escrow.sequence,
          destination: escrow.destination,
          destinationTag: escrow.destinationTag,
          cancelAfter: escrow.cancelAfter,
          cancelAfterAt: Number.isInteger(escrow.cancelAfter) ? new Date((escrow.cancelAfter + XRPL_EPOCH_OFFSET_SECONDS) * 1000).toISOString() : null,
          status: escrow.status,
          createTxHash: escrow.createTxHash,
          createLedgerIndex: escrow.createLedgerIndex ?? null,
          closeTxHash: escrow.closeTxHash || null,
          closeTxType: escrow.status === 'released' ? 'EscrowFinish' : escrow.status === 'refunded' ? 'EscrowCancel' : null,
          closeLedgerIndex: escrow.closeLedgerIndex ?? null,
          releasedWithConfirmedProof: escrow.releasedWithConfirmedProof,
        },
        delivery: {
          status: deliveryStatus(escrow, proof, nowMs),
          proofStatus: proof ? proof.status : null,
          proofBundleHash: proof ? proof.bundleHash : null,
          shipment: presentShipmentSummary(shipment),
        },
        compliance: {
          charity: need ? await screeningFor(need.applicationId) : charityScreeningStamp(null),
          vendor: await vendorScreenFor(escrow.destination, vendorName),
          datasets: datasets.datasets,
          datasetsConfigured: datasets.configured,
        },
        proofLinks: {
          createTx: txUrl(escrow.createTxHash),
          createLedger: ledgerUrl(escrow.createLedgerIndex),
          closeTx: txUrl(escrow.closeTxHash),
          closeLedger: ledgerUrl(escrow.closeLedgerIndex),
        },
      });
    }
    return { records, nowMs, truncated: escrows.length >= MAX_RECORDS };
  }

  return { load };
}

// ------------------------------------------------------------------ search

// Text fields: any term may match inside them. Ledger identifiers (hashes, addresses, ids)
// match any term too, except a digits-only term, which would hit random hex; digits match
// numbers exactly instead (escrow sequence, amount, destination tag) or inside text and EIN.
function haystack(r) {
  const lower = (list) => list.filter((v) => v != null && v !== '').map((v) => String(v).toLowerCase());
  return {
    text: lower([
      r.charity && r.charity.name, r.charity && r.charity.legalName, r.charity && r.charity.ein,
      r.charity && r.charity.ein ? r.charity.ein.replace('-', '') : null, r.vendor.name, r.need.item,
      r.escrow.status, r.delivery.status, r.delivery.proofStatus, r.delivery.shipment && r.delivery.shipment.status, `${r.amount.xrp} xrp`,
    ]),
    ids: lower([r.vendor.address, r.need.id, r.recordId, r.escrow.createTxHash, r.escrow.closeTxHash]),
    numbers: lower([String(r.escrow.sequence), r.amount.xrp, r.amount.drops, r.escrow.destinationTag == null ? null : String(r.escrow.destinationTag)]),
  };
}

function termMatches(hay, term) {
  if (/^\d+(\.\d+)?$/.test(term)) return hay.numbers.includes(term) || hay.text.some((h) => h.includes(term));
  return hay.text.some((h) => h.includes(term)) || hay.ids.some((h) => h.includes(term));
}

function inRange(ms, from, to) {
  if (!Number.isFinite(ms)) return false;
  return (from == null || ms >= from) && (to == null || ms <= to);
}

function filterTrail(records, query) {
  return records.filter((r) => {
    if (query.status && r.escrow.status !== query.status && r.delivery.status !== query.status) return false;
    if ((query.createdFrom != null || query.createdTo != null) && !inRange(Date.parse(r.giftCreatedAt), query.createdFrom, query.createdTo)) return false;
    if (query.uploadedFrom != null || query.uploadedTo != null) {
      const any = Object.values(r.uploads).some((t) => t && inRange(Date.parse(t), query.uploadedFrom, query.uploadedTo));
      if (!any) return false;
    }
    if (query.tokens.length) {
      const hay = haystack(r);
      if (!query.tokens.every((t) => termMatches(hay, t))) return false;
    }
    return true;
  });
}

function sortTrail(records, sort = 'created_desc') {
  const [field, dir] = sort.split('_');
  const sign = dir === 'asc' ? 1 : -1;
  const key = (r) => (field === 'amount' ? BigInt(r.amount.drops) : Date.parse(field === 'uploaded' ? r.uploadedAt : r.giftCreatedAt));
  return records.slice().sort((a, b) => {
    const ka = key(a); const kb = key(b);
    if (ka !== kb) return (ka < kb ? -1 : 1) * sign;
    if (a.escrow.sequence !== b.escrow.sequence) return a.escrow.sequence - b.escrow.sequence;
    return a.recordId < b.recordId ? -1 : a.recordId > b.recordId ? 1 : 0;
  });
}

function searchTrail(records, query) {
  const all = sortTrail(filterTrail(records, query), query.sort);
  return { total: all.length, results: all.slice(query.offset, query.offset + query.limit) };
}

// ------------------------------------------------------------------ CSV

/** RFC 4180 cell with spreadsheet formula neutralization. */
function csvCell(value) {
  let s = value == null ? '' : String(value);
  if (/^[\t\r\n]/.test(s) || /^\s*[=+\-@]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) || /^\s|\s$/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
const csvLine = (cells) => cells.map(csvCell).join(',');

function toCsv(records) {
  const lines = [csvLine(CSV_COLUMNS)];
  for (const r of records) {
    const c = r.compliance;
    lines.push(csvLine([
      r.recordId, r.giftCreatedAt, r.uploads.giftRecordedAt, r.uploadedAt, r.uploads.proofUploadedAt, r.uploads.proofSignedAt,
      r.uploads.charityDecidedAt, r.uploads.trackingAttachedAt, r.completedAt, r.charity && r.charity.name, r.charity && r.charity.legalName,
      r.charity && r.charity.ein, r.need.id, r.need.item, r.vendor.name, r.vendor.address, r.amount.currency, r.amount.xrp, r.amount.drops,
      r.escrow.destinationTag, r.escrow.cancelAfterAt, r.escrow.owner, r.escrow.sequence, r.escrow.status, r.delivery.status,
      r.delivery.shipment && r.delivery.shipment.carrier, r.delivery.shipment && r.delivery.shipment.status,
      r.delivery.shipment && r.delivery.shipment.carrierDeliveredAt, c.charity.irsEoBmf, c.charity.pub78, c.charity.autoRevocation,
      c.charity.ofacSdn, c.charity.screenedAt, c.vendor.status, c.vendor.list, c.vendor.checkedAt, r.escrow.createTxHash,
      r.escrow.createLedgerIndex, r.proofLinks.createTx, r.escrow.closeTxHash, r.escrow.closeLedgerIndex, r.proofLinks.closeTx,
    ]));
  }
  return `${lines.join('\r\n')}\r\n`;
}

const DELIVERY_LABELS = Object.freeze({
  awaiting_vendor_proof: 'Awaiting vendor proof of delivery',
  awaiting_charity_confirmation: 'Vendor proved delivery; awaiting charity confirmation',
  charity_confirmed_awaiting_release: 'Charity confirmed delivery; release pending on the ledger',
  disputed: 'Charity reported a problem (gift frozen)',
  released_after_charity_confirmation: 'Delivered, confirmed by the charity, and released to the vendor',
  released_without_recorded_confirmation: 'Released on the ledger without a recorded charity confirmation',
  refunded_to_donor: 'Not delivered in time; returned to the giver (EscrowCancel)',
});

function irsStatusText(s) {
  const eo = {
    listed_501c3: `501(c)(3) (EO BMF subsection ${s.subsectionCode || '03'})`,
    listed_not_501c3: `Listed in EO BMF, subsection ${s.subsectionCode || 'unknown'} (not 501(c)(3))`,
    not_found: 'Not found in EO BMF',
    not_screened: 'Not screened',
  }[s.irsEoBmf];
  const pub78 = s.pub78 === 'not_screened' ? '' : `; Pub 78: ${s.pub78 === 'listed' ? 'listed' : 'not listed'}${s.deductibilityStatus ? ` (deductibility ${s.deductibilityStatus})` : ''}`;
  const rev = s.autoRevocation === 'not_screened' ? '' : `; auto-revocation: ${s.autoRevocation === 'revoked' ? 'REVOKED' : 'none'}`;
  return `${eo}${pub78}${rev}`;
}

function screeningText(r) {
  const c = r.compliance;
  const charity = c.charity.screenedAt
    ? `Charity IRS/OFAC screen ${c.charity.screenedAt}: ${c.charity.eligible ? 'eligible' : 'not eligible'} (OFAC SDN ${c.charity.ofacSdn})`
    : 'Charity IRS/OFAC screen: not screened';
  const vendor = `Vendor OFAC/SAM.gov ${c.vendor.checkedAt || 'n/a'}: ${c.vendor.status}${c.vendor.list ? ` (${c.vendor.list})` : ''}`;
  const ds = c.datasets.length ? `Datasets: ${c.datasets.map((d) => `${d.key} ${d.state} ${d.fetchedAt || 'n/a'}`).join(', ')}` : 'Datasets: not configured';
  return `${charity}; ${vendor}; ${ds}`;
}

function xrplText(r) {
  const e = r.escrow;
  const parts = [`EscrowCreate ${e.createTxHash} (ledger ${e.createLedgerIndex ?? 'n/a'}) ${r.proofLinks.createTx}`];
  if (e.closeTxHash) parts.push(`${e.closeTxType} ${e.closeTxHash} (ledger ${e.closeLedgerIndex ?? 'n/a'}) ${r.proofLinks.closeTx}`);
  else parts.push('EscrowFinish: not yet (still locked on the ledger)');
  return parts.join('; ');
}

function toIrsCsv(records) {
  const lines = [csvLine(IRS_CSV_COLUMNS)];
  if (!records.length) {
    // RFC 4180 has no comment lines, so an empty export carries its notice as one clearly labelled
    // row (first cell says no gifts matched, last cell is the substantiation notice).
    const cells = IRS_CSV_COLUMNS.map(() => '');
    cells[0] = 'No gifts matched this export';
    cells[cells.length - 1] = SUBSTANTIATION_NOTICE;
    lines.push(csvLine(cells));
  }
  for (const r of records) {
    lines.push(csvLine([
      r.charity ? (r.charity.legalName || r.charity.name) : '',
      r.charity && r.charity.verificationStatus === 'verified' && r.charity.ein ? r.charity.ein : (r.charity && r.charity.ein ? `${r.charity.ein} (not verified)` : ''),
      irsStatusText(r.compliance.charity),
      r.giftCreatedAt,
      r.completedAt || '',
      r.uploadedAt,
      `${r.amount.xrp} XRP (${r.amount.drops} drops)`,
      DELIVERY_LABELS[r.delivery.status] + (r.delivery.shipment ? `; carrier ${r.delivery.shipment.carrierLabel}: ${r.delivery.shipment.status}${r.delivery.shipment.carrierDeliveredAt ? ` ${r.delivery.shipment.carrierDeliveredAt}` : ''}` : ''),
      screeningText(r),
      xrplText(r),
      SUBSTANTIATION_NOTICE,
    ]));
  }
  return `${lines.join('\r\n')}\r\n`;
}

/** SHA-256 (hex) of the exact CSV bytes served; `sha256sum file.csv` must equal X-VeriChar-Export-Hash. */
function csvHash(csv) {
  return createHash('sha256').update(csv, 'utf8').digest('hex');
}

function buildExport(records, query, { owner, nowMs }) {
  const sorted = sortTrail(filterTrail(records, query), query.sort);
  const body = {
    policy: POLICY,
    v: VERSION,
    network: NETWORK,
    organization_account: owner,
    generated_at: new Date(nowMs).toISOString(),
    filters: echoQuery(query),
    record_count: sorted.length,
    records: sorted,
  };
  return {
    ...body,
    export_hash: hashCanonical(body),
    stored: false,
    signed_by_verichar: false,
    custody: 'VeriChar never held these funds, keys, or release secrets, and charged no fee.',
    note: 'Re-check every transaction hash with the XRPL tx method; links use this deployment\'s network explorer.',
  };
}

module.exports = {
  VERSION,
  POLICY,
  MAX_RECORDS,
  SORTS,
  FORMATS,
  ESCROW_STATUSES,
  DELIVERY_STATUSES,
  CSV_COLUMNS,
  IRS_CSV_COLUMNS,
  SUBSTANTIATION_NOTICE,
  TrailQueryError,
  parseTrailQuery,
  echoQuery,
  createTrailLoader,
  filterTrail,
  sortTrail,
  searchTrail,
  csvCell,
  toCsv,
  toIrsCsv,
  csvHash,
  buildExport,
};
