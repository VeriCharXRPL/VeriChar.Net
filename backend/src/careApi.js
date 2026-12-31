'use strict';

/**
 * Phase 2 Licensed Medical Professionals portal: zero-PHI care-voucher routes (XRPL Testnet).
 * Spec: /workspace/verichar-medical-portal-security-legal-spec.md. Wired from api.js.
 *
 * Nothing here holds or moves funds. A care block is a normal charity need: the donor's own
 * wallet signs one EscrowCreate (PREIMAGE-SHA-256 condition made on the donor's device,
 * Destination = the clinician's own payee account, the need's DestinationTag, a CancelAfter
 * refund date). Completion reuses the existing Tier 2 proof path unchanged:
 *   clinician wallet raw-signs the POD bundle whose only evidence is the SHA-256 of the
 *   fixed-template attestation  ->  charity confirms (slide + device unlock + passcode / 2-step
 *   step-up, fresh) and raw-countersigns  ->  vendorVerification.evaluateVendorReleaseGate
 *   prepares the UNSIGNED EscrowFinish  ->  the charity re-locks its half
 *   (POST /v1/custody/release-kits/<condition>/charity-half, existing)  ->  the clinician's own
 *   release engine submits EscrowFinish (existing own-oracle flow). On-ledger memos stay
 *   hash-only (verichar/need UUID, verichar/vendor-pod-verified hashes).
 *
 * Routes (every one answers JSON only; uploads, photos, multipart and location are refused):
 *   GET  /v1/care/config                                       public, category list and door state
 *   POST /v1/care/voucher-ids                                  charity: server-made UUIDv4 voucher ids
 *   POST /v1/care/blocks                                       charity: create + publish a capacity block
 *   GET  /v1/care/blocks, /v1/care/blocks/:needId              charity: k/k redeemed, never ids or weeks
 *   POST /v1/care/blocks/:needId/decision                      charity: confirm (fresh step-up) / dispute
 *   GET|PUT /v1/clinician/profile                              clinician (full session; PUT fresh)
 *   POST /v1/clinician/npi/verify                              clinician: CMS NPPES v2.1 check
 *   GET  /v1/clinician/screening, /v1/clinician/blocks         clinician
 *   POST /v1/clinician/blocks/:needId/redemptions              clinician: voucher id + code, single use
 *   GET|POST /v1/clinician/blocks/:needId/attestation          clinician: GET restores the live one; POST (fresh) makes it
 *   GET  /v1/clinician/payouts                                 clinician: own settlements, escrow state and release tx (no vouchers)
 *   PATCH /v1/clinician/payout-preference                      clinician (fresh): payout rail only, legal name untouched
 *   POST /v1/clinician/attestations/:id/finish                 clinician (fresh): wallet signature
 *   POST /v1/reviewer/clinicians/:id/licenses                  reviewer: primary-source license record
 *   POST /v1/reviewer/clinicians/:id/leie-review               reviewer: clear / confirm a LEIE name match
 *   GET  /v1/reviewer/clinicians/:id                           reviewer
 */

const { createHash, randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const vv = require('./vendorVerification');
const care = require('./careVouchers');
const guard = require('./careGuard');
const sec = require('./accountSecurity');
const { getPreviousApplicationDataKey } = require('./applicationData');
const { careVouchersDoor } = require('./compliance');
const { evaluateCareCategoryGate } = require('./vericareGates');
const delivery = require('./deliveryConfirmation');
const { presentNeed, validateNeedInput, CharityPortalError, toClassicAddress } = require('./charityPortal');
const { protectedApplication, publicNeedView } = require('./charityBio');
const {
  evaluateNppes, evaluateLicense, deriveClinicianDataKey, NPPES_MAX_AGE_MS,
} = require('./careScreening');
const { createCareScreeningGate } = require('./screeningGate');
const { toXrplTime, fromXrplTime } = require('./xrplEpoch');

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const ROUTES = {
  block: new RegExp('^/v1/care/blocks/(' + UUID + ')$', 'i'),
  decision: new RegExp('^/v1/care/blocks/(' + UUID + ')/decision$', 'i'),
  redeem: new RegExp('^/v1/clinician/blocks/(' + UUID + ')/redemptions$', 'i'),
  attest: new RegExp('^/v1/clinician/blocks/(' + UUID + ')/attestation$', 'i'),
  attestFinish: new RegExp('^/v1/clinician/attestations/(' + UUID + ')/finish$', 'i'),
  reviewerClinician: new RegExp('^/v1/reviewer/clinicians/(' + UUID + ')$', 'i'),
  reviewerLicenses: new RegExp('^/v1/reviewer/clinicians/(' + UUID + ')/licenses$', 'i'),
  reviewerLeie: new RegExp('^/v1/reviewer/clinicians/(' + UUID + ')/leie-review$', 'i'),
  // Existing routes a care need must not take the goods path through (api.js pre-hooks).
  giftStart: new RegExp('^/v1/donor/needs/(' + UUID + ')/gifts$', 'i'),
  releaseKeys: new RegExp('^/v1/custody/needs/(' + UUID + ')/release-keys$', 'i'),
  charityHalf: /^\/v1\/custody\/release-kits\/([0-9A-Fa-f]{78})\/charity-half$/,
  goodsProof: new RegExp('^/v1/deliveries/escrows/(' + UUID + ')/proofs$', 'i'),
  goodsDecision: new RegExp('^/v1/charity/deliveries/(' + UUID + ')/decision$', 'i'),
  shipment: new RegExp('^/v1/vendor/shipments/(' + UUID + ')(/verify)?$', 'i'),
  needEdit: new RegExp('^/v1/charity/needs/(' + UUID + ')$', 'i'),
};
const MEDICAL_PREFIXES = ['/v1/care/', '/v1/clinician/', '/v1/reviewer/clinicians/'];
const SIGNING_TTL_MS = 10 * 60 * 1000;
// New attestations use delivery.DELIVERY_START_BUFFER_SECONDS (same 15-minute start buffer).
const CODE_HASH_RE = /^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
const PUBLIC_KEY_RE = /^(02|03|ED)[0-9A-F]{64}$/i;
const SIGNATURE_RE = /^([0-9A-F]{2}){8,72}$/i;
const TAXONOMY_RE = /^[0-9A-Z]{9}X$/;
const HEX64 = /^[0-9a-f]{64}$/;
const BAD_CODE_LIMIT = 5;
const BAD_CODE_LOCK_MS = 15 * 60 * 1000;
const CARE_PROOF_STATEMENT = 'VeriChar care completion attestation v1 (wallet-signed Tier 2 bundle; the only evidence is the attestation SHA-256).';
const sha256Hex = (v) => createHash('sha256').update(v).digest('hex');
const toHex = (text) => Buffer.from(text, 'utf8').toString('hex').toUpperCase();

const LABELS = Object.freeze({
  network: 'XRPL Testnet only. Mainnet is disabled for care vouchers until licensed counsel signs off.',
  custody: 'VeriChar never holds funds, keys, or the release secret, and takes no fee. Each care block is one escrow from the donor\'s own wallet to the clinician\'s own account, with its own gift tag and refund date.',
  privacy: 'VeriChar never takes patient information: no names, dates of birth, visit dates, notes, diagnoses, codes, photos, files or location. Vouchers are random numbers the charity hands out privately.',
  release: 'Paying out happens only after the clinician signs the fixed attestation and the charity confirms with its slider, device unlock and passcode or 2-step code. The clinician\'s own release engine then submits the release.',
});

/** Exact clinician view used for screening (legal name opened in memory only). */
function screeningView(clinician, dataKey) {
  let legalName = null;
  try { legalName = sec.openSecret(dataKey, clinician.legalNameEnc, 'clinician:' + clinician.accountId + ':legal_name'); } catch { legalName = null; }
  return {
    id: clinician.id, accountId: clinician.accountId, payeeAddress: clinician.payeeAddress, npi: clinician.npi, npiType: clinician.npiType,
    displayName: clinician.displayName, legalName, practiceState: clinician.practiceState, taxonomyCodes: clinician.taxonomyCodes,
  };
}

/**
 * NPPES check for the care gate: the latest recorded NPPES result if newer than 24 hours,
 * otherwise a live CMS NPPES v2.1 query (recorded). Category taxonomy is checked against the
 * profile's taxonomy codes, which the NPI verify route replaces with NPPES's own list.
 */
function makeNppesCheck({ careStore, nppesClient, now }) {
  return async (clinician, { category } = {}) => {
    let latest = await careStore.latestScreening(clinician.id, 'nppes');
    if (!latest || latest.outcome === 'unavailable' || now() - Date.parse(latest.checkedAt) > NPPES_MAX_AGE_MS) {
      if (!nppesClient) return { outcome: 'unavailable' };
      let json;
      try { json = await nppesClient.lookup(clinician.npi); } catch { return { outcome: 'unavailable' }; }
      const r = evaluateNppes(json, { npi: clinician.npi, npiType: clinician.npiType, legalName: clinician.legalName, practiceState: clinician.practiceState });
      latest = await careStore.recordScreening({ id: randomUUID(), clinicianId: clinician.id, dataset: 'nppes', outcome: r.outcome === 'clear' ? 'clear' : 'hit', reasonCode: r.reason }, now());
    }
    if (latest.outcome !== 'clear') return { outcome: 'hit', reason: latest.reasonCode || 'npi_not_verified' };
    if (category && !(clinician.taxonomyCodes || []).some((t) => care.taxonomyAllowed(t, category))) return { outcome: 'hit', reason: 'npi_taxonomy_not_allowed' };
    return { outcome: 'clear' };
  };
}

/** The fail-closed care gate, given registry / LEIE sources (memory in tests, Postgres in production). */
function createCareGate({ careStore, nppesClient = null, now = Date.now, ...sources }) {
  return createCareScreeningGate({
    ...sources,
    checkNppes: makeNppesCheck({ careStore, nppesClient, now }),
    checkLicense: async (clinician, { state, category }) => evaluateLicense(await careStore.listLicenses(clinician.id), { state, category, nowMs: now() }),
    leieReviewCleared: async (clinician, syncId) => {
      const s = await careStore.latestScreening(clinician.id, 'leie');
      return Boolean(s && s.outcome === 'clear' && s.reviewedBy && syncId && s.datasetSyncId === syncId);
    },
    now,
  });
}

function createCareRoutes({
  sendJson, readBody, careStore, portalStore, deliveryStore, donorStore, resolveCharity, charityAuth, shared,
  requireRoleSession, requireFullSession, authenticateReviewer, ledger, codeHash, vendorTrust = { trustedReceivers: new Set() },
  careGate = null, nppesClient = null, applicationDataKey = null, previousApplicationDataKey, controlledAddresses = new Set(), network, env = process.env, now = Date.now,
}) {
  const badCodes = new Map();
  const door = () => careVouchersDoor({ network, env });
  // clinicianKey seals (always the current key); clinicianOpenKey opens, and during an
  // APPLICATION_DATA_KEY rotation also accepts the previous key's derivation. A malformed previous
  // key fails closed (the clinician data key is "unavailable").
  let clinicianKey = null;
  let clinicianOpenKey = null;
  try {
    clinicianKey = applicationDataKey ? deriveClinicianDataKey(applicationDataKey) : null;
    const previous = clinicianKey ? getPreviousApplicationDataKey(previousApplicationDataKey, applicationDataKey) : null;
    clinicianOpenKey = previous ? [clinicianKey, deriveClinicianDataKey(previous)] : clinicianKey;
  } catch { clinicianKey = null; clinicianOpenKey = null; }

  const err = (response, status, error, extra = {}) => sendJson(response, status, { error, ...extra });
  const methodNotAllowed = (response, allow) => { response.setHeader('allow', allow); return err(response, 405, 'method_not_allowed'); };

  function sendKnownError(response, error) {
    if (guard.sendCareGuardError(sendJson, response, error)) return true;
    if (error instanceof care.CareVoucherError || error instanceof CharityPortalError) {
      sendJson(response, error.status || 400, { error: error.code, ...(error.field ? { field: error.field } : {}) });
      return true;
    }
    return false;
  }

  async function readJson(request, response) {
    const body = await readBody(request);
    if (body === null || typeof body !== 'object' || Array.isArray(body)) { err(response, 400, 'invalid_json_or_body_too_large'); return null; }
    return body;
  }

  function doorOpen(response) {
    const d = door();
    if (d.open) return true;
    err(response, d.status, d.error, d.error === 'compliance_closed' ? { action: 'careVouchers' } : {});
    return false;
  }

  /**
   * Per-category door (VeriCare BL-3). A dental category also needs the Dentistry door
   * (VERICARE_DENTAL_TESTNET), so CARE_VOUCHERS_TESTNET alone can never create, fund, attest or confirm
   * a dental voucher. Answers the refusal itself.
   */
  function categoryDoorOk(response, category) {
    const g = evaluateCareCategoryGate(category, env, network);
    if (g.allowed) return true;
    err(response, g.code, g.reason, g.reason === 'compliance_closed' ? { action: g.wing || 'careVouchers' } : {});
    return false;
  }

  /** Run the fail-closed care gate; answers the refusal itself. */
  async function gateOk(response, clinician, { serviceState, category, donorAccount = null }) {
    if (!categoryDoorOk(response, category)) return false;
    if (!careGate || !clinicianKey) { err(response, 503, 'screening_unavailable'); return false; }
    const g = await careGate.check({ clinician: screeningView(clinician, clinicianOpenKey), serviceState, category, donorAccount });
    if (g && g.ok) return true;
    sendJson(response, (g && g.status) || 503, {
      error: (g && g.error) || 'screening_unavailable',
      ...(g && g.datasets ? { datasets: g.datasets } : {}), ...(g && g.list ? { list: g.list } : {}), ...(g && g.reason ? { reason: g.reason } : {}),
    });
    return false;
  }

  // ------------------------------------------------------------------ sessions

  async function clinicianSession(request, response, { fresh = false } = {}) {
    const ctx = await requireRoleSession(request, response, { role: 'clinician' });
    if (!ctx) return null;
    if (fresh && !(await requireFullSession(request, response, { role: 'clinician', address: ctx.account.address, fresh: true }))) return null;
    return ctx;
  }
  async function clinicianOf(response, ctx) {
    const c = await careStore.getClinicianByAccount(ctx.account.id);
    if (!c || c.payeeAddress !== ctx.account.address) { err(response, 404, 'clinician_profile_required'); return null; }
    return c;
  }
  /** Verified charity, wallet sign-in, AND a full charity account session (passcode + 2-step). */
  async function charitySession(request, response, { fresh = false, allowFlagged = false, write = true } = {}) {
    const ctx = await charityAuth.requireSession(request, response);
    if (!ctx) return null;
    if (!charityAuth.requireVerified(ctx, response, { allowFlagged })) return null;
    if (write && ctx.session.authMethod === 'email') { err(response, 403, 'wallet_signature_required'); return null; }
    if (write && !(await requireFullSession(request, response, { role: 'charity', address: ctx.session.address, fresh }))) return null;
    return ctx;
  }

  // ------------------------------------------------------------------ helpers

  async function fundedEscrow(needId) {
    const list = await deliveryStore.listEscrowsForNeeds([needId]);
    return list.find((e) => e.status === 'funded') || null;
  }
  /** Keep a pending attestation in step with its proof (a lapsed proof frees the block). */
  async function syncAttestation(att) {
    if (!att || att.status !== 'pending' || !att.proofId) return att;
    const proof = await deliveryStore.getProof(att.proofId);
    if (proof && (proof.status === 'expired' || (proof.status === 'pending' && Date.parse(proof.expiresAt) <= now()))) {
      const out = await careStore.setAttestationStatus(att.id, ['pending'], 'expired');
      return out.conflict ? await careStore.getAttestation(att.id) : out;
    }
    return att;
  }
  async function liveAttestation(needId) {
    await careStore.expireAttestations(now());
    return syncAttestation(await careStore.getLiveAttestation(needId));
  }
  function isRelatedParty(clinician, addresses) {
    return addresses.filter(Boolean).some((a) => a === clinician.payeeAddress);
  }

  async function blockView(block, need, { forCharity }) {
    const clinician = await careStore.getClinician(block.clinicianId);
    const escrow = await fundedEscrow(block.needId);
    const att = await liveAttestation(block.needId);
    let proof = att && att.proofId ? await deliveryStore.getProof(att.proofId) : null;
    if (proof && proof.status !== 'pending' && proof.status !== 'confirmed' && proof.status !== 'disputed') proof = null;
    const completion = att ? {
      id: att.id, status: att.status, attestationSha256: att.attestationSha256, bundleHash: att.bundleHash, redeemedCount: att.redeemedCount,
      disputeReason: att.disputeReason,
      ...(forCharity && att.status === 'pending' && proof && proof.vendorSignature
        ? { countersignMessage: vv.podCountersignMessage(proof.bundle, proof.vendorSignature), signer: proof.receiverAddress } : {}),
    } : null;
    let needView = need ? presentNeed(need, { nowMs: now() }) : null;
    if (needView && !forCharity) {
      let charity = null;
      try {
        if (typeof resolveCharity === 'function') charity = await resolveCharity(need.applicationId);
      } catch { charity = null; }
      const hidden = !charity || protectedApplication(charity);
      if (hidden) {
        needView = publicNeedView(needView, true, charity && (charity.public_bio || charity.bio), need);
      } else {
        const { postalCode, ...rest } = needView;
        needView = rest;
      }
    }
    return {
      needId: block.needId,
      category: care.categoryView(block.serviceCategory),
      serviceState: block.serviceState,
      vouchers: block.voucherCount,
      redeemed: block.counts ? block.counts.redeemed : 0,
      capUsdCentsPerVoucher: block.capUsdCentsPerVoucher,
      clinician: clinician ? { id: clinician.id, displayName: clinician.displayName, payeeAddress: clinician.payeeAddress } : null,
      need: needView,
      gift: escrow ? { escrowId: escrow.id, status: escrow.status, destinationTag: escrow.destinationTag, cancelAfter: escrow.cancelAfter } : null,
      completion,
    };
  }

  // ------------------------------------------------------------------ public

  function handleConfig(response) {
    const d = door();
    return sendJson(response, 200, {
      network,
      open: d.open,
      ...(d.open ? {} : { closedReason: d.error }),
      // A category is enabled only when the care-voucher door, its source door AND its own wing's door are open (dental also needs VERICARE_DENTAL_TESTNET).
      categories: care.CATEGORY_CODES.map((code) => { const v = care.categoryView(code); return { ...v, enabled: v.enabled && d.open && evaluateCareCategoryGate(code, env, network).allowed }; }),
      excludedServices: care.EXCLUDED_SERVICES,
      vouchersPerBlock: { min: care.MIN_VOUCHERS, max: care.MAX_VOUCHERS, default: care.DEFAULT_VOUCHERS },
      certifications: care.CERTIFICATIONS,
      disputeReasons: care.DISPUTE_REASONS,
      commitment: { domain: care.VOUCHER_DOMAIN, encoding: 'SHA-256(UTF-8 domain || 0x00 || UTF-8 voucher_id || 0x00 || 16-byte code)', codeHexChars: 32 },
      feePercent: 0,
      labels: LABELS,
    });
  }

  // ------------------------------------------------------------------ charity

  async function handleVoucherIds(request, response) {
    const ctx = await charitySession(request, response);
    if (!ctx) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    guard.exactFields(body, ['count']);
    if (!applicationDataKey) return err(response, 503, 'care_key_unavailable');
    const out = care.issueVoucherIds({ count: body.count, charityId: ctx.application.id, applicationDataKey, nowMs: now() });
    return sendJson(response, 201, { network, ...out, note: 'Make one 128-bit code per voucher in your browser and send only the commitments. VeriChar never sees the codes.' });
  }

  async function handleCreateBlock(request, response) {
    const ctx = await charitySession(request, response);
    if (!ctx) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    const input = care.validateBlockInput(body);
    if (!categoryDoorOk(response, input.serviceCategory)) return undefined;
    if (!applicationDataKey) return err(response, 503, 'care_key_unavailable');
    care.verifyVoucherIds({ voucherIds: input.vouchers.map((v) => v.voucherId), issuedAt: input.issuedAt, idsToken: input.idsToken, charityId: ctx.application.id, applicationDataKey, nowMs: now() });
    const clinician = await careStore.getClinician(input.clinicianId);
    if (!clinician) return err(response, 404, 'clinician_not_found');
    // Related-party block: the charity's own wallet (or a VeriChar-controlled one) is never the payee.
    if (isRelatedParty(clinician, [ctx.session.address, toClassicAddress(ctx.privateData && ctx.privateData.xrplAccount)])) {
      return err(response, 403, 'related_party_block');
    }
    if (!(await gateOk(response, clinician, { serviceState: input.serviceState, category: input.serviceCategory }))) return undefined;
    const nowMs = now();
    const fields = validateNeedInput({
      item: care.templateItem(input.serviceCategory),
      description: care.templateDescription(input.serviceCategory),
      quantity: input.voucherCount,
      unitPriceXrp: input.unitPriceXrp,
      currency: 'XRP',
      vendorName: clinician.displayName,
      vendorAddress: clinician.payeeAddress,
      listingExpiresAt: input.listingExpiresAt,
      cancelAfterDays: input.cancelAfterDays,
    }, { nowMs, charityAddress: ctx.session.address, controlledAddresses });
    const actor = { account: ctx.session.address, method: 'wallet' };
    const needId = randomUUID();
    const draft = await portalStore.createNeed({ ...fields, id: needId, applicationId: ctx.application.id }, actor, { maxDrafts: 25, draft: true, nowMs });
    if (draft.limit) return err(response, 409, 'draft_limit');
    const expiresAt = care.voucherExpiry(Date.parse(fields.listingExpiresAt), fields.cancelAfterDays, nowMs);
    const block = await careStore.createBlock({
      needId, clinicianId: clinician.id, serviceCategory: input.serviceCategory, serviceState: input.serviceState,
      voucherCount: input.voucherCount, capUsdCentsPerVoucher: input.capUsdCentsPerVoucher,
      beneficiaryCriteriaSha256: input.beneficiaryCriteriaSha256, createdWeek: care.isoWeekStart(nowMs),
    }, input.vouchers.map((v) => ({ ...v, expiresAt })));
    if (block.conflict) {
      await portalStore.withdrawNeed(needId, ctx.application.id, actor, nowMs);
      return err(response, 409, block.conflict);
    }
    const published = await portalStore.publishNeed(needId, ctx.application.id, actor, { maxOpen: 25, nowMs });
    if (!published || published.limit || published.conflict) {
      await portalStore.withdrawNeed(needId, ctx.application.id, actor, nowMs);
      return err(response, 409, published && published.limit ? 'open_need_limit' : 'need_not_published');
    }
    return sendJson(response, 201, { network, block: await blockView(block, published, { forCharity: true }), voucherExpiresAt: expiresAt, labels: LABELS });
  }

  async function charityBlocks(request, response, needId = null) {
    const ctx = await charitySession(request, response, { write: false, allowFlagged: true });
    if (!ctx) return undefined;
    if (needId) {
      const need = await portalStore.getNeed(needId);
      const block = need && need.applicationId === ctx.application.id ? await careStore.getBlock(needId) : null;
      if (!block) return err(response, 404, 'care_block_not_found');
      return sendJson(response, 200, { network, block: await blockView(block, need, { forCharity: true }), labels: LABELS });
    }
    const out = [];
    for (const need of await portalStore.listNeedsForCharity(ctx.application.id)) {
      const block = await careStore.getBlock(need.id);
      if (block) out.push(await blockView(block, need, { forCharity: true }));
    }
    return sendJson(response, 200, { network, blocks: out, labels: LABELS });
  }

  async function handleDecision(request, response, needId) {
    const raw = await readJson(request, response);
    if (!raw) return undefined;
    const decision = raw.decision;
    if (!['confirm', 'dispute'].includes(decision)) return err(response, 400, 'invalid_decision');
    guard.exactFields(raw, decision === 'confirm' ? ['decision', 'signature'] : ['decision', 'reason']);
    // Confirming releases money: ALWAYS a fresh step-up (slide + device unlock + passcode / 2-step).
    const ctx = await charitySession(request, response, { fresh: decision === 'confirm', allowFlagged: decision === 'dispute' });
    if (!ctx) return undefined;
    const need = await portalStore.getNeed(needId);
    const block = need && need.applicationId === ctx.application.id ? await careStore.getBlock(needId) : null;
    if (!block) return err(response, 404, 'care_block_not_found');
    const att = await liveAttestation(needId);
    if (!att || att.status !== 'pending') return err(response, 409, 'attestation_not_pending', { status: att ? att.status : null });
    await deliveryStore.expireProofs(now());
    const proof = await deliveryStore.getProof(att.proofId);
    if (!proof || proof.status !== 'pending') return err(response, 409, 'proof_not_pending');
    if (proof.receiverAddress !== ctx.session.address) return err(response, 403, 'wrong_wallet', { expected: proof.receiverAddress });
    const escrow = await deliveryStore.getEscrow(proof.escrowId);
    if (!escrow || escrow.status !== 'funded') return err(response, 409, 'gift_closed');
    const clinician = await careStore.getClinician(block.clinicianId);

    if (decision === 'dispute') {
      if (!care.DISPUTE_REASONS.includes(raw.reason)) return err(response, 400, 'invalid_reason');
      const statement = 'VeriChar care completion dispute v1\nneed_id: ' + needId + '\nbundle_hash: ' + proof.bundleHash + '\nreason: ' + raw.reason;
      const result = await deliveryStore.decideProof(proof.id, {
        decision: 'dispute', statement, signature: { attestation: 'charity_account_session', address: ctx.session.address },
        decidedBy: proof.receiverAddress, disputeReason: null, releasePackage: null,
      }, now());
      if (result.conflict) return err(response, 409, result.conflict);
      await careStore.setAttestationStatus(att.id, ['pending'], 'disputed', { disputeReason: raw.reason });
      return sendJson(response, 200, { network, decision, block: await blockView(await careStore.getBlock(needId), need, { forCharity: true }) });
    }

    // Confirm: M4-style re-screen of the clinician right before the release becomes possible.
    if (!(await gateOk(response, clinician, { serviceState: block.serviceState, category: block.serviceCategory }))) return undefined;
    const sig = raw.signature;
    if (!sig || typeof sig !== 'object' || Array.isArray(sig) || Object.keys(sig).sort().join(',') !== 'public_key,signature'
      || !PUBLIC_KEY_RE.test(String(sig.public_key)) || !SIGNATURE_RE.test(String(sig.signature))) return err(response, 400, 'invalid_signature');
    if (!(typeof codeHash === 'string' && CODE_HASH_RE.test(codeHash))) return err(response, 503, 'release_preparation_unavailable');
    let facts;
    try { facts = await ledger.escrowFacts({ owner: escrow.owner, sequence: escrow.sequence }); } catch { return err(response, 502, 'testnet_unavailable'); }
    if (!facts) return err(response, 409, 'escrow_not_on_ledger');
    const signature = { public_key: sig.public_key.toUpperCase(), signature: sig.signature.toUpperCase() };
    const trusted = new Set([...(vendorTrust.trustedReceivers || []), proof.receiverAddress]);
    const gate = vv.evaluateVendorReleaseGate({
      tier: vv.TIER_POD,
      proof: { bundle: proof.bundle, vendor_signature: proof.vendorSignature, receiver_signature: signature },
      escrow: facts, finisher: escrow.destination, codeHash, trust: { trustedReceivers: trusted }, nowMs: now(),
    });
    if (!gate.release_authorized) return err(response, 409, 'release_gate_refused', { reason: gate.reason });
    const nowMs = now();
    const pkg = {
      version: 1, network, prepared_at: new Date(nowMs).toISOString(), need_id: proof.needId, bundle_hash: proof.bundleHash,
      escrow: {
        owner: escrow.owner, sequence: escrow.sequence, condition: escrow.condition, destination: escrow.destination,
        destination_tag: escrow.destinationTag, amount_drops: String(escrow.amountDrops), match_method: escrow.matchMethod || 'destination_tag',
        cancel_after: escrow.cancelAfter, refund_window_opens_at: new Date(fromXrplTime(escrow.cancelAfter)).toISOString(),
      },
      unsigned_escrow_finish: gate.unsigned_escrow_finish, audit_event: gate.audit_event, audit_data: gate.audit_data,
      fulfillment_required: true, signing: 'not_signed_by_verichar',
      how_to_release: 'Automatic: the charity unlocks its device and its browser re-locks the charity half of the release key to the clinician key (POST /v1/custody/release-kits/<condition>/charity-half); the clinician\'s own release engine (npm run oracle:auto-release) recovers the fulfillment on the clinician\'s machine and submits EscrowFinish. VeriChar never holds the fulfillment and submits nothing.',
    };
    const result = await deliveryStore.decideProof(proof.id, {
      decision: 'confirm', statement: vv.podCountersignMessage(proof.bundle, proof.vendorSignature), signature,
      decidedBy: proof.receiverAddress, disputeReason: null, releasePackage: pkg,
    }, nowMs);
    if (result.conflict) return err(response, 409, result.conflict);
    await careStore.setAttestationStatus(att.id, ['pending'], 'confirmed');
    return sendJson(response, 200, {
      network, decision, block: await blockView(await careStore.getBlock(needId), need, { forCharity: true }),
      next: 'Unlock this device to re-lock the charity half for the clinician key (POST /v1/custody/release-kits/' + escrow.condition + '/charity-half).',
    });
  }

  // ------------------------------------------------------------------ clinician

  function profileView(c, licenses = []) {
    return {
      id: c.id, payeeAddress: c.payeeAddress, npi: c.npi, npiType: c.npiType, displayName: c.displayName, legalNameOnFile: Boolean(c.legalNameEnc),
      practiceState: c.practiceState, taxonomyCodes: c.taxonomyCodes, preferredPayoutMethod: c.preferredPayoutMethod,
      licenses: licenses.map((l) => ({ state: l.state, profession: l.profession, status: l.status, expiresOn: l.expiresOn, verifiedAt: l.verifiedAt })),
    };
  }

  async function handleProfileGet(request, response) {
    const ctx = await clinicianSession(request, response);
    if (!ctx) return undefined;
    const c = await careStore.getClinicianByAccount(ctx.account.id);
    if (!c) return sendJson(response, 200, { network, profile: null, certifications: care.CERTIFICATIONS, labels: LABELS });
    return sendJson(response, 200, { network, profile: profileView(c, await careStore.listLicenses(c.id)), labels: LABELS });
  }

  async function handleProfilePut(request, response) {
    const ctx = await clinicianSession(request, response, { fresh: true });
    if (!ctx) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    guard.exactFields(body, care.PROFILE_FIELDS, care.PROFILE_OPTIONAL);
    if (!care.npiLuhnOk(body.npi)) return err(response, 400, 'invalid_npi', { field: 'npi' });
    if (!['NPI-1', 'NPI-2'].includes(body.npiType)) return err(response, 400, 'invalid_npi_type', { field: 'npiType' });
    const displayName = guard.safeDisplayText(body.displayName, 'displayName', 120);
    const legalName = guard.safeDisplayText(body.legalName, 'legalName', 120);
    if (typeof body.practiceState !== 'string' || !care.US_STATES.includes(body.practiceState)) return err(response, 400, 'invalid_practice_state', { field: 'practiceState' });
    if (!Array.isArray(body.taxonomyCodes) || body.taxonomyCodes.length < 1 || body.taxonomyCodes.length > 15
      || !body.taxonomyCodes.every((t) => typeof t === 'string' && TAXONOMY_RE.test(t))) return err(response, 400, 'invalid_taxonomy_codes', { field: 'taxonomyCodes' });
    care.validateCertifications(body.certifications, care.PROFILE_CERTS);
    const payout = body.preferredPayoutMethod === undefined ? 'bank_offramp' : body.preferredPayoutMethod;
    if (!['bank_offramp', 'paypal', 'xrp_wallet'].includes(payout)) return err(response, 400, 'invalid_payout_method', { field: 'preferredPayoutMethod' });
    if (!clinicianKey) return err(response, 503, 'clinician_data_key_unavailable');
    if (controlledAddresses.has(ctx.account.address)) return err(response, 403, 'custodial_address_rejected');
    const existing = await careStore.getClinicianByAccount(ctx.account.id);
    const nowMs = now();
    const saved = await careStore.saveClinician({
      id: existing ? existing.id : randomUUID(), accountId: ctx.account.id, payeeAddress: ctx.account.address,
      npi: body.npi, npiType: body.npiType, displayName,
      legalNameEnc: sec.sealSecret(clinicianKey, legalName, 'clinician:' + ctx.account.id + ':legal_name'),
      practiceState: body.practiceState, taxonomyCodes: [...new Set(body.taxonomyCodes)], preferredPayoutMethod: payout,
      relatedPartyAttestedAt: new Date(nowMs).toISOString(), noDoubleBillingAttestedAt: new Date(nowMs).toISOString(),
    }, nowMs);
    if (saved.conflict) return err(response, 409, saved.conflict);
    return sendJson(response, existing ? 200 : 201, { network, profile: profileView(saved, await careStore.listLicenses(saved.id)), next: 'Verify your NPI with CMS NPPES (POST /v1/clinician/npi/verify).' });
  }

  async function handleNpiVerify(request, response) {
    const ctx = await clinicianSession(request, response, { fresh: true });
    if (!ctx) return undefined;
    const c = await clinicianOf(response, ctx);
    if (!c) return undefined;
    if (!nppesClient || !clinicianKey) return err(response, 503, 'screening_unavailable', { datasets: ['nppes'] });
    const view = screeningView(c, clinicianOpenKey);
    let json;
    try { json = await nppesClient.lookup(c.npi); } catch {
      await careStore.recordScreening({ id: randomUUID(), clinicianId: c.id, dataset: 'nppes', outcome: 'unavailable', reasonCode: 'nppes_unavailable' }, now());
      return err(response, 503, 'screening_unavailable', { datasets: ['nppes'] });
    }
    const r = evaluateNppes(json, { npi: c.npi, npiType: c.npiType, legalName: view.legalName, practiceState: c.practiceState });
    await careStore.recordScreening({ id: randomUUID(), clinicianId: c.id, dataset: 'nppes', outcome: r.outcome === 'clear' ? 'clear' : 'hit', reasonCode: r.reason }, now());
    if (r.outcome !== 'clear') return err(response, 403, 'clinician_npi_inactive', { reason: r.reason });
    // Primary source wins: the profile's taxonomy codes become NPPES's own list.
    const codes = [...new Set(r.taxonomyCodes.filter((t) => TAXONOMY_RE.test(t)))].slice(0, 15);
    if (codes.length) await careStore.saveClinician({ ...c, taxonomyCodes: codes }, now());
    return sendJson(response, 200, { network, nppes: { outcome: 'clear', taxonomyCodes: codes }, source: 'CMS NPPES NPI Registry API v2.1' });
  }

  async function handleScreeningGet(request, response) {
    const ctx = await clinicianSession(request, response);
    if (!ctx) return undefined;
    const c = await clinicianOf(response, ctx);
    if (!c) return undefined;
    const out = {};
    for (const d of ['nppes', 'leie', 'sam_exclusions', 'ofac_sdn', 'state_license']) {
      const s = await careStore.latestScreening(c.id, d);
      out[d] = s ? { outcome: s.outcome, reasonCode: s.reasonCode, checkedAt: s.checkedAt } : null;
    }
    return sendJson(response, 200, { network, screening: out, licenses: profileView(c, await careStore.listLicenses(c.id)).licenses });
  }

  async function handleClinicianBlocks(request, response) {
    const ctx = await clinicianSession(request, response);
    if (!ctx) return undefined;
    const c = await clinicianOf(response, ctx);
    if (!c) return undefined;
    const out = [];
    for (const b of await careStore.listBlocksForClinician(c.id)) {
      const need = await portalStore.getNeed(b.needId);
      const charity = need ? await resolveCharity(need.applicationId) : null;
      const view = await blockView(b, need, { forCharity: false });
      out.push({ ...view, charity: charity ? { id: charity.id, name: charity.organization_name || charity.organizationName || null } : null });
    }
    return sendJson(response, 200, { network, blocks: out, labels: LABELS });
  }

  async function ownBlock(response, clinician, needId) {
    const block = await careStore.getBlock(needId);
    if (!block || block.clinicianId !== clinician.id) { err(response, 404, 'care_block_not_found'); return null; }
    return block;
  }

  async function handleRedeem(request, response, needId) {
    const ctx = await clinicianSession(request, response);
    if (!ctx) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    guard.exactFields(body, ['vouchers']);
    if (!Array.isArray(body.vouchers) || body.vouchers.length < 1 || body.vouchers.length > care.MAX_VOUCHERS) return err(response, 400, 'invalid_vouchers');
    const presented = body.vouchers.map((v) => {
      guard.exactFields(v, ['voucherId', 'code']);
      return { voucherId: care.normalizeVoucherId(v.voucherId), code: v.code };
    });
    const c = await clinicianOf(response, ctx);
    if (!c) return undefined;
    const block = await ownBlock(response, c, needId);
    if (!block) return undefined;
    const lockKey = c.id + ':' + needId;
    const lock = badCodes.get(lockKey);
    const nowMs = now();
    if (lock && lock.until > nowMs) { response.setHeader('retry-after', String(Math.ceil((lock.until - nowMs) / 1000))); return err(response, 429, 'too_many_bad_codes'); }
    const escrow = await fundedEscrow(needId);
    if (!escrow) return err(response, 409, 'block_not_funded');
    if (escrow.destination !== c.payeeAddress) return err(response, 409, 'payee_mismatch');
    if (!(await gateOk(response, c, { serviceState: block.serviceState, category: block.serviceCategory }))) return undefined;
    const week = care.isoWeekStart(nowMs);
    const results = [];
    for (const p of presented) {
      const v = await careStore.getVoucher(p.voucherId);
      if (!v || v.needId !== needId) { results.push({ voucherId: p.voucherId, outcome: 'not_found' }); continue; }
      if (!care.verifyCommitment(p.voucherId, p.code, v.commitment)) {
        const cur = badCodes.get(lockKey) || { count: 0, until: 0 };
        cur.count += 1;
        if (cur.count >= BAD_CODE_LIMIT) { cur.until = nowMs + BAD_CODE_LOCK_MS; cur.count = 0; }
        badCodes.set(lockKey, cur);
        results.push({ voucherId: p.voucherId, outcome: 'invalid_code' });
        continue;
      }
      const r = await careStore.redeemVoucher(p.voucherId, needId, week, nowMs);
      results.push({ voucherId: p.voucherId, outcome: r.ok ? 'redeemed' : r.conflict.replace(/^voucher_/, '') });
    }
    const fresh = await careStore.getBlock(needId);
    return sendJson(response, 200, { network, results, redeemed: fresh.counts.redeemed, of: fresh.voucherCount, note: 'Codes are checked and discarded. VeriChar stores only that a voucher was used this week.' });
  }

  async function handleAttest(request, response, needId) {
    const ctx = await clinicianSession(request, response, { fresh: true });
    if (!ctx) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    guard.exactFields(body, ['certifications']);
    care.validateCertifications(body.certifications, care.CERTIFICATION_KEYS);
    const c = await clinicianOf(response, ctx);
    if (!c) return undefined;
    const block = await ownBlock(response, c, needId);
    if (!block) return undefined;
    if (!(await gateOk(response, c, { serviceState: block.serviceState, category: block.serviceCategory }))) return undefined;
    const redeemed = await careStore.listRedeemedVoucherIds(needId);
    if (redeemed.length !== block.voucherCount) return err(response, 409, 'vouchers_outstanding', { redeemed: redeemed.length, of: block.voucherCount });
    const escrow = await fundedEscrow(needId);
    if (!escrow) return err(response, 409, 'block_not_funded');
    if (escrow.destination !== c.payeeAddress) return err(response, 409, 'payee_mismatch');
    const loaded = await shared.loadNeed(needId);
    if (!loaded) return err(response, 404, 'need_not_found');
    if (loaded.charity.flagged_at) return err(response, 409, 'charity_under_review');
    let receiverAddress = null;
    try { receiverAddress = shared.charityWallet(loaded.charity); } catch { receiverAddress = null; }
    if (!receiverAddress) return err(response, 409, 'charity_wallet_unavailable');
    if (isRelatedParty(c, [receiverAddress, escrow.owner])) return err(response, 403, 'related_party_block');
    const nowMs = now();
    const live = await liveAttestation(needId);
    if (live) return err(response, 409, 'attestation_exists', { status: live.status });
    await deliveryStore.expireProofs(nowMs);
    const liveProof = (await deliveryStore.listProofsForEscrows([escrow.id])).find((p) => ['pending', 'confirmed', 'disputed'].includes(p.status));
    if (liveProof) return err(response, 409, 'gift_has_live_proof');
    if (delivery.deliveryStartTooClose(escrow.cancelAfter, nowMs)) return err(response, 409, 'refund_window_too_close');
    const secondsLeft = escrow.cancelAfter - toXrplTime(nowMs);
    const attestation = care.buildAttestation({
      need_id: needId, escrow_owner: escrow.owner, escrow_sequence: escrow.sequence, condition: escrow.condition.toUpperCase(),
      service_category: block.serviceCategory, redeemed_count: redeemed.length, vouchers_sha256: care.vouchersDigest(redeemed),
      attested_week: care.isoWeekLabel(nowMs), clinician_npi: c.npi, payee_address: c.payeeAddress, salt: care.newSalt(),
    });
    let bundle;
    try {
      bundle = vv.createPodBundle({
        escrowOwner: escrow.owner, escrowSequence: escrow.sequence, condition: escrow.condition, vendorAddress: escrow.destination,
        receiverAddress, receiverRole: 'charity', evidenceHashes: [{ kind: 'other', sha256: attestation.sha256 }],
        // Week granularity only: the bundle's delivered_at is Monday 00:00 UTC of this ISO week.
        deliveredAt: care.isoWeekStart(nowMs) + 'T00:00:00.000Z',
        ttlSeconds: Math.min(vv.MAX_TTL_SECONDS || 86400, secondsLeft, 86400), nowMs,
      });
    } catch (error) {
      return err(response, 400, error.reason || 'invalid_proof');
    }
    const bundleHash = vv.podBundleHash(bundle);
    const record = await careStore.createAttestation({
      id: randomUUID(), needId, escrowId: escrow.id, statementTemplate: care.ATTEST_TEMPLATE, attestationText: attestation.text,
      attestationSha256: attestation.sha256, bundle, bundleHash, signerAddress: c.payeeAddress, redeemedCount: redeemed.length,
      attestedWeek: care.isoWeekStart(nowMs), signingExpiresAt: new Date(nowMs + SIGNING_TTL_MS).toISOString(),
      noDoubleBillingCertified: true, noRelatedPartyCertified: true,
    });
    if (record.conflict) return err(response, 409, record.conflict);
    const message = vv.podBundleMessage(bundle);
    return sendJson(response, 201, {
      network,
      attestation: { id: record.id, text: attestation.text, sha256: attestation.sha256, bundleHash, signingExpiresAt: record.signingExpiresAt },
      bundle, signMessage: message, signMessageHex: toHex(message), signer: c.payeeAddress,
      note: 'Sign the message with your payee wallet (raw signature). It commits to every line of the attestation, including the no-double-billing certification. It sends no XRP and costs nothing.',
    });
  }

  /** Restore the live attestation after a reload: the same fields the POST returned, only while it awaits the wallet signature. */
  async function handleAttestGet(request, response, needId) {
    const ctx = await clinicianSession(request, response);
    if (!ctx) return undefined;
    const c = await clinicianOf(response, ctx);
    if (!c) return undefined;
    const block = await ownBlock(response, c, needId);
    if (!block) return undefined;
    const att = await liveAttestation(block.needId);
    if (!att || att.signerAddress !== c.payeeAddress) return sendJson(response, 200, { network, attestation: null });
    const summary = {
      id: att.id, status: att.status, sha256: att.attestationSha256, bundleHash: att.bundleHash, redeemedCount: att.redeemedCount,
      attestedWeek: care.isoWeekLabel(Date.parse(att.attestedWeek + 'T00:00:00Z')), signingExpiresAt: att.signingExpiresAt,
    };
    if (att.status !== 'awaiting_signature') return sendJson(response, 200, { network, attestation: summary });
    const message = vv.podBundleMessage(att.bundle);
    return sendJson(response, 200, {
      network, attestation: { ...summary, text: att.attestationText }, bundle: att.bundle,
      signMessage: message, signMessageHex: toHex(message), signer: c.payeeAddress,
      note: 'Sign the message with your payee wallet (raw signature) before the window closes. It sends no XRP and costs nothing.',
    });
  }

  const PAYOUT_METHODS = ['bank_offramp', 'paypal', 'xrp_wallet'];
  /** Exact decimal XRP text from integer drops (no floating point). */
  const xrpText = (drops) => {
    const d = BigInt(drops);
    const frac = (d % 1000000n).toString().padStart(6, '0').replace(/0+$/, '');
    return (d / 1000000n).toString() + (frac ? '.' + frac : '');
  };
  function settlementStatus(escrow, block, att) {
    if (escrow.status === 'released') return 'released';
    if (escrow.status === 'refunded') return 'refunded';
    if (!att) return (block.counts ? block.counts.redeemed : 0) >= block.voucherCount ? 'ready_to_attest' : 'awaiting_service';
    return { awaiting_signature: 'awaiting_signature', pending: 'awaiting_charity_confirmation', confirmed: 'release_pending', disputed: 'disputed' }[att.status] || 'awaiting_service';
  }

  /** The clinician's own settlements: one row per funded care block. No voucher ids, codes or patient data. */
  const records = require('./branchRecords');

  /**
   * GET /v1/clinician/payouts(.csv): the signed-in clinician's own settlements.
   * ?format=csv (or the .csv path) downloads every settlement; ?year= keeps one UTC year.
   */
  async function handlePayouts(request, response, url) {
    const forceCsv = url.pathname === '/v1/clinician/payouts.csv';
    if (!forceCsv && url.searchParams.get('format') !== 'csv') return handlePayoutsGet(request, response);
    let q;
    try {
      q = records.parseRecordsQuery(url.searchParams, { scope: 'clinician', forceCsv });
    } catch (error) {
      if (error instanceof records.EarningsError) return err(response, error.status, error.code, error.field ? { field: error.field } : {});
      throw error;
    }
    const captured = { status: 0, body: null };
    const sink = {
      writeHead(status) { captured.status = status; },
      setHeader() {},
      get headersSent() { return captured.status !== 0; },
      end(body) { captured.body = body; },
    };
    await handlePayoutsGet(request, sink);
    if (captured.status !== 200) {
      response.writeHead(captured.status || 503, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      response.end(captured.body || JSON.stringify({ error: 'care_unavailable' }));
      return undefined;
    }
    const payouts = JSON.parse(captured.body);
    return records.sendCsv(response, records.clinicianPayoutsCsv(payouts, { year: q.year }),
      'vericare-clinician-payouts-' + (q.year === null ? 'all' : q.year) + '.csv');
  }

  async function handlePayoutsGet(request, response) {
    const ctx = await clinicianSession(request, response);
    if (!ctx) return undefined;
    const c = await clinicianOf(response, ctx);
    if (!c) return undefined;
    await careStore.expireAttestations(now());
    const blocks = (await careStore.listBlocksForClinician(c.id)).filter((b) => b.clinicianId === c.id);
    const escrows = blocks.length ? await deliveryStore.listEscrowsForNeeds(blocks.map((b) => b.needId)) : [];
    const rows = [];
    for (const b of blocks) {
      const att = await careStore.getLiveAttestation(b.needId);
      for (const e of escrows.filter((x) => x.needId === b.needId && x.destination === c.payeeAddress)) {
        rows.push({
          needId: b.needId, category: care.categoryView(b.serviceCategory).label, serviceCategory: b.serviceCategory,
          amountDrops: e.amountDrops, amountXrp: xrpText(e.amountDrops), currency: 'XRP',
          rail: c.preferredPayoutMethod, status: settlementStatus(e, b, att), escrowStatus: e.status,
          week: att ? care.isoWeekLabel(Date.parse(att.attestedWeek + 'T00:00:00Z')) : null,
          fundedAt: e.createdOnLedgerAt || e.linkedAt, cancelAfter: e.cancelAfter, closedAt: e.closedAt,
          finishTxHash: e.status === 'released' ? e.closeTxHash : null,
          finishTxUrl: e.status === 'released' ? delivery.explorerTx(e.closeTxHash) : null,
          createTxHash: e.createTxHash, createTxUrl: delivery.explorerTx(e.createTxHash),
        });
      }
    }
    rows.sort((x, y) => String(y.fundedAt).localeCompare(String(x.fundedAt)));
    const sum = (statuses) => rows.filter((r) => statuses.includes(r.status)).reduce((t, r) => t + BigInt(r.amountDrops), 0n);
    return sendJson(response, 200, {
      network, preferredPayoutMethod: c.preferredPayoutMethod, payeeAddress: c.payeeAddress, settlements: rows,
      totals: {
        releasedDrops: sum(['released']).toString(), releasedXrp: xrpText(sum(['released'])),
        pendingDrops: sum(['awaiting_service', 'ready_to_attest', 'awaiting_signature', 'awaiting_charity_confirmation', 'release_pending', 'disputed']).toString(),
      },
      note: 'VeriChar never holds funds: each release goes from the donor-funded escrow straight to your own wallet. The rail is only your off-ramp preference.',
    });
  }

  /** Change only the payout rail. Legal name, NPI and every attestation stay as they are. */
  async function handlePayoutPreference(request, response) {
    const ctx = await clinicianSession(request, response, { fresh: true });
    if (!ctx) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    guard.exactFields(body, ['preferredPayoutMethod']);
    if (!PAYOUT_METHODS.includes(body.preferredPayoutMethod)) return err(response, 400, 'invalid_payout_method', { field: 'preferredPayoutMethod' });
    const c = await clinicianOf(response, ctx);
    if (!c) return undefined;
    const saved = await careStore.saveClinician({ ...c, preferredPayoutMethod: body.preferredPayoutMethod }, now());
    if (saved.conflict) return err(response, 409, saved.conflict);
    return sendJson(response, 200, { network, profile: profileView(saved, await careStore.listLicenses(saved.id)) });
  }

  async function handleAttestFinish(request, response, attestationId) {
    const ctx = await clinicianSession(request, response, { fresh: true });
    if (!ctx) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    guard.exactFields(body, ['signature']);
    const sig = body.signature;
    if (!sig || typeof sig !== 'object' || Array.isArray(sig) || Object.keys(sig).sort().join(',') !== 'public_key,signature'
      || !PUBLIC_KEY_RE.test(String(sig.public_key)) || !SIGNATURE_RE.test(String(sig.signature))) return err(response, 400, 'invalid_signature');
    const c = await clinicianOf(response, ctx);
    if (!c) return undefined;
    const att = await careStore.getAttestation(attestationId);
    if (!att || att.signerAddress !== c.payeeAddress) return err(response, 404, 'attestation_not_found');
    if (att.status !== 'awaiting_signature') return err(response, 409, 'attestation_not_awaiting_signature', { status: att.status });
    const nowMs = now();
    if (Date.parse(att.signingExpiresAt) <= nowMs) {
      await careStore.expireAttestations(nowMs);
      return err(response, 410, 'attestation_signing_expired');
    }
    let derived;
    try { derived = xrpl.deriveAddress(sig.public_key.toUpperCase()); } catch { return err(response, 400, 'invalid_signature'); }
    if (derived !== att.signerAddress) return err(response, 403, 'wrong_wallet', { expected: att.signerAddress });
    let good = false;
    try { good = xrpl.verifyKeypairSignature(toHex(vv.podBundleMessage(att.bundle)), sig.signature.toUpperCase(), sig.public_key.toUpperCase()); } catch { good = false; }
    if (!good) return err(response, 400, 'bad_signature');
    // Integrity: the bundle's only evidence is this attestation's hash.
    if (sha256Hex(Buffer.from(att.attestationText, 'utf8')) !== att.attestationSha256
      || att.bundle.evidence_hashes.length !== 1 || att.bundle.evidence_hashes[0].sha256 !== att.attestationSha256) return err(response, 409, 'attestation_integrity');
    const signature = { public_key: sig.public_key.toUpperCase(), signature: sig.signature.toUpperCase() };
    await deliveryStore.expireProofs(nowMs);
    const proofId = randomUUID();
    try {
      await deliveryStore.createProof({
        id: proofId, escrowId: att.escrowId, needId: att.needId, bundle: att.bundle, bundleHash: att.bundleHash,
        receiverAddress: att.bundle.receiver_address, vendorStatement: CARE_PROOF_STATEMENT + '\nattestation_sha256: ' + att.attestationSha256,
        expiresAt: att.bundle.expires_at,
      }, nowMs);
    } catch {
      return err(response, 409, 'gift_has_live_proof');
    }
    const activated = await careStore.activateAttestation(att.id, { signature: signature.signature, signerPublicKey: signature.public_key, proofId }, nowMs);
    if (activated.conflict) return err(response, 409, activated.conflict);
    const proof = await deliveryStore.activateProof(proofId, signature, nowMs);
    if (proof.conflict) {
      await careStore.setAttestationStatus(att.id, ['pending'], 'abandoned');
      return err(response, 409, proof.conflict);
    }
    return sendJson(response, 200, {
      network, attestation: { id: att.id, status: 'pending', bundleHash: att.bundleHash },
      next: 'The charity confirms in its portal with its slider, device unlock and passcode or 2-step code. Your release engine then submits the release.',
    });
  }

  // ------------------------------------------------------------------ reviewer

  function reviewer(request, response) {
    const principal = authenticateReviewer(request);
    if (!principal) { err(response, 401, 'unauthorized'); return null; }
    if (!principal.scopes.includes('applications:review')) { err(response, 403, 'insufficient_scope'); return null; }
    return principal;
  }

  async function handleReviewerLicense(request, response, clinicianId) {
    const principal = reviewer(request, response);
    if (!principal) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    guard.exactFields(body, ['state', 'profession', 'licenseNumber', 'status', 'expiresOn', 'sourceUrl', 'evidenceSha256']);
    const c = await careStore.getClinician(clinicianId);
    if (!c) return err(response, 404, 'clinician_not_found');
    if (!care.US_STATES.includes(body.state)) return err(response, 400, 'invalid_state', { field: 'state' });
    if (!care.LICENSE_PROFESSIONS.includes(body.profession)) return err(response, 400, 'invalid_profession', { field: 'profession' });
    if (!care.LICENSE_STATUSES.includes(body.status)) return err(response, 400, 'invalid_status', { field: 'status' });
    if (typeof body.licenseNumber !== 'string' || !/^[A-Za-z0-9.-]{1,40}$/.test(body.licenseNumber)) return err(response, 400, 'invalid_license_number', { field: 'licenseNumber' });
    if (typeof body.expiresOn !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(body.expiresOn) || !Number.isFinite(Date.parse(body.expiresOn + 'T00:00:00Z'))) return err(response, 400, 'invalid_expires_on', { field: 'expiresOn' });
    let url;
    try { url = new URL(body.sourceUrl); } catch { url = null; }
    if (!url || url.protocol !== 'https:' || body.sourceUrl.length > 2048) return err(response, 400, 'invalid_source_url', { field: 'sourceUrl' });
    if (typeof body.evidenceSha256 !== 'string' || !HEX64.test(body.evidenceSha256)) return err(response, 400, 'invalid_evidence_sha256', { field: 'evidenceSha256' });
    const nowMs = now();
    const today = new Date(nowMs).toISOString().slice(0, 10);
    if (body.status === 'active' && body.expiresOn <= today) return err(response, 400, 'license_already_expired', { field: 'expiresOn' });
    if (!clinicianKey) return err(response, 503, 'clinician_data_key_unavailable');
    const number = body.licenseNumber.toUpperCase();
    const saved = await careStore.upsertLicense({
      id: randomUUID(), clinicianId, state: body.state, profession: body.profession,
      licenseNumberEnc: sec.sealSecret(clinicianKey, number, 'clinician:' + c.accountId + ':license:' + body.state + ':' + body.profession),
      licenseNumberHash: sha256Hex('verichar/license-number/v1\u0000' + body.state + '\u0000' + number),
      status: body.status, expiresOn: body.expiresOn, verifiedBy: String(principal.tenantId || 'reviewer').slice(0, 120),
      verifiedAt: new Date(nowMs).toISOString(), sourceUrl: body.sourceUrl, evidenceSha256: body.evidenceSha256,
    });
    const v = evaluateLicense([saved], { state: saved.state, category: null, nowMs });
    await careStore.recordScreening({ id: randomUUID(), clinicianId, dataset: 'state_license', outcome: v.ok ? 'clear' : (v.status === 403 ? 'hit' : 'unavailable'), reviewedBy: String(principal.tenantId || 'reviewer').slice(0, 120), reasonCode: v.ok ? null : v.error }, nowMs);
    return sendJson(response, 201, { network, license: { state: saved.state, profession: saved.profession, status: saved.status, expiresOn: saved.expiresOn, verifiedAt: saved.verifiedAt } });
  }

  async function handleReviewerLeie(request, response, clinicianId) {
    const principal = reviewer(request, response);
    if (!principal) return undefined;
    const body = await readJson(request, response);
    if (!body) return undefined;
    guard.exactFields(body, ['outcome', 'leieSyncId']);
    if (!['clear', 'hit'].includes(body.outcome)) return err(response, 400, 'invalid_outcome');
    if (typeof body.leieSyncId !== 'string' || !new RegExp('^' + UUID + '$', 'i').test(body.leieSyncId)) return err(response, 400, 'invalid_leie_sync_id');
    const c = await careStore.getClinician(clinicianId);
    if (!c) return err(response, 404, 'clinician_not_found');
    const s = await careStore.recordScreening({
      id: randomUUID(), clinicianId, dataset: 'leie', outcome: body.outcome, datasetSyncId: body.leieSyncId.toLowerCase(),
      reviewedBy: String(principal.tenantId || 'reviewer').slice(0, 120), reasonCode: body.outcome === 'clear' ? 'name_match_cleared' : 'name_match_confirmed',
    }, now());
    return sendJson(response, 201, { network, review: { outcome: s.outcome, reasonCode: s.reasonCode, checkedAt: s.checkedAt } });
  }

  async function handleReviewerGet(request, response, clinicianId) {
    if (!reviewer(request, response)) return undefined;
    const c = await careStore.getClinician(clinicianId);
    if (!c) return err(response, 404, 'clinician_not_found');
    const screening = {};
    for (const d of ['nppes', 'leie', 'sam_exclusions', 'ofac_sdn', 'state_license']) {
      const s = await careStore.latestScreening(c.id, d);
      screening[d] = s ? { outcome: s.outcome, reasonCode: s.reasonCode, checkedAt: s.checkedAt, reviewedBy: s.reviewedBy } : null;
    }
    return sendJson(response, 200, { network, clinician: profileView(c, await careStore.listLicenses(c.id)), screening });
  }

  // ------------------------------------------------------------------ pre-hooks on shared routes

  /**
   * Care needs reuse the donor / custody routes, but never the goods paths. Returns true when
   * the request was answered here (refused); false to let the normal route handle it.
   */
  async function careNeedHooks(request, response, url) {
    const path = url.pathname;
    let m;
    const needFromEscrow = async (escrowId) => { const e = await deliveryStore.getEscrow(escrowId.toLowerCase()); return e ? e.needId : null; };
    if ((m = ROUTES.giftStart.exec(path)) && request.method === 'POST') {
      const needId = m[1].toLowerCase();
      const block = await careStore.getBlock(needId);
      if (!block) return false;
      guard.assertJsonOnly(request);
      const body = await readBody(request);
      if (body && typeof body === 'object' && !Array.isArray(body)) guard.assertNoPhi({ method: body.method, account: body.account }, url.searchParams);
      if (!doorOpen(response)) return true;
      const need = await portalStore.getNeed(needId);
      const charity = need ? await resolveCharity(need.applicationId) : null;
      let charityAddress = null;
      try { charityAddress = charity ? shared.charityWallet(charity) : null; } catch { charityAddress = null; }
      const donor = body && typeof body.account === 'string' ? body.account : null;
      const clinician = await careStore.getClinician(block.clinicianId);
      if (!clinician) return err(response, 503, 'screening_unavailable'), true;
      // Related party: the charity's wallet or the clinician's own account cannot fund its block.
      if (donor && (donor === charityAddress || donor === clinician.payeeAddress)) return err(response, 403, 'related_party_gift'), true;
      // Post-quantum release keys (hybrid ML-KEM-768 + P-256) are mandatory for care blocks.
      const keys = await donorStore.getReleaseKeys(needId);
      if (keys && keys.vendor && keys.charity && !(keys.vendor.mlKemPublicKey && keys.charity.mlKemPublicKey)) return err(response, 409, 'release_key_not_post_quantum'), true;
      if (!(await gateOk(response, clinician, { serviceState: block.serviceState, category: block.serviceCategory, donorAccount: donor }))) return true;
      return false;
    }
    if ((m = ROUTES.releaseKeys.exec(path)) && request.method === 'POST') {
      const needId = m[1].toLowerCase();
      if (!(await careStore.isCareNeed(needId))) return false;
      guard.assertJsonOnly(request);
      if (!doorOpen(response)) return true;
      const body = await readBody(request);
      if (body && typeof body === 'object' && !body.mlKemPublicKey) return err(response, 400, 'release_key_not_post_quantum', { note: 'Care blocks need a hybrid ML-KEM-768 + P-256 release key.' }), true;
      return false;
    }
    if ((m = ROUTES.charityHalf.exec(path)) && request.method === 'POST') {
      const kit = await donorStore.getReleaseKit(m[1].toUpperCase());
      const block = kit ? await careStore.getBlock(kit.needId) : null;
      if (!block) return false;
      if (!doorOpen(response)) return true;
      const clinician = await careStore.getClinician(block.clinicianId);
      if (!clinician) return err(response, 503, 'screening_unavailable'), true;
      // M4 place: re-screen the clinician right before the release becomes possible.
      if (!(await gateOk(response, clinician, { serviceState: block.serviceState, category: block.serviceCategory }))) return true;
      return false;
    }
    if ((m = ROUTES.goodsProof.exec(path)) && request.method === 'POST') {
      const needId = await needFromEscrow(m[1]);
      if (needId && (await careStore.isCareNeed(needId))) return err(response, 409, 'care_uses_clinician_attestation'), true;
      return false;
    }
    if ((m = ROUTES.goodsDecision.exec(path)) && request.method === 'POST') {
      const proof = await deliveryStore.getProof(m[1].toLowerCase());
      if (proof && (await careStore.isCareNeed(proof.needId))) return err(response, 409, 'care_uses_care_confirmation'), true;
      return false;
    }
    if ((m = ROUTES.shipment.exec(path))) {
      const needId = await needFromEscrow(m[1]);
      if (needId && (await careStore.isCareNeed(needId))) return err(response, 409, 'care_shipping_forbidden'), true;
      return false;
    }
    if ((m = ROUTES.needEdit.exec(path)) && (request.method === 'PUT' || request.method === 'PATCH')) {
      if (await careStore.isCareNeed(m[1].toLowerCase())) return err(response, 409, 'care_block_immutable'), true;
      return false;
    }
    return false;
  }

  // ------------------------------------------------------------------ dispatch

  async function handleCare(request, response, url) {
    const path = url.pathname;
    const medical = MEDICAL_PREFIXES.some((p) => path.startsWith(p));
    try {
      if (!medical) return await careNeedHooks(request, response, url);
      // Layer 1 + 3: JSON only (no uploads / photos / multipart), no PHI or upload / GPS keys
      // anywhere in the body or the query string.
      guard.assertJsonOnly(request);
      if (['POST', 'PUT', 'PATCH'].includes(request.method)) {
        const body = await readBody(request);
        if (body && typeof body === 'object') guard.assertNoPhi(body, url.searchParams);
      } else {
        guard.assertNoPhi({}, url.searchParams);
      }
      if (path === '/v1/care/config') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return handleConfig(response), true;
      }
      if (!doorOpen(response)) return true;
      if (!careStore) return err(response, 503, 'care_unavailable'), true;
      let m;
      if (path === '/v1/care/voucher-ids') {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleVoucherIds(request, response), true;
      }
      if (path === '/v1/care/blocks') {
        if (request.method === 'POST') return await handleCreateBlock(request, response), true;
        if (request.method === 'GET') return await charityBlocks(request, response), true;
        return methodNotAllowed(response, 'GET, POST'), true;
      }
      if ((m = ROUTES.block.exec(path))) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await charityBlocks(request, response, m[1].toLowerCase()), true;
      }
      if ((m = ROUTES.decision.exec(path))) {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleDecision(request, response, m[1].toLowerCase()), true;
      }
      if (path === '/v1/clinician/profile') {
        if (request.method === 'GET') return await handleProfileGet(request, response), true;
        if (request.method === 'PUT') return await handleProfilePut(request, response), true;
        return methodNotAllowed(response, 'GET, PUT'), true;
      }
      if (path === '/v1/clinician/npi/verify') {
        if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
        return await handleNpiVerify(request, response), true;
      }
      if (path === '/v1/clinician/payouts' || path === '/v1/clinician/payouts.csv') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handlePayouts(request, response, url), true;
      }
      if (path === '/v1/clinician/payout-preference') {
        if (request.method !== 'PATCH') return methodNotAllowed(response, 'PATCH'), true;
        return await handlePayoutPreference(request, response), true;
      }
      if (path === '/v1/clinician/screening') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleScreeningGet(request, response), true;
      }
      if (path === '/v1/clinician/blocks') {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleClinicianBlocks(request, response), true;
      }
      if ((m = ROUTES.attest.exec(path))) {
        if (request.method === 'GET') return await handleAttestGet(request, response, m[1].toLowerCase()), true;
        if (request.method !== 'POST') return methodNotAllowed(response, 'GET, POST'), true;
        return await handleAttest(request, response, m[1].toLowerCase()), true;
      }
      for (const [re, handler] of [[ROUTES.redeem, handleRedeem], [ROUTES.attestFinish, handleAttestFinish],
        [ROUTES.reviewerLicenses, handleReviewerLicense], [ROUTES.reviewerLeie, handleReviewerLeie]]) {
        if ((m = re.exec(path))) {
          if (request.method !== 'POST') return methodNotAllowed(response, 'POST'), true;
          return await handler(request, response, m[1].toLowerCase()), true;
        }
      }
      if ((m = ROUTES.reviewerClinician.exec(path))) {
        if (request.method !== 'GET') return methodNotAllowed(response, 'GET'), true;
        return await handleReviewerGet(request, response, m[1].toLowerCase()), true;
      }
      return err(response, 404, 'not_found'), true;
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      if (!response.headersSent && sendKnownError(response, error)) return true;
      console.error('Care request failed (' + (error && error.code ? error.code : 'error') + ').');
      if (!response.headersSent) err(response, 503, 'care_unavailable');
      return true;
    }
  }

  return handleCare;
}

module.exports = { createCareRoutes, createCareGate, makeNppesCheck, screeningView, CARE_LABELS: LABELS, CARE_PROOF_STATEMENT };
