'use strict';

/**
 * Enterprise grants (December 2026): a signed-in enterprise account funds a verified charity
 * need from ITS OWN linked company wallet, signed in Xaman. Same escrow as the Donate flow
 * (donorApi.js / donorGifts.js): the release lock is made on the company's own device, the
 * EscrowCreate is payable only to the need's vendor, carries the device's PREIMAGE-SHA-256
 * Condition, and uses the company's policy cancel_after_days for CancelAfter.
 * Zero custody: VeriChar prepares an unsigned transaction; the company's Xaman signs and
 * submits it. VeriChar never signs, submits, or holds funds or keys. 0% platform fee.
 *
 *   POST /v1/enterprise/needs/:needId/grants   { condition, sealedEnvelope, oracleShares, policy }
 *        full enterprise session (passcode + 2-step) with a linked wallet
 *   POST /v1/enterprise/grants/:grantId/finish {}
 *        links the grant once the validated ledger shows the EscrowCreate, and only when its
 *        owner is this enterprise account's linked wallet (so it lands in this company's trail)
 *
 * Gates, in order: enterprise session + linked wallet, Testnet only, release keys, charity
 * wallet binding, release kit shape, need open, not funded, OFAC / IRS / SAM screening
 * (screening_stale pauses giving), policy valid, dual sign-off threshold (blocked, not
 * multisig), per-grant cap, policy CancelAfter within the need's terms, credential window.
 */

const { NETWORK, REQUIRE_POST_QUANTUM } = require('./config');
const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const gifts = require('./donorGifts');
const { escrowBelongsToRequest } = require('./donorGiftOwnership');
const { verifySignedTxPayload } = require('./xamanSignIn');
const { createCheckoutQuoteService } = require('./checkoutQuote');
const { startLedgerIndex, LedgerUnavailable, tracksLedgerWait, ledgerWaitEnded, prepareNoLls, judgeNoLastLedger } = require('./escrowLedgerWait');
const { checkReleaseKitShape, CONDITION_RE } = require('./releaseKit');
const { DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS, assertCancelAfterWithinCredentialExpiration } = require('./credentialLifecycle');
const { shippingSnapshotOf } = require('./shippingTiers');
const { createSlidingWindow } = require('./securityHeaders');
const enterprisePortal = require('./enterprisePortal');
const { toXrplTime, fromXrplTime } = require('./xrplEpoch');

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const START_RE = new RegExp('^/v1/enterprise/needs/(' + UUID + ')/grants$', 'i');
const FINISH_RE = new RegExp('^/v1/enterprise/grants/(' + UUID + ')/finish$', 'i');
const TX_HASH_RE = /^[0-9A-Fa-f]{64}$/;
const START_FIELDS = ['condition', 'sealedEnvelope', 'oracleShares', 'policy', 'quote'];
const STARTS_PER_MINUTE = 20;

function createEnterpriseGrantRoutes({
  sendJson,
  portalStore,
  deliveryStore,
  donorStore,
  shared,
  requireRoleSession,
  ledger,
  xamanClient = null,
  screeningGate = null,
  enterprisePortalUrl = 'https://verichar.net/enterprise',
  now = Date.now,
  network = NETWORK,
  requirePostQuantum = REQUIRE_POST_QUANTUM,
  checkoutQuote = null,
}) {
  const quotes = checkoutQuote || createCheckoutQuoteService({ now, allowUnconfigured: true });
  function signedPendingHold(rec) {
    return Boolean(rec && rec.method === 'xaman' && (rec.noLlsPending === true || Number.isInteger(rec.lastLedgerSequence)) && Number.isInteger(rec.cancelAfter));
  }

  function heldUntilOf(rec) {
    if (signedPendingHold(rec)) {
      return new Date(fromXrplTime(rec.cancelAfter)).toISOString();
    }
    return rec.expiresAt;
  }

  const starts = createSlidingWindow({ windowMs: 60_000, now, maxKeys: 1 });
  const { loadNeed, linkFromLedger, ledgerAllowed, readObjectBody, methodNotAllowed, charityWallet } = shared;

  const keyUnsigned = (k) => Boolean(k && (k.attestation === 'charity_wallet_session' || (!k.signature && k.attestation !== 'xaman_signin_memo')));
  const keysPostQuantum = (keys) => Boolean(keys && keys.vendor && keys.charity && keys.vendor.mlKemPublicKey && keys.charity.mlKemPublicKey);
  function pausedReason(keys) {
    if (!keys || !keys.vendor || !keys.charity) return 'release_keys_not_registered';
    if (keyUnsigned(keys.vendor) || keyUnsigned(keys.charity)) return 'release_key_unsigned';
    if (requirePostQuantum && !keysPostQuantum(keys)) return 'release_key_not_post_quantum';
    return null;
  }
  function charityWalletReason(keys, walletAddress) {
    if (!walletAddress) return 'charity_wallet_unavailable';
    if (keys && keys.charity && keys.charity.signerAddress !== walletAddress) return 'charity_wallet_mismatch';
    return null;
  }
  async function screen(response, input) {
    if (!screeningGate) return true;
    const g = await screeningGate.check(input);
    if (g && g.ok) return true;
    sendJson(response, (g && g.status) || 503, {
      error: (g && g.error) || 'screening_unavailable', ...(g && g.datasets ? { datasets: g.datasets } : {}), ...(g && g.list ? { list: g.list } : {}),
    });
    return false;
  }
  async function readRecipientCredentialState(address) {
    if (!ledger) return null;
    if (typeof ledger.readRecipientCredential === 'function') {
      const state = await ledger.readRecipientCredential(address);
      if (!state) return null;
      return {
        exists: state.exists !== false,
        accepted: Boolean(state.accepted),
        expiration: state.expiration ?? null,
        closeTime: Number.isInteger(state.closeTime) ? state.closeTime : null,
      };
    }
    return null;
  }

  async function handleStart(request, response, needId) {
    const ctx = await requireRoleSession(request, response, { role: 'enterprise' });
    if (!ctx) return undefined;
    const account = ctx.account.address;
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (Object.keys(body).some((k) => !START_FIELDS.includes(k))) return sendJson(response, 400, { error: 'unknown_field' });
    // Testnet only: Mainnet grants stay closed until every readiness gate is signed off.
    if (network !== 'testnet') return sendJson(response, 403, { error: 'mainnet_grants_closed' });
    if (!xamanClient) return sendJson(response, 503, { error: 'xaman_not_configured' });
    const condition = typeof body.condition === 'string' ? body.condition.toUpperCase() : '';
    if (!CONDITION_RE.test(condition)) return sendJson(response, 400, { error: 'invalid_condition' });

    // The company's giving policy, validated by the same validator as POST /v1/enterprise/policy/validate.
    let policyResult;
    try {
      policyResult = enterprisePortal.validatePolicy(body.policy);
    } catch (e) {
      return sendJson(response, 400, { error: (e && e.code) || 'invalid_policy' });
    }
    if (!policyResult || policyResult.valid !== true || !policyResult.normalized_policy) {
      return sendJson(response, 400, { error: 'invalid_policy', errors: (policyResult && policyResult.errors) || [] });
    }
    const policy = policyResult.normalized_policy;

    const nowMs = now();
    const loaded = await loadNeed(needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    if (!loaded.need.vendorAddress) return sendJson(response, 409, { error: 'need_not_claimed' });
    const keys = await donorStore.getReleaseKeys(needId);
    const paused = pausedReason(keys);
    if (paused) return sendJson(response, 409, { error: paused });
    let charityAddress = null;
    try { charityAddress = charityWallet(loaded.charity); } catch { charityAddress = null; }
    const walletProblem = charityWalletReason(keys, charityAddress);
    if (walletProblem) return sendJson(response, 409, { error: walletProblem });
    let resolvedAmountDrops = null;
    let quoteAudit = null;
    const hasUsd = Number.isSafeInteger(loaded.need.amountUsdCents) && loaded.need.amountUsdCents > 0;
    if (body.quote !== undefined && body.quote !== null) {
      const donorBinding = account ? `wallet:${account}` : '';
      const vq = quotes.verifyQuote(body.quote, {
        needId,
        need: loaded.need,
        network,
        amountUsdCents: loaded.need.amountUsdCents,
        donorBinding,
        nowMs,
      });
      if (!vq.ok) return sendJson(response, vq.status, { error: vq.code });
      resolvedAmountDrops = vq.amountDrops;
      quoteAudit = vq.audit;
    } else if (!hasUsd && loaded.need.totalDrops != null) {
      resolvedAmountDrops = String(loaded.need.totalDrops);
    } else {
      return sendJson(response, 400, { error: 'quote_required' });
    }

    let kitError;
    try {
      kitError = await checkReleaseKitShape({ sealedEnvelope: body.sealedEnvelope, oracleShares: body.oracleShares }, {
        condition, needId, destination: loaded.need.vendorAddress, destinationTag: loaded.need.destinationTag, amountDrops: resolvedAmountDrops,
      }, keys, { requirePostQuantum });
    } catch {
      kitError = 'release_kit_wrong_gift';
    }
    if (kitError) return sendJson(response, 400, { error: kitError });
    const publicRow = (await portalStore.listPublicNeeds({ nowMs, charityId: loaded.need.applicationId })).find((n) => n.id === needId);
    if (!publicRow) return sendJson(response, 409, { error: 'need_not_open' });
    if (account === loaded.need.vendorAddress) return sendJson(response, 400, { error: 'donor_is_vendor' });
    const live = (await deliveryStore.listEscrowsForNeeds([needId])).some((e) => e.status === 'funded' || e.status === 'released');
    if (live) return sendJson(response, 409, { error: 'need_already_funded' });
    if (!(await screen(response, { vendorAddress: loaded.need.vendorAddress, vendorName: loaded.need.vendorName, donorAccount: account }))) return undefined;

    // Policy: dual sign-off is not built yet (no multisig), so a grant at or above the
    // threshold is refused rather than allowed with one signature.
    const cents = loaded.need.amountUsdCents;
    if (!Number.isSafeInteger(Number(cents)) || cents == null || Number(cents) < 1) return sendJson(response, 409, { error: 'need_amount_usd_missing' });
    const amountUsd = Number(cents) / 100;
    if (amountUsd >= policy.dual_approval_threshold_usd) {
      return sendJson(response, 409, { error: 'dual_signoff_required', amountUsd, dualApprovalThresholdUsd: policy.dual_approval_threshold_usd });
    }
    if (policy.caps && Number.isFinite(policy.caps.per_grant_usd) && amountUsd > policy.caps.per_grant_usd) {
      return sendJson(response, 409, { error: 'over_per_grant_cap', amountUsd, perGrantUsd: policy.caps.per_grant_usd });
    }

    const need = loaded.need;
    const cancelAfterDays = policy.cancel_after_days;
    const nowRipple = toXrplTime(nowMs);
    const cancelAfter = nowRipple + cancelAfterDays * 86400;
    // The ledger link check accepts CancelAfter up to the need's listing expiry + its own window.
    const latest = toXrplTime(Date.parse(need.listingExpiresAt)) + need.cancelAfterDays * 86400;
    if (!Number.isFinite(latest) || cancelAfter > latest) {
      return sendJson(response, 409, { error: 'policy_cancel_after_beyond_need_terms', policyCancelAfterDays: cancelAfterDays, needCancelAfterDays: need.cancelAfterDays });
    }
    if (!starts.hit('start', STARTS_PER_MINUTE).allowed) {
      response.setHeader('retry-after', '60');
      return sendJson(response, 429, { error: 'donor_busy' });
    }
    const shipping = shippingSnapshotOf(need);
    const credState = await readRecipientCredentialState(need.vendorAddress);
    if (credState && credState.exists === false) return sendJson(response, 409, { error: 'credential_not_accepted' });
    try {
      assertCancelAfterWithinCredentialExpiration({
        cancelAfter,
        credentialExpiration: credState ? credState.expiration : null,
        credentialAccepted: credState ? credState.accepted : undefined,
        bufferSeconds: DEFAULT_CREDENTIAL_EXPIRY_BUFFER_SECONDS,
        nowRipple: credState && Number.isInteger(credState.closeTime) ? credState.closeTime : nowRipple,
        shipmentCutoffSeconds: shipping.shippingCutoffSeconds,
        enforceMinShippableWindow: true,
      });
    } catch (err) {
      return sendJson(response, 409, { error: err.code || 'cancel_after_exceeds_credential_expiration' });
    }

    const startIndex = await startLedgerIndex(ledger);
    if (startIndex === null) return sendJson(response, 502, { error: 'testnet_unavailable' });
    const started = await donorStore.startRequest({
      startLedgerIndex: startIndex,
      id: randomUUID(),
      needId,
      condition,
      sealedEnvelope: body.sealedEnvelope,
      oracleShares: body.oracleShares,
      destination: need.vendorAddress,
      destinationTag: need.destinationTag,
      amountDrops: resolvedAmountDrops,
      cancelAfter,
      method: 'xaman',
      donorAccount: account,
      lastLedgerSequence: null,
      expiresAt: nowMs + gifts.RESERVATION_SECONDS * 1000,
      shippingTier: shipping.shippingTier,
      shippingCutoffSeconds: shipping.shippingCutoffSeconds,
      ...(quoteAudit || {}),
    }, nowMs);
    if (started.conflict) return sendJson(response, 409, { error: started.conflict });
    // Same builder as Donate, with the policy's CancelAfter and the company's linked wallet as Account,
    // so only that wallet can sign it.
    const tx = gifts.buildDonorEscrowCreate({
      need: { ...need, totalDrops: resolvedAmountDrops, cancelAfterDays }, condition: started.condition, account, nowMs, lastLedgerSequence: null,
    });
    if (tx.CancelAfter !== cancelAfter || tx.Account !== account || tx.Destination !== need.vendorAddress) {
      return sendJson(response, 500, { error: 'grant_tx_mismatch' });
    }
    await deliveryStore.logNeedEvent(needId, 'gift_requested', account, 'donor',
      { requestId: started.id, method: 'xaman', destinationTag: need.destinationTag, enterprise: true, policyHash: policyResult.policy_hash }, nowMs);

    const out = {
      network,
      grant: {
        id: started.id, needId, destinationTag: need.destinationTag, heldUntil: heldUntilOf(started), condition: started.condition,
        account, amountUsd, cancelAfterDays, policyHash: policyResult.policy_hash,
      },
      releaseKit: { url: '/v1/custody/release-kits/' + started.condition },
      unsignedTx: tx,
      custody: 'none',
      platformFee: '0%',
    };
    try {
      const url = new URL(enterprisePortalUrl);
      url.searchParams.set('xaman', 'grant');
      url.searchParams.set('challenge', started.id);
      const created = await xamanClient.createPayload(gifts.xamanTxPayloadBody(tx, {
        returnUrl: url.toString(),
        instruction: ('Fund ' + need.quantity + ' × ' + need.item + ' (XRPL Testnet). Locked for ' + need.vendorName + ', gift tag ' + need.destinationTag + '. Paid out only on confirmed delivery, or returned to your company after the refund window.').slice(0, 280),
        kind: 'enterprise_escrow_create',
      }));
      await donorStore.setPayload(started.id, created.uuid);
      out.xaman = { signUrl: created.signUrl, qrUrl: created.qrUrl, websocketUrl: created.websocketUrl };
    } catch {
      if (typeof donorStore.releaseReservation === 'function') await donorStore.releaseReservation(started.id, now());
      return sendJson(response, 503, { error: 'xaman_unavailable' });
    }
    return sendJson(response, 201, out);
  }

  async function releaseIfSupported(id) {
    if (typeof donorStore.releaseReservation === 'function') await donorStore.releaseReservation(id, now());
  }

  async function txHashFor(reqRecord, expectedAccount) {
    if (reqRecord.method !== 'xaman' || !reqRecord.payloadUuid || !xamanClient) return { state: 'waiting_for_signature' };
    let payload;
    try {
      payload = await xamanClient.getPayload(reqRecord.payloadUuid);
    } catch {
      return { error: 'xaman_unavailable', status: 503 };
    }
    return verifySignedTxPayload(payload, {
      payloadUuid: reqRecord.payloadUuid,
      txType: 'EscrowCreate',
      expectedAccount,
      expiresAtMs: Date.parse(reqRecord.expiresAt),
      nowMs: now(),
    });
  }

  async function handleFinish(request, response, grantId) {
    const ctx = await requireRoleSession(request, response, { role: 'enterprise' });
    if (!ctx) return undefined;
    const account = ctx.account.address;
    const body = await readObjectBody(request, response);
    if (!body) return undefined;
    if (Object.keys(body).length) return sendJson(response, 400, { error: 'unknown_field' });
    let reqRecord = await donorStore.getRequest(grantId);
    // Only the grant this company started from its own linked wallet.
    if (!reqRecord || reqRecord.donorAccount !== account) return sendJson(response, 404, { error: 'grant_not_found' });
    if (reqRecord.status === 'linked') {
      return sendJson(response, 200, { network, state: 'linked', grant: { id: reqRecord.id, escrowId: reqRecord.escrowId, createTxHash: reqRecord.createTxHash, createTxUrl: gifts.explorerTx(reqRecord.createTxHash) } });
    }
    let found = await txHashFor(reqRecord, account);
    if (found.error && reqRecord.noLlsPending && reqRecord.signedTxHash && (found.error === 'xaman_unavailable' || found.error === 'xaman_payload_mismatch')) {
      found = { hash: reqRecord.signedTxHash };
    }
    if (found.error) return sendJson(response, found.status, { error: found.error });
    if (reqRecord.method === 'xaman' && Number.isInteger(found.lastLedgerSequence) && typeof donorStore.recordSignedLls === 'function') {
      const saved = await donorStore.recordSignedLls(reqRecord.id, { hash: found.hash || null, lastLedgerSequence: found.lastLedgerSequence });
      if (saved) reqRecord = saved;
    }
    if (found.state === 'wrong_network') {
      await releaseIfSupported(reqRecord.id);
      return sendJson(response, 409, { error: 'wrong_network', expected: network, actual: found.dispatchedNetwork });
    }
    if (found.state === 'wrong_account') {
      await releaseIfSupported(reqRecord.id);
      return sendJson(response, 409, { error: 'grant_wrong_owner' });
    }
    if (found.state === 'tx_failed') {
      await releaseIfSupported(reqRecord.id);
      return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: found.txResult, ...(found.hash ? { createTxUrl: gifts.explorerTx(found.hash) } : {}) });
    }
    if (found.state === 'declined' || found.state === 'expired') {
      if (reqRecord.noLlsPending) {
        found = { state: 'waiting_for_ledger', payloadResolved: true };
      } else {
        await releaseIfSupported(reqRecord.id);
        return sendJson(response, 202, { network, state: found.state, heldUntil: heldUntilOf(reqRecord) });
      }
    }
    if (found.state === 'waiting_for_ledger' && found.payloadResolved === true && tracksLedgerWait(reqRecord, found)
      && typeof ledger.validatedLedgerIndex === 'function') {
      let dropped;
      try {
        dropped = await ledgerWaitEnded({ ledger, donorStore }, reqRecord, found);
      } catch (error) {
        if (!(error instanceof LedgerUnavailable)) throw error;
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
      if (dropped) {
        await releaseIfSupported(reqRecord.id);
        return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: dropped });
      }
    }
    if (found.state) {
      let facts = null;
      try {
        facts = await prepareNoLls({ donorStore }, reqRecord, found);
      } catch (error) {
        if (!(error instanceof LedgerUnavailable)) throw error;
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
      if (facts && found.state === 'waiting_for_ledger' && found.payloadResolved === true) {
        if (!ledgerAllowed(response)) return undefined;
        let judged;
        try {
          judged = await judgeNoLastLedger(ledger, facts);
        } catch (error) {
          if (!(error instanceof LedgerUnavailable)) throw error;
          return sendJson(response, 502, { error: 'testnet_unavailable' });
        }
        if (judged.kind === 'failed') {
          await releaseIfSupported(reqRecord.id);
          return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: judged.result, createTxUrl: gifts.explorerTx(facts.hash) });
        }
        if (judged.kind === 'landed') found = { hash: facts.hash };
      }
      if (found.state) return sendJson(response, 202, { network, state: found.state, heldUntil: heldUntilOf(reqRecord), signedPendingHold: signedPendingHold(reqRecord), ...(typeof found.payloadResolved === 'boolean' ? { payloadResolved: found.payloadResolved } : {}) });
    }
    if (!ledgerAllowed(response)) return undefined;
    let created;
    try {
      if (typeof ledger.inspectEscrowCreateTx === 'function') {
        const inspected = await ledger.inspectEscrowCreateTx(found.hash);
        if (inspected.status === 'failed') {
          if (escrowBelongsToRequest(inspected, reqRecord)) await releaseIfSupported(reqRecord.id);
          return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: inspected.result, createTxUrl: gifts.explorerTx(found.hash) });
        }
        if (inspected.status === 'not_escrow_create') {
          return sendJson(response, 409, { error: 'not_escrow_create', createTxUrl: gifts.explorerTx(found.hash) });
        }
        created = inspected.status === 'ok' ? inspected : null;
      } else {
        created = await ledger.readEscrowCreateTx(found.hash);
      }
    } catch {
      return sendJson(response, 502, { error: 'testnet_unavailable' });
    }
    // Not validated yet. Once the validated ledger is past the signed transaction's
    // LastLedgerSequence it can never be included, so end the grant and free the need.
    if (!created) {
      let dropped = null;
      try {
        const facts = await prepareNoLls({ donorStore }, reqRecord, found);
        if (facts) {
          const judged = await judgeNoLastLedger(ledger, facts);
          if (judged.kind === 'landed') created = judged.inspected;
          else if (judged.kind === 'failed') dropped = judged.result;
        } else {
          dropped = await ledgerWaitEnded({ ledger, donorStore }, reqRecord, found);
        }
      } catch (error) {
        if (!(error instanceof LedgerUnavailable)) throw error;
        return sendJson(response, 502, { error: 'testnet_unavailable' });
      }
      if (!created && dropped) {
        await releaseIfSupported(reqRecord.id);
        return sendJson(response, 409, { error: 'escrow_tx_failed', txResult: dropped, ...(found.hash ? { createTxUrl: gifts.explorerTx(found.hash) } : {}) });
      }
      if (!created) return sendJson(response, 202, { network, state: 'waiting_for_ledger', heldUntil: heldUntilOf(reqRecord), signedPendingHold: signedPendingHold(reqRecord), payloadResolved: true });
    }
    if (created.owner !== account) return sendJson(response, 409, { error: 'grant_wrong_owner' });
    if (created.amount != null && reqRecord.amountDrops != null && String(created.amount) !== String(reqRecord.amountDrops)) {
      return sendJson(response, 409, { error: 'escrow_amount_mismatch', createTxUrl: gifts.explorerTx(found.hash) });
    }
    const loaded = await loadNeed(reqRecord.needId);
    if (!loaded) return sendJson(response, 404, { error: 'need_not_found' });
    const linked = await linkFromLedger(loaded, created.owner, created.sequence, {
      condition: reqRecord.condition,
      amountDrops: reqRecord.amountDrops,
      giftRequest: reqRecord,
      shipping: reqRecord.shippingTier && Number.isInteger(reqRecord.shippingCutoffSeconds)
        ? { shippingTier: reqRecord.shippingTier, shippingCutoffSeconds: reqRecord.shippingCutoffSeconds }
        : shippingSnapshotOf(loaded.need),
    });
    if (linked.status !== 201) {
      if (linked.body && linked.body.error === 'escrow_cancel_after_passed' && linked.releaseReservation) await releaseIfSupported(reqRecord.id);
      return sendJson(response, linked.status, { ...linked.body, createTxUrl: gifts.explorerTx(found.hash) });
    }
    await donorStore.markLinked(reqRecord.id, { escrowId: linked.escrow.id, createTxHash: linked.escrow.createTxHash, donorAccount: created.owner }, now());
    return sendJson(response, 201, {
      network,
      state: 'linked',
      grant: { id: reqRecord.id, escrowId: linked.escrow.id, createTxHash: linked.escrow.createTxHash, createTxUrl: gifts.explorerTx(linked.escrow.createTxHash) },
      escrow: linked.body.escrow,
    });
  }

  return async function handleEnterpriseGrants(request, response, url) {
    const path = url.pathname;
    const start = START_RE.exec(path);
    const finish = start ? null : FINISH_RE.exec(path);
    if (!start && !finish) return false;
    try {
      if (request.method !== 'POST') { methodNotAllowed(response, 'POST'); return true; }
      if (start) await handleStart(request, response, start[1].toLowerCase());
      else await handleFinish(request, response, finish[1].toLowerCase());
      return true;
    } catch (error) {
      if (error && error.name === 'JsonDepthError') throw error;
      console.error('Enterprise grant request failed.');
      if (!response.headersSent) sendJson(response, 503, { error: 'enterprise_unavailable' });
      return true;
    }
  };
}

module.exports = { createEnterpriseGrantRoutes };
