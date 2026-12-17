'use strict';

/**
 * Reviewer workflow API (VeriChar Verified review on Testnet). Every route requires a
 * bearer token from API_TOKENS_JSON with the applications:review scope; anything else is
 * 401 / 403. Nothing here signs, submits, or moves funds, and the closed product doors in
 * compliance.js stay closed: `verified` is the application status that unlocks the Testnet
 * Charity Portal, not an on-chain credential, an IRS determination, or a sanctions
 * clearance.
 *
 *   GET  /v1/reviewer/whoami                         token check for the reviewer page
 *   GET  /v1/reviewer/registry/status                dataset freshness, last re-screen
 *   POST /v1/reviewer/registry/sync                  start a dataset download (background)
 *   POST /v1/reviewer/rescreen                       re-screen every verified charity now
 *   GET  /v1/reviewer/applications/:id/review        details, checklist, screen, trail
 *   POST /v1/reviewer/applications/:id/screen        run the IRS / OFAC screen now
 *   POST /v1/reviewer/applications/:id/checks        record one manual checklist item
 *   POST /v1/reviewer/applications/:id/status        move status (verified needs the checklist)
 *   POST /v1/reviewer/applications/:id/flag/clear    accept a re-screening flag with a note
 */

const { decryptPrivateData, encryptPrivateData, getApplicationDataKey } = require('./applicationData');
const {
  ChecklistInputError, evaluateChecklist, validateManualCheck, validateNote,
} = require('./reviewerChecklist');
const { screenCharity, rescreenVerifiedCharities } = require('./charityRescreen');
const { toClassicAddress } = require('./charityPortal');
const { NETWORK } = require('./config');
const { normalizeDatasetList } = require('./registryDatasets');

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const APP_ROUTE = new RegExp(`^/v1/reviewer/applications/(${UUID})/(review|screen|checks|status|flag/clear)$`, 'i');
const TRANSITIONS = Object.freeze({
  submitted: ['in_review'],
  in_review: ['verified', 'rejected'],
  rejected: ['in_review'],
  verified: ['in_review'],
});
const LABELS = Object.freeze({
  network: 'Testnet',
  verification: 'VeriChar review of dated public records. Not an IRS determination letter, a legal sanctions clearance, or a tax receipt.',
  verified: 'Verified unlocks the Testnet Charity Portal and the public directory (when the charity opted in). It is not an on-chain credential; issuing credentials stays a closed product door.',
  custody: 'VeriChar never holds funds.',
});

function createReviewerRoutes({
  sendJson, readBody, authenticate, applicationStore, reviewStore, registry, applicationDataKey, now = Date.now,
}) {
  function dataKey() {
    return getApplicationDataKey(applicationDataKey);
  }

  function encryptNote(text) {
    return text ? encryptPrivateData({ note: text }, dataKey()) : null;
  }

  function decryptNote(note) {
    if (!note) return null;
    try {
      return decryptPrivateData({ private_data: note.data, private_nonce: note.nonce, private_auth_tag: note.authTag }, dataKey()).note;
    } catch {
      return '[note could not be decrypted]';
    }
  }

  function presentEvent(e) {
    return { ...e, note: decryptNote(e.note) };
  }

  async function body(request, response) {
    const parsed = await readBody(request);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      sendJson(response, 400, { error: 'invalid_json_or_body_too_large' });
      return null;
    }
    return parsed;
  }

  function method(request, response, allowed) {
    if (request.method === allowed) return true;
    response.setHeader('allow', allowed);
    sendJson(response, 405, { error: 'method_not_allowed' });
    return false;
  }

  function requireRegistry(response) {
    if (registry) return true;
    sendJson(response, 503, { error: 'registry_unavailable' });
    return false;
  }

  async function checklistFor(application, privateData) {
    if (application.kind !== 'charity') return null;
    const [screening, manualChecks, state] = await Promise.all([
      reviewStore.latestScreening(application.id),
      reviewStore.latestManualChecks(application.id),
      reviewStore.getReviewState(application.id),
    ]);
    return {
      screening,
      state,
      checklist: evaluateChecklist({
        screening,
        walletProof: state ? { at: state.walletProofAt, account: state.walletProofAccount } : null,
        applicationAccount: toClassicAddress(privateData.xrplAccount),
        manualChecks,
        nowMs: now(),
        ein: privateData.taxId,
        network: NETWORK,
      }),
    };
  }

  async function loadApplication(id, response) {
    const application = await applicationStore.getForReview(id);
    if (!application) {
      sendJson(response, 404, { error: 'application_not_found' });
      return null;
    }
    return { application, privateData: decryptPrivateData(application, dataKey()) };
  }

  async function handleReview(response, id) {
    const loaded = await loadApplication(id, response);
    if (!loaded) return;
    const { application, privateData } = loaded;
    const review = await checklistFor(application, privateData);
    let irsRecord = null;
    if (application.kind === 'charity' && privateData.taxId) {
      try {
        irsRecord = await applicationStore.getIrsEoBmfRecordByEin(privateData.taxId);
      } catch {
        irsRecord = { status: 'lookup_unavailable', record: null };
      }
    }
    const events = (await reviewStore.listEvents(application.id)).map(presentEvent);
    sendJson(response, 200, {
      application: {
        id: application.id,
        kind: application.kind,
        status: application.status,
        publicListing: application.public_listing === true,
        createdAt: application.created_at,
        updatedAt: application.updated_at,
        privateData,
      },
      irsRecord,
      screening: review?.screening || null,
      checklist: review?.checklist || null,
      reviewState: review?.state || (await reviewStore.getReviewState(application.id)),
      transitions: TRANSITIONS[application.status] || [],
      events,
      labels: LABELS,
    });
  }

  async function handleScreen(response, id, principal) {
    if (!requireRegistry(response)) return;
    const loaded = await loadApplication(id, response);
    if (!loaded) return;
    if (loaded.application.kind !== 'charity') {
      sendJson(response, 409, { error: 'not_a_charity_application' });
      return;
    }
    const { details, eoBmfRecord } = await screenCharity({ privateData: loaded.privateData, lookup: registry.lookup });
    await reviewStore.addEvent(id, { eventType: 'screening', details: { ...details, trigger: 'reviewer' }, reviewerId: principal.tenantId });
    const review = await checklistFor(loaded.application, loaded.privateData);
    sendJson(response, 200, {
      screening: review.screening,
      eoBmfRecord,
      checklist: review.checklist,
      labels: LABELS,
    });
  }

  async function handleCheck(request, response, id, principal) {
    const parsed = await body(request, response);
    if (!parsed) return;
    let check;
    try {
      check = validateManualCheck(parsed);
    } catch (error) {
      if (error instanceof ChecklistInputError) {
        sendJson(response, 400, { error: error.code, ...(error.field ? { field: error.field } : {}) });
        return;
      }
      throw error;
    }
    const loaded = await loadApplication(id, response);
    if (!loaded) return;
    if (loaded.application.kind !== 'charity') {
      sendJson(response, 409, { error: 'not_a_charity_application' });
      return;
    }
    const event = await reviewStore.addEvent(id, {
      eventType: 'manual_check',
      itemKey: check.item,
      result: check.result,
      evidenceUrl: check.evidenceUrl,
      note: encryptNote(check.note),
      details: {},
      reviewerId: principal.tenantId,
    });
    const review = await checklistFor(loaded.application, loaded.privateData);
    sendJson(response, 201, { event: presentEvent(event), checklist: review.checklist });
  }

  async function handleStatus(request, response, id, principal) {
    const parsed = await body(request, response);
    if (!parsed) return;
    for (const key of Object.keys(parsed)) {
      if (!['status', 'note'].includes(key)) {
        sendJson(response, 400, { error: 'unknown_field', field: key });
        return;
      }
    }
    if (!['in_review', 'verified', 'rejected'].includes(parsed.status)) {
      sendJson(response, 400, { error: 'invalid_status' });
      return;
    }
    let note;
    try {
      note = validateNote(parsed.note, { required: parsed.status === 'rejected' });
    } catch (error) {
      if (error instanceof ChecklistInputError) {
        sendJson(response, 400, { error: error.code, field: 'note' });
        return;
      }
      throw error;
    }
    const loaded = await loadApplication(id, response);
    if (!loaded) return;
    const { application, privateData } = loaded;
    if (!(TRANSITIONS[application.status] || []).includes(parsed.status)) {
      sendJson(response, 409, { error: 'invalid_status_transition', status: application.status });
      return;
    }
    let acceptedReasons = null;
    let publicProfile = null;
    if (parsed.status === 'verified') {
      if (application.kind === 'charity') {
        const review = await checklistFor(application, privateData);
        if (!review.checklist.complete) {
          sendJson(response, 409, {
            error: 'verification_checklist_incomplete',
            missing: review.checklist.missing,
            checklist: review.checklist,
          });
          return;
        }
        acceptedReasons = review.screening.reasons;
      }
      if (application.public_listing) {
        publicProfile = {
          name: privateData.organizationName,
          summary: privateData.publicSummary,
          account: privateData.xrplAccount,
        };
      }
    }
    const result = await applicationStore.review(id, parsed.status, principal.tenantId, publicProfile);
    if (!result) {
      sendJson(response, 404, { error: 'application_not_found' });
      return;
    }
    if (result.conflict) {
      sendJson(response, 409, { error: 'invalid_status_transition', status: result.status });
      return;
    }
    if (acceptedReasons) await reviewStore.clearFlag(id, acceptedReasons);
    await reviewStore.addEvent(id, {
      eventType: 'status_change',
      fromStatus: application.status,
      toStatus: parsed.status,
      note: encryptNote(note),
      details: parsed.status === 'verified' && application.kind === 'charity' ? { checklistComplete: true } : {},
      reviewerId: principal.tenantId,
    });
    sendJson(response, 200, { application: result });
  }

  async function handleFlagClear(request, response, id, principal) {
    const parsed = await body(request, response);
    if (!parsed) return;
    let note;
    try {
      note = validateNote(parsed.note, { required: true });
    } catch (error) {
      if (error instanceof ChecklistInputError) {
        sendJson(response, 400, { error: error.code, field: 'note' });
        return;
      }
      throw error;
    }
    const loaded = await loadApplication(id, response);
    if (!loaded) return;
    const state = await reviewStore.getReviewState(id);
    if (!state?.flaggedAt) {
      sendJson(response, 409, { error: 'not_flagged' });
      return;
    }
    const screening = await reviewStore.latestScreening(id);
    if (!screening || screening.datasetProblems.length) {
      sendJson(response, 409, { error: 'screening_required' });
      return;
    }
    // The reviewer accepts exactly the reasons on the latest screen; anything new flags again.
    await reviewStore.clearFlag(id, screening.reasons);
    await reviewStore.addEvent(id, {
      eventType: 'flag_cleared',
      details: { acceptedReasons: screening.reasons, previousFlagReasons: state.flagReasons || [] },
      note: encryptNote(note),
      reviewerId: principal.tenantId,
    });
    sendJson(response, 200, { cleared: true, acceptedReasons: screening.reasons });
  }

  /** @returns {Promise<boolean>} true when the route was handled */
  return async function handleReviewer(request, response, url) {
    const path = url.pathname;
    const appRoute = APP_ROUTE.exec(path);
    const known = appRoute || [
      '/v1/reviewer/whoami', '/v1/reviewer/registry/status', '/v1/reviewer/registry/sync', '/v1/reviewer/rescreen',
    ].includes(path);
    if (!known) return false;

    const principal = authenticate(request);
    if (!principal) {
      sendJson(response, 401, { error: 'unauthorized' });
      return true;
    }
    if (!principal.scopes.includes('applications:review')) {
      sendJson(response, 403, { error: 'insufficient_scope' });
      return true;
    }

    try {
      if (path === '/v1/reviewer/whoami') {
        if (!method(request, response, 'GET')) return true;
        sendJson(response, 200, { reviewer: principal.tenantId, scopes: principal.scopes, network: 'testnet' });
        return true;
      }
      if (path === '/v1/reviewer/registry/status') {
        if (!method(request, response, 'GET')) return true;
        if (!requireRegistry(response)) return true;
        const [status, lastRescreen] = await Promise.all([registry.status(), reviewStore.latestRescreenRun()]);
        sendJson(response, 200, { registry: status, lastRescreen, labels: LABELS });
        return true;
      }
      if (path === '/v1/reviewer/registry/sync') {
        if (!method(request, response, 'POST')) return true;
        if (!requireRegistry(response)) return true;
        const parsed = await body(request, response);
        if (!parsed) return true;
        let datasets;
        try {
          datasets = normalizeDatasetList(parsed.datasets);
        } catch {
          sendJson(response, 400, { error: 'invalid_datasets' });
          return true;
        }
        const started = registry.startSync(datasets, 'reviewer');
        if (!started.started) {
          sendJson(response, 409, { error: 'sync_in_progress' });
          return true;
        }
        sendJson(response, 202, { started: true, datasets });
        return true;
      }
      if (path === '/v1/reviewer/rescreen') {
        if (!method(request, response, 'POST')) return true;
        if (!requireRegistry(response)) return true;
        const run = await rescreenVerifiedCharities({
          reviewStore, lookup: registry.lookup, dataKey: dataKey(), now, trigger: 'reviewer',
        });
        sendJson(response, 200, { run });
        return true;
      }

      const [, id, action] = appRoute;
      const lowerId = id.toLowerCase();
      if (action === 'review') {
        if (!method(request, response, 'GET')) return true;
        await handleReview(response, lowerId);
        return true;
      }
      if (!method(request, response, 'POST')) return true;
      if (action === 'screen') await handleScreen(response, lowerId, principal);
      else if (action === 'checks') await handleCheck(request, response, lowerId, principal);
      else if (action === 'status') await handleStatus(request, response, lowerId, principal);
      else await handleFlagClear(request, response, lowerId, principal);
      return true;
    } catch (error) {
      if (response.headersSent) throw error;
      if (error?.name === 'JsonDepthError') throw error;
      console.error('Reviewer request failed.');
      sendJson(response, 503, { error: 'application_service_unavailable' });
      return true;
    }
  };
}

/**
 * Background dataset sync for the API process: one at a time per instance, and the
 * Postgres advisory lock in registryDatasets.js keeps the cron job from overlapping.
 */
function createRegistryService({
  pool, fetchImpl = globalThis.fetch, now = Date.now, sync, getStatus, lookup, afterSync = async () => {},
}) {
  let running = null;
  return {
    lookup,
    async status() {
      const status = await getStatus(pool, now());
      return { ...status, syncRunning: status.syncRunning || Boolean(running) };
    },
    startSync(datasets, trigger) {
      if (running) return { started: false };
      running = (async () => {
        try {
          const result = await sync({ pool, datasets, trigger, fetchImpl, now });
          if (!result.skipped && result.results.some((r) => r.status === 'success')) await afterSync(result);
        } catch {
          console.error('Registry dataset sync failed.');
        } finally {
          running = null;
        }
      })();
      return { started: true };
    },
    /** For tests and graceful shutdown. */
    async idle() {
      if (running) await running;
    },
  };
}

module.exports = { createReviewerRoutes, createRegistryService, TRANSITIONS, LABELS };
