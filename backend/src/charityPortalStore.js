'use strict';

/**
 * Persistence for the Charity Portal: sessions and itemized needs.
 *
 * Two stores with one interface, following walletProofNonces.js:
 *   - createMemoryCharityPortalStore(): single-process Maps (local dev, tests).
 *   - createPgCharityPortalStore({ pool }): Postgres tables from
 *     migrations/004_charity_portal.sql, safe across several API instances.
 *
 * Interface (records use camelCase; drops are decimal strings):
 *   createSession({ tokenHash, applicationId, address, expiresAt, authMethod })   -> Promise<void>
 *   getSession(tokenHash, nowMs)              -> Promise<{ applicationId, address, expiresAt, authMethod }|null>
 *   revokeSession(tokenHash, nowMs)           -> Promise<boolean>
 *   listNeedsForCharity(applicationId)        -> Promise<NeedRecord[]>
 *   createNeed(record, actor, { maxOpen, maxDrafts, draft, nowMs }) -> Promise<NeedRecord|{ limit: true }>
 *   updateNeed(id, applicationId, fields, actor, nowMs, { statuses }) -> Promise<NeedRecord|null|{ conflict, status }>
 *   withdrawNeed(id, applicationId, actor, nowMs)       -> Promise<NeedRecord|null|{ conflict, status }>
 *   publishNeed(id, applicationId, actor, { maxOpen, nowMs }) -> Promise<NeedRecord|null|{ conflict, status }|{ limit: true }>
 *   listPublicNeeds({ nowMs, charityId })     -> Promise<Array<NeedRecord & { charity }>>
 *   createXamanRequest(record) / getXamanRequest(id) / finishXamanRequest(id, outcome, nowMs) -> boolean
 *   countEmailCodes(emailHash, sinceMs) / createEmailCode(record) / attemptEmailCode(emailHash, nowMs, maxAttempts)
 *   consumeEmailCode(id, nowMs) -> boolean
 * `actor` is the session's XRPL account (string) or { account, method } where method is
 * 'wallet' or 'email'; it is written to the append-only need event log.
 * Drafts are private: never in listPublicNeeds and not counted toward the open-need cap.
 * A need is public only while it is open and unexpired AND its charity application is
 * verified with an approved public directory listing.
 */

const { Pool } = require('pg');
const { presentBio } = require('./charityBio');
const { claimedAreaFor, normalizeArea } = require('./charityArea');
const { allocateDestinationTag, isDestinationTag, toClassicAddress } = require('./charityPortal');

const TAG_ATTEMPTS = 32;
const MAX_ACTIVE_CLAIMS = 25;

const NEED_COLUMNS = `id, application_id, status, item, quantity, unit_price_drops::text AS unit_price_drops,
  total_drops::text AS total_drops, amount_usd_cents::text AS amount_usd_cents, currency, vendor_name, vendor_address, vendor_destination_tag,
  claimed_by_member_id, claimed_at, trade_category, postal_code, claimed_area,
  destination_tag, destination_tag_source, destination_tag_assigned_at, description, listing_expires_at, cancel_after_days, created_at, updated_at, withdrawn_at, published_at,
  shipping_tier, shipping_cutoff_seconds`;

const NEED_COLUMNS_N = NEED_COLUMNS.split(',').map((c) => `n.${c.trim()}`).join(', ');

const iso = (value) => (value == null ? null : new Date(value).toISOString());

/**
 * The charity as a public listing shows it. walletAddress is the verified charity's linked
 * XRPL account in classic form (H2 follow-up): the donor's browser checks that the need's
 * charity release key was signed by exactly this account before it encrypts anything.
 * null when the application has no valid linked account (giving to its needs is paused).
 */
function publicCharity(id, name, account, bio = null) {
  const clean = presentBio(bio);
  return { id, name, account: account || null, walletAddress: toClassicAddress(account), ...(clean ? { bio: clean } : {}) };
}

function needFromRow(row) {
  return {
    id: row.id,
    applicationId: row.application_id,
    status: row.status,
    item: row.item,
    quantity: Number(row.quantity),
    unitPriceDrops: row.unit_price_drops == null ? null : String(row.unit_price_drops),
    totalDrops: row.total_drops == null ? null : String(row.total_drops),
    amountUsdCents: row.amount_usd_cents == null ? null : Number(row.amount_usd_cents),
    currency: row.currency,
    vendorName: row.vendor_name || null,
    vendorAddress: row.vendor_address || null,
    vendorDestinationTag: row.vendor_destination_tag == null ? null : Number(row.vendor_destination_tag),
    claimedByMemberId: row.claimed_by_member_id || null,
    ...(row.claimed_area ? { claimedArea: normalizeArea(row.claimed_area) } : {}),
    ...(row.trade_category ? { tradeCategory: row.trade_category } : {}),
    ...(row.postal_code ? { postalCode: row.postal_code } : {}),
    claimedAt: iso(row.claimed_at),
    destinationTag: row.destination_tag == null ? null : Number(row.destination_tag),
    destinationTagSource: row.destination_tag_source,
    destinationTagAssignedAt: iso(row.destination_tag_assigned_at),
    description: row.description,
    listingExpiresAt: iso(row.listing_expires_at),
    cancelAfterDays: Number(row.cancel_after_days),
    // Shipping tier snapshot (migration 028); null on older needs -> domestic_express in the app.
    shippingTier: row.shipping_tier || null,
    shippingCutoffSeconds: row.shipping_cutoff_seconds == null ? null : Number(row.shipping_cutoff_seconds),
    createdAt: iso(row.created_at),
    updatedAt: iso(row.updated_at),
    withdrawnAt: iso(row.withdrawn_at),
    publishedAt: iso(row.published_at),
  };
}

function actorOf(actor) {
  if (actor && typeof actor === 'object') return { account: actor.account, method: actor.method === 'email' ? 'email' : actor.method === 'account' ? 'account' : 'wallet' };
  return { account: actor, method: 'wallet' };
}

function xamanRequestFromRow(row) {
  return {
    id: row.id,
    secretHash: row.secret_hash,
    payloadUuid: row.payload_uuid,
    nonce: row.nonce,
    messageHash: row.message_hash,
    issuedAt: iso(row.issued_at),
    ein: { data: row.ein_data, nonce: row.ein_nonce, authTag: row.ein_auth_tag },
    expiresAt: iso(row.expires_at),
    consumedAt: iso(row.consumed_at),
    outcome: row.outcome || null,
  };
}

// The destination tag is never editable: it is the need's stable identity on the ledger.
function lockedDeliveryFields(n, fields, bindVeriProMember) {
  if (bindVeriProMember || !(n.vendorAddress || n.claimedByMemberId)) return false;
  const tradeChanged = Object.hasOwn(fields, 'tradeCategory') && fields.tradeCategory !== undefined
    && (fields.tradeCategory || 'general_contracting') !== (n.tradeCategory || 'general_contracting');
  const postalChanged = Object.hasOwn(fields, 'postalCode') && fields.postalCode !== undefined
    && String(fields.postalCode || '') !== String(n.postalCode || '');
  return tradeChanged || postalChanged;
}

const EDITABLE = ['item', 'quantity', 'unitPriceDrops', 'totalDrops', 'amountUsdCents', 'currency', 'vendorName',
  'vendorAddress', 'description', 'listingExpiresAt', 'cancelAfterDays',
  'shippingTier', 'shippingCutoffSeconds', 'tradeCategory', 'postalCode'];

// The payee never changes while a gift request or escrow exists, and an assigned payee
// never changes. Native VeriPro jobs are the one exception: their first value is the
// poster's placeholder, replaced once by the pro who accepts the job.
const FUNDED_SQL = (alias) => "(EXISTS (SELECT 1 FROM donor_gift_requests g WHERE g.need_id = " + alias + ".id)"
  + " OR EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = " + alias + ".id))";

function payeeChange(current, fields) {
  const address = fields.vendorAddress || null;
  const name = fields.vendorName || null;
  if (!address && !name) return false;
  const curAddress = current.vendorAddress || null;
  const curName = current.vendorName || null;
  if (!curAddress) return true;
  return (address !== null && address !== curAddress) || (name !== null && name !== curName);
}

function releaseDenial(current, { memberId, applicationId }) {
  if (memberId) {
    if (!current.claimedByMemberId) return current.vendorAddress ? { conflict: 'claim_not_releasable' } : { conflict: 'need_not_claimed' };
    if (String(current.claimedByMemberId) !== String(memberId)) return { forbidden: true };
    return null;
  }
  if (!applicationId || current.applicationId !== applicationId) return { forbidden: true };
  if (!current.claimedByMemberId) return current.vendorAddress ? { conflict: 'claim_not_releasable' } : { conflict: 'need_not_claimed' };
  return null;
}

const ACTIVE_CLAIMS_SQL = `SELECT count(*)::int AS count
  FROM charity_needs n
  LEFT JOIN veripro_jobs j ON j.need_id = n.id
  WHERE n.status = 'open'
    AND (n.claimed_by_member_id = $1 OR (j.accepted_pro_id = $1 AND j.job_status = 'accepted'))
    AND NOT EXISTS (SELECT 1 FROM charity_need_escrows e WHERE e.need_id = n.id)`;

/**
 * @param {{ resolveCharity?: (id: string) => Promise<{ status: string, public_listing: boolean,
 *   public_name: string, public_summary?: string, xrpl_account?: string }|null>, now?: () => number }} opts
 */
function createMemoryCharityPortalStore({ resolveCharity = async () => null, now = Date.now, allocateTag = allocateDestinationTag } = {}) {
  const sessions = new Map();
  const needs = new Map();
  const events = [];
  const xamanRequests = new Map();
  const emailCodes = new Map();
  const fundingSources = {};
  let sessionGuard = null;
  function memoryMemberDeleted(id) {
    const vp = fundingSources.veriproStore;
    return Boolean(vp && typeof vp.memoryMemberExists === 'function' && !vp.memoryMemberExists(id));
  }
  const clone = (r) => ({ ...r });
  function memoryFunding(id, includeCare = false) {
    return Boolean(
      (fundingSources.donorStore && fundingSources.donorStore.hasGiftRequestsForNeed(id))
      || (fundingSources.deliveryStore && fundingSources.deliveryStore.hasEscrowsForNeed(id))
      || (includeCare && fundingSources.careStore && fundingSources.careStore.hasCareVouchersForNeed(id))
    );
  }

  function isOpen(record, nowMs) {
    return record.status === 'open' && Date.parse(record.listingExpiresAt) > nowMs;
  }

  function releaseMemoryClaim(id, { memberId = null, applicationId = null, deletedMember = false }, actor, nowMs = now()) {
    const { account, method } = actorOf(actor);
    const n = needs.get(id);
    if (!n) return null;
    const denied = deletedMember ? null : releaseDenial({
      claimedByMemberId: n.claimedByMemberId, vendorAddress: n.vendorAddress, applicationId: n.applicationId,
    }, { memberId, applicationId });
    if (denied) return denied;
    if (memoryFunding(id)) return { conflict: 'need_reserved', status: n.status };
    if (fundingSources.donorStore) fundingSources.donorStore.removeUnfundedVendorReleaseKey(id);
    const at = iso(nowMs);
    Object.assign(n, { vendorName: null, vendorAddress: null, claimedByMemberId: null, claimedAt: null, updatedAt: at });
    delete n.claimedArea;
    events.push({ needId: id, action: 'claim_released', actor: account, method, at });
    return clone(n);
  }

  return {
    kind: 'memory',
    async createSession({ tokenHash, applicationId, address, expiresAt, authMethod = 'wallet', accountId = null, accountSessionFamily = null }) {
      const nowMs = now();
      if (sessionGuard && !sessionGuard(applicationId)) throw new Error('member_not_found');
      for (const [hash, s] of sessions) if (Date.parse(s.expiresAt) < nowMs) sessions.delete(hash);
      if (sessions.has(tokenHash)) throw new Error('session already exists');
      if (!['wallet', 'email', 'account'].includes(authMethod)) throw new Error('invalid auth method');
      sessions.set(tokenHash, { applicationId, address, expiresAt: iso(expiresAt), revokedAt: null, authMethod, accountId, accountSessionFamily });
    },
    async getSession(tokenHash, nowMs = now(), { forLogout = false } = {}) {
      const s = sessions.get(tokenHash);
      if (!s || (!forLogout && (s.revokedAt || Date.parse(s.expiresAt) <= nowMs))) return null;
      return {
        applicationId: s.applicationId, address: s.address, expiresAt: s.expiresAt, authMethod: s.authMethod,
        ...(s.authMethod === 'account' ? { accountId: s.accountId || null, accountSessionFamily: s.accountSessionFamily || null } : {}),
      };
    },
    async revokeBridgedSessions({ accountId, familyId = null, exceptFamilyId = null, deleted = false }, nowMs = now()) {
      if (!accountId) return 0;
      let n = 0;
      for (const [hash, s] of sessions) {
        if (s.authMethod !== 'account' || s.accountId !== accountId) continue;
        if (familyId && s.accountSessionFamily !== familyId) continue;
        if (exceptFamilyId && s.accountSessionFamily === exceptFamilyId) continue;
        if (deleted) { sessions.delete(hash); n += 1; }
        else if (!s.revokedAt) { s.revokedAt = iso(nowMs); n += 1; }
      }
      return n;
    },
    async revokeSession(tokenHash, nowMs = now()) {
      const s = sessions.get(tokenHash);
      if (!s || s.revokedAt) return false;
      s.revokedAt = iso(nowMs);
      return true;
    },
    async getNeed(id) {
      const n = needs.get(id);
      return n ? clone(n) : null;
    },
    async getNeeds(ids) {
      return ids.map((id) => needs.get(id)).filter(Boolean).map(clone);
    },
    /** Non-draft needs (any status) paying this vendor this amount: the legacy-match ambiguity check. */
    async listNeedsByVendorAmount(vendorAddress, totalDrops) {
      if (totalDrops == null || !/^\d+$/.test(String(totalDrops))) return [];
      return [...needs.values()]
        .filter((n) => n.vendorAddress === vendorAddress && n.totalDrops != null && String(n.totalDrops) === String(totalDrops) && n.status !== 'draft')
        .slice(0, 50).map(clone);
    },
    async claimNeed(id, { vendorName, vendorAddress, claimedByMemberId = null, tradeCategory = null }, actor, nowMs = now()) {
      const { account, method } = actorOf(actor);
      const existing = needs.get(id);
      if (!existing) return null;
      const claimedArea = claimedAreaFor(await resolveCharity(existing.applicationId));
      if (claimedByMemberId && memoryMemberDeleted(claimedByMemberId)) return { conflict: 'member_not_found' };
      if (existing.vendorAddress) {
        return { conflict: 'need_already_claimed', vendorAddress: existing.vendorAddress, claimedByMemberId: existing.claimedByMemberId || null };
      }
      if (existing.status !== 'open') return { conflict: 'need_not_open', status: existing.status };
      if (Date.parse(existing.listingExpiresAt) <= nowMs) return { conflict: 'need_expired', status: 'expired' };
      if (memoryFunding(id)) return { conflict: 'need_reserved', status: existing.status };
      if (tradeCategory && (existing.tradeCategory || 'general_contracting') !== tradeCategory) {
        return { conflict: 'job_profile_mismatch' };
      }
      if (claimedByMemberId) {
        let active = 0;
        for (const n of needs.values()) {
          if (n.claimedByMemberId === claimedByMemberId && n.status === 'open'
              && !(fundingSources.deliveryStore && fundingSources.deliveryStore.hasEscrowsForNeed(n.id))) active += 1;
        }
        const vp = fundingSources.veriproStore;
        if (vp && typeof vp.activeNativeClaims === 'function') {
          active += vp.activeNativeClaims(claimedByMemberId).filter((nid) => {
            const n = needs.get(nid);
            return n && n.status === 'open' && !(fundingSources.deliveryStore && fundingSources.deliveryStore.hasEscrowsForNeed(nid));
          }).length;
        }
        if (active >= MAX_ACTIVE_CLAIMS) return { conflict: 'claim_limit_reached' };
      }
      const at = iso(nowMs);
      existing.vendorName = vendorName;
      existing.vendorAddress = vendorAddress;
      existing.claimedByMemberId = claimedByMemberId || null;
      existing.claimedAt = at;
      existing.updatedAt = at;
      if (claimedArea) existing.claimedArea = claimedArea;
      else delete existing.claimedArea;
      events.push({ needId: id, action: 'claimed', actor: account, method, at });
      return clone(existing);
    },
    async releaseClaim(id, options = {}, actor, nowMs = now()) {
      return releaseMemoryClaim(id, options, actor, nowMs);
    },
    releaseDeletedMemberClaims(id, addresses, jobs, applicationId = null) {
      const matches = (value) => Boolean(value && addresses.includes(value));
      const released = [];
      for (const n of needs.values()) {
        const job = jobs.get(n.id);
        const claimed = String(n.claimedByMemberId || '') === String(id)
          || (job && job.acceptedProId === id)
          || (!n.claimedByMemberId && matches(n.vendorAddress) && !(job && job.posterMemberId === id));
        if (claimed && !memoryFunding(n.id, true)) {
          releaseMemoryClaim(n.id, { deletedMember: true }, 'Deleted', now());
          released.push(n.id);
        }
      }
      const at = iso(now());
      for (const n of needs.values()) {
        const job = jobs.get(n.id);
        const claimed = String(n.claimedByMemberId || '') === String(id)
          || (job && job.acceptedProId === id)
          || (!n.claimedByMemberId && matches(n.vendorAddress) && !(job && job.posterMemberId === id));
        if (claimed) {
          if (n.vendorAddress) n.vendorName = 'Deleted';
          n.claimedByMemberId = null;
          n.updatedAt = at;
        }
        if (job && job.posterMemberId === id
            && ['open', 'accepted', 'cancelled'].includes(job.jobStatus) && !memoryFunding(n.id, true)) {
          Object.assign(n, {
            status: 'withdrawn', withdrawnAt: n.withdrawnAt || at,
            item: 'Deleted', description: 'Deleted', postalCode: null,
            vendorName: null, vendorAddress: null, vendorDestinationTag: null, destinationTag: null,
            claimedByMemberId: null, claimedAt: null, updatedAt: at,
          });
          delete n.claimedArea;
          if (fundingSources.donorStore) fundingSources.donorStore.removeUnfundedVendorReleaseKey(n.id);
          jobs.set(n.id, {
            ...job, posterMemberId: null, jobStatus: 'cancelled', jobTitle: 'Deleted', scopeSummary: 'Deleted',
            jurisdiction: 'Deleted', updatedAt: at,
          });
        }
      }
      for (const n of needs.values()) {
        if (applicationId && n.applicationId === applicationId && !jobs.has(n.id) && !memoryFunding(n.id, true)) {
          Object.assign(n, {
            status: 'withdrawn', withdrawnAt: n.withdrawnAt || at,
            item: 'Deleted', description: 'Deleted', postalCode: null,
            vendorName: null, vendorAddress: null, vendorDestinationTag: null, destinationTag: null,
            claimedByMemberId: null, claimedAt: null, updatedAt: at,
          });
          delete n.claimedArea;
        }
      }
      for (let i = 0; i < events.length; i += 1) {
        const e = events[i];
        if (!matches(e.actor)) continue;
        const escrow = fundingSources.deliveryStore && fundingSources.deliveryStore.hasEscrowsForNeed(e.needId);
        if (!escrow) events[i] = { ...e, actor: 'Deleted' };
      }
      return released;
    },
    async freezeUnsavedClaimAreas(applicationId, area) {
      const frozen = normalizeArea(area);
      if (!frozen) return;
      for (const n of needs.values()) {
        if (n.applicationId === applicationId && (n.vendorAddress || n.claimedByMemberId) && !n.claimedArea) {
          n.claimedArea = { ...frozen };
        }
      }
    },
    memoryNeed(id) {
      const n = needs.get(id);
      return n ? clone(n) : null;
    },
    currentPayee(id) {
      const n = needs.get(id);
      return n ? n.vendorAddress || null : null;
    },
    claimDestinationConflict(id, destination) {
      const n = needs.get(id);
      if (!n) return null;
      const managed = n.claimedByMemberId || n.vendorName === 'Deleted' || events.some((e) => e.needId === id && e.action === 'claim_released');
      if (!managed || n.vendorAddress === destination) return null;
      return n.vendorAddress ? 'vendor_wallet_mismatch' : 'need_not_claimed';
    },

    async listNeedsForCharity(applicationId) {
      return [...needs.values()]
        .filter((n) => n.applicationId === applicationId)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
        .map((n) => ({ ...clone(n), hasFunding: memoryFunding(n.id) }));
    },
    async listAllNeedsForCharity(applicationId) {
      return this.listNeedsForCharity(applicationId);
    },
    async createNeed(record, actor, { maxOpen, maxDrafts, draft = false, nowMs = now(), veriproPosterId = null } = {}) {
      const { account, method } = actorOf(actor);
      const claimedArea = record.vendorAddress
        ? claimedAreaFor(await resolveCharity(record.applicationId)) : null;
      if (veriproPosterId && memoryMemberDeleted(veriproPosterId)) return { conflict: 'member_not_found' };
      const mine = [...needs.values()].filter((n) => n.applicationId === record.applicationId);
      if (draft) {
        if (Number.isInteger(maxDrafts) && mine.filter((n) => n.status === 'draft').length >= maxDrafts) return { limit: true };
      } else if (Number.isInteger(maxOpen) && mine.filter((n) => isOpen(n, nowMs)).length >= maxOpen) {
        return { limit: true };
      }
      const at = iso(nowMs);
      const used = new Set([...needs.values()].map((n) => n.destinationTag));
      let destinationTag = null;
      for (let i = 0; i < TAG_ATTEMPTS && destinationTag === null; i += 1) {
        const candidate = allocateTag();
        if (isDestinationTag(candidate) && !used.has(candidate)) destinationTag = candidate;
      }
      if (destinationTag === null) throw new Error('could not allocate a destination tag');
      const stored = {
        vendorDestinationTag: null,
        amountUsdCents: null,
        claimedByMemberId: null,
        claimedAt: null,
        ...record,
        vendorName: record.vendorName || null,
        vendorAddress: record.vendorAddress || null,
        destinationTag,
        destinationTagSource: 'assigned',
        destinationTagAssignedAt: at,
        status: draft ? 'draft' : 'open', createdAt: at, updatedAt: at, withdrawnAt: null, publishedAt: draft ? null : at,
      };
      if (claimedArea) stored.claimedArea = claimedArea;
      else delete stored.claimedArea;
      needs.set(record.id, stored);
      events.push({ needId: record.id, action: 'created', actor: account, method, at });
      return clone(stored);
    },
    bindFundingStores(sources) {
      Object.assign(fundingSources, sources);
    },
    snapshotDeletion() {
      const savedNeeds = [...needs].map(([id, n]) => [id, n, { ...n }]);
      const savedSessions = new Map(sessions);
      const savedEvents = events.slice();
      const restoreKeys = fundingSources.donorStore && fundingSources.donorStore.snapshotReleaseKeys
        ? fundingSources.donorStore.snapshotReleaseKeys() : null;
      return () => {
        needs.clear();
        for (const [id, n, copy] of savedNeeds) {
          for (const key of Object.keys(n)) delete n[key];
          Object.assign(n, copy);
          needs.set(id, n);
        }
        sessions.clear();
        for (const [key, value] of savedSessions) sessions.set(key, value);
        events.splice(0, events.length, ...savedEvents);
        if (restoreKeys) restoreKeys();
      };
    },
    deleteSessionsForApplication(applicationId, addresses = [], veriproApplications = []) {
      for (const [hash, s] of sessions) {
        if ((applicationId && s.applicationId === applicationId)
            || (addresses.includes(s.address) && veriproApplications.includes(s.applicationId))) sessions.delete(hash);
      }
    },
    bindSessionGuard(guard) {
      sessionGuard = guard;
    },
    memoryClaimLimitReached(memberId) {
      let active = 0;
      for (const n of needs.values()) {
        if (n.status !== 'open') continue;
        const native = fundingSources.veriproStore && typeof fundingSources.veriproStore.activeNativeClaims === 'function'
          && !n.claimedByMemberId && fundingSources.veriproStore.activeNativeClaims(memberId).includes(n.id);
        if ((n.claimedByMemberId === memberId || native)
            && !(fundingSources.deliveryStore && fundingSources.deliveryStore.hasEscrowsForNeed(n.id))) active += 1;
      }
      return active >= MAX_ACTIVE_CLAIMS;
    },
    async updateNeed(id, applicationId, fields, actor, nowMs = now(), { statuses = ['open', 'draft'], bindVeriProMember = null } = {}) {
      const { account, method } = actorOf(actor);
      const bindingArea = needs.has(id) && fields.vendorAddress
        && (bindVeriProMember || payeeChange(needs.get(id), fields))
        ? claimedAreaFor(await resolveCharity(applicationId)) : null;
      const n = needs.get(id);
      if (!n || n.applicationId !== applicationId) return null;
      if (bindVeriProMember && memoryMemberDeleted(bindVeriProMember)) return { conflict: 'member_not_found' };
      if (!statuses.includes(n.status)) return { conflict: true, status: n.status };
      if (n.status === 'open' && !isOpen(n, nowMs)) return { conflict: true, status: 'expired' };
      if (lockedDeliveryFields(n, fields, bindVeriProMember)) return { conflict: 'need_claimed_fields_locked', status: n.status };
      const changing = payeeChange(n, fields);
      if (changing) {
        const funded = memoryFunding(id);
        const vp = fundingSources.veriproStore;
        const native = Boolean(bindVeriProMember && vp && vp.nativeBindingMatches && !n.claimedAt
          && vp.nativeBindingMatches(n, bindVeriProMember, fields.vendorAddress));
        if (funded || (n.vendorAddress && !native)) {
          return { conflict: n.vendorAddress ? 'need_already_claimed' : 'need_reserved', status: n.status };
        }
      }
      if (bindVeriProMember) {
        n.vendorName = fields.vendorName;
        n.vendorAddress = fields.vendorAddress;
      } else {
        for (const key of EDITABLE) {
          if (key === 'vendorName' || key === 'vendorAddress') continue;
          if ((key === 'tradeCategory' || key === 'postalCode') && (n.vendorAddress || n.claimedByMemberId)) continue;
          if (Object.hasOwn(fields, key)) n[key] = fields[key];
        }
        if (changing) {
          n.vendorName = fields.vendorName || null;
          n.vendorAddress = fields.vendorAddress || null;
        }
      }
      if ((bindVeriProMember || changing) && n.vendorAddress && !n.claimedArea && bindingArea) {
        n.claimedArea = bindingArea;
      }
      n.updatedAt = iso(nowMs);
      events.push({ needId: id, action: 'updated', actor: account, method, at: n.updatedAt });
      return clone(n);
    },
    async withdrawNeed(id, applicationId, actor, nowMs = now()) {
      const { account, method } = actorOf(actor);
      const n = needs.get(id);
      if (!n || n.applicationId !== applicationId) return null;
      if (n.status !== 'open' && n.status !== 'draft') return { conflict: true, status: n.status };
      n.status = 'withdrawn';
      n.withdrawnAt = iso(nowMs);
      n.updatedAt = n.withdrawnAt;
      events.push({ needId: id, action: 'withdrawn', actor: account, method, at: n.withdrawnAt });
      return clone(n);
    },
    async publishNeed(id, applicationId, actor, { maxOpen, nowMs = now() } = {}) {
      const { account, method } = actorOf(actor);
      const n = needs.get(id);
      if (!n || n.applicationId !== applicationId) return null;
      if (n.status !== 'draft') return { conflict: true, status: n.status };
      if (Date.parse(n.listingExpiresAt) <= nowMs) return { conflict: true, status: 'expired' };
      const open = [...needs.values()].filter((x) => x.applicationId === applicationId && isOpen(x, nowMs));
      if (Number.isInteger(maxOpen) && open.length >= maxOpen) return { limit: true };
      n.status = 'open';
      n.publishedAt = iso(nowMs);
      n.updatedAt = n.publishedAt;
      events.push({ needId: id, action: 'published', actor: account, method, at: n.publishedAt });
      return clone(n);
    },
    async createXamanRequest(record) {
      if (xamanRequests.has(record.id)) throw new Error('request already exists');
      const nowMs = now();
      for (const [key, r] of xamanRequests) if (Date.parse(r.expiresAt) < nowMs - 86_400_000) xamanRequests.delete(key);
      xamanRequests.set(record.id, { ...record, expiresAt: iso(record.expiresAt), issuedAt: iso(record.issuedAt), consumedAt: null, outcome: null });
    },
    async getXamanRequest(id) {
      const r = xamanRequests.get(id);
      return r ? { ...r } : null;
    },
    async finishXamanRequest(id, outcome, nowMs = now()) {
      const r = xamanRequests.get(id);
      if (!r || r.consumedAt) return false;
      r.consumedAt = iso(nowMs);
      r.outcome = outcome;
      return true;
    },
    async countEmailCodes(emailHash, sinceMs) {
      return [...emailCodes.values()].filter((c) => c.emailHash === emailHash && Date.parse(c.createdAt) > sinceMs).length;
    },
    async createEmailCode(record) {
      const nowMs = now();
      for (const c of emailCodes.values()) if (c.emailHash === record.emailHash && !c.consumedAt) c.consumedAt = iso(nowMs);
      for (const [key, c] of emailCodes) if (Date.parse(c.expiresAt) < nowMs - 86_400_000) emailCodes.delete(key);
      emailCodes.set(record.id, { ...record, expiresAt: iso(record.expiresAt), createdAt: iso(record.createdAt ?? nowMs), attempts: 0, consumedAt: null });
    },
    /** Counts one try against the newest live code and returns it, or null. */
    async attemptEmailCode(emailHash, nowMs, maxAttempts) {
      const live = [...emailCodes.values()]
        .filter((c) => c.emailHash === emailHash && !c.consumedAt && Date.parse(c.expiresAt) > nowMs)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))[0];
      if (!live || live.attempts >= maxAttempts) return null;
      live.attempts += 1;
      return { id: live.id, applicationId: live.applicationId, codeHash: live.codeHash, attempts: live.attempts };
    },
    async consumeEmailCode(id, nowMs = now()) {
      const c = emailCodes.get(id);
      if (!c || c.consumedAt) return false;
      c.consumedAt = iso(nowMs);
      return true;
    },
    async listClaimedNeedsByMember({ memberId, address }) {
      const out = [];
      for (const n of needs.values()) {
        if (n.status === 'draft' || !n.vendorAddress) continue;
        const own = n.claimedByMemberId
          ? String(n.claimedByMemberId) === String(memberId)
          : Boolean(address && n.vendorAddress === address);
        if (!own) continue;
        const charity = await resolveCharity(n.applicationId);
        if (!charity || charity.kind !== 'charity' || charity.status !== 'verified' || charity.public_listing !== true || charity.flagged_at) continue;
        out.push({ ...clone(n), charity: publicCharity(n.applicationId, charity.public_name, charity.xrpl_account, charity.public_bio || charity.bio || null) });
      }
      return out;
    },
    async listPublicNeeds({ nowMs = now(), charityId = null } = {}) {
      const out = [];
      for (const n of needs.values()) {
        if (!isOpen(n, nowMs) || (charityId && n.applicationId !== charityId)) continue;
        const charity = await resolveCharity(n.applicationId);
        if (!charity || charity.kind !== 'charity' || charity.status !== 'verified' || charity.public_listing !== true || charity.flagged_at) continue;
        out.push({ ...clone(n), charity: publicCharity(n.applicationId, charity.public_name, charity.xrpl_account, charity.public_bio || charity.bio || null) });
      }
      return out.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
    },
    /** Test helper: the append-only event log. */
    events: () => events.map(clone),
    /** Test helper: model a need created before tags existed (migration 008 backfill). */
    markLegacy(id, { destinationTagSource = 'backfilled', destinationTagAssignedAt, vendorDestinationTag = null } = {}) {
      const n = needs.get(id);
      if (!n) return null;
      Object.assign(n, { destinationTagSource, destinationTagAssignedAt: iso(destinationTagAssignedAt), vendorDestinationTag });
      return clone(n);
    },
  };
}

async function releasePgClaim(client, id, { memberId = null, applicationId = null, deletedMember = false }, account, method, nowMs) {
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['release_keys:' + id]);
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['donor_gift:' + id]);
      const selected = await client.query(
        `SELECT ${NEED_COLUMNS} FROM charity_needs WHERE id = $1 FOR UPDATE`, [id]);
      if (!selected.rows[0]) return null;
      const current = needFromRow(selected.rows[0]);
      const denied = deletedMember ? null : releaseDenial(current, { memberId, applicationId });
      if (denied) return denied;
      const at = iso(nowMs);
      const updated = await client.query(
        `UPDATE charity_needs
            SET vendor_name = NULL, vendor_address = NULL, claimed_by_member_id = NULL,
                claimed_at = NULL, claimed_area = NULL, updated_at = $2
          WHERE id = $1 AND claimed_by_member_id IS NOT DISTINCT FROM $3 AND NOT ${FUNDED_SQL('charity_needs')}
          RETURNING ${NEED_COLUMNS}`, [id, at, current.claimedByMemberId]);
      if (!updated.rows[0]) return { conflict: 'need_reserved', status: current.status };
      // No gift or escrow exists, so the previous pro's unused key can be retired and
      // the next pro can register a key of their own. The charity's key stays.
      await client.query("SELECT set_config('verichar.release_claim', $1, true)", [id]);
      const removed = await client.query(
        "DELETE FROM need_release_keys WHERE need_id = $1 AND role = 'vendor' RETURNING key_id", [id]);
      await client.query("SELECT set_config('verichar.release_claim', '', true)");
      await client.query(
        `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at, details)
         VALUES ($1, 'claim_released', $2, $3, $4, $5::jsonb)`,
        [id, account, method, at, JSON.stringify({
          ...(deletedMember ? {} : { claimedByMemberId: current.claimedByMemberId }),
          ...(removed.rows[0] ? { removedVendorKeyId: removed.rows[0].key_id } : {}),
        })]);
      return needFromRow(updated.rows[0]);
}

/** Postgres store (same pool settings as applicationStore.js). */
function createPgCharityPortalStore({ pool, allocateTag = allocateDestinationTag } = {}) {
  let connectionPool = pool;

  function getPool() {
    if (connectionPool) return connectionPool;
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is not configured.');
    connectionPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: true },
      max: 3,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 5_000,
    });
    return connectionPool;
  }

  async function inTransaction(fn) {
    const client = await getPool().connect();
    try {
      await client.query('BEGIN');
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        throw new AggregateError([error, rollbackError], 'Charity portal write and rollback both failed.');
      }
      throw error;
    } finally {
      client.release();
    }
  }

  return {
    kind: 'postgres',
    async createSession({ tokenHash, applicationId, address, expiresAt, authMethod = 'wallet', accountId = null, accountSessionFamily = null }) {
      const db = getPool();
      await db.query('DELETE FROM charity_sessions WHERE expires_at < now() - interval \'1 day\'');
      if (accountId) {
        await db.query(
          `INSERT INTO charity_sessions (token_hash, application_id, xrpl_account, expires_at, auth_method, account_id, account_session_family)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [tokenHash, applicationId, address, iso(expiresAt), authMethod, accountId, accountSessionFamily]
        );
        return;
      }
      await db.query(
        `INSERT INTO charity_sessions (token_hash, application_id, xrpl_account, expires_at, auth_method)
         VALUES ($1, $2, $3, $4, $5)`,
        [tokenHash, applicationId, address, iso(expiresAt), authMethod]
      );
    },
    async getSession(tokenHash, nowMs = Date.now(), { forLogout = false } = {}) {
      const { rows } = await getPool().query(
        `SELECT * FROM charity_sessions
         WHERE token_hash = $1 AND ($3::boolean OR (revoked_at IS NULL AND expires_at > $2))`,
        [tokenHash, iso(nowMs), forLogout]
      );
      if (!rows[0]) return null;
      return {
        applicationId: rows[0].application_id,
        address: rows[0].xrpl_account,
        expiresAt: iso(rows[0].expires_at),
        authMethod: rows[0].auth_method,
        ...(rows[0].auth_method === 'account' ? { accountId: rows[0].account_id || null, accountSessionFamily: rows[0].account_session_family || null } : {}),
      };
    },
    async revokeBridgedSessions({ accountId, familyId = null, exceptFamilyId = null, deleted = false }, nowMs = Date.now()) {
      if (!accountId) return 0;
      const { rowCount } = await getPool().query(
        (deleted ? 'DELETE FROM charity_sessions' : 'UPDATE charity_sessions SET revoked_at = $4')
        + ` WHERE account_id = $1 AND auth_method = 'account'
            AND ($2::uuid IS NULL OR account_session_family = $2::uuid)
            AND ($3::uuid IS NULL OR account_session_family IS DISTINCT FROM $3::uuid)`
        + (deleted ? '' : ' AND revoked_at IS NULL'),
        deleted ? [accountId, familyId, exceptFamilyId] : [accountId, familyId, exceptFamilyId, iso(nowMs)]
      );
      return rowCount;
    },
    async revokeSession(tokenHash, nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        'UPDATE charity_sessions SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL',
        [tokenHash, iso(nowMs)]
      );
      return rowCount === 1;
    },
    async listNeedsByVendorAmount(vendorAddress, totalDrops) {
      if (totalDrops == null || !/^\d+$/.test(String(totalDrops))) return [];
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS} FROM charity_needs
         WHERE vendor_address = $1 AND total_drops = $2 AND status <> 'draft' LIMIT 50`,
        [vendorAddress, String(totalDrops)]
      );
      return rows.map(needFromRow);
    },
    async getNeeds(ids) {
      if (!ids.length) return [];
      const { rows } = await getPool().query(`SELECT ${NEED_COLUMNS} FROM charity_needs WHERE id = ANY($1::uuid[])`, [ids]);
      return rows.map(needFromRow);
    },
    async getNeed(id) {
      const { rows } = await getPool().query(`SELECT ${NEED_COLUMNS} FROM charity_needs WHERE id = $1`, [id]);
      return rows[0] ? needFromRow(rows[0]) : null;
    },
    async listNeedsForCharity(applicationId) {
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS}, ${FUNDED_SQL('charity_needs')} AS has_funding
         FROM charity_needs WHERE application_id = $1 ORDER BY created_at DESC LIMIT 200`,
        [applicationId]
      );
      return rows.map((row) => ({ ...needFromRow(row), hasFunding: row.has_funding === true }));
    },
    /** Every need of this charity, without the 200-row listing cap. */
    async listAllNeedsForCharity(applicationId) {
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS} FROM charity_needs WHERE application_id = $1 ORDER BY created_at DESC, id`,
        [applicationId]
      );
      return rows.map(needFromRow);
    },
    async createNeed(record, actor, { maxOpen, maxDrafts, draft = false, nowMs = Date.now(), veriproPosterId = null } = {}) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        if (veriproPosterId) {
          await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['veripro_claim:' + veriproPosterId]);
          const member = await client.query('SELECT 1 FROM veripro_members WHERE id = $1 AND deleted_at IS NULL', [veriproPosterId]);
          if (!member.rows[0]) return { conflict: 'member_not_found' };
        }
        // Serialize creates per charity so the open-need cap cannot be raced.
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`charity_needs:${record.applicationId}`]);
        if (draft && Number.isInteger(maxDrafts)) {
          const { rows } = await client.query(
            'SELECT count(*)::int AS n FROM charity_needs WHERE application_id = $1 AND status = \'draft\'',
            [record.applicationId]
          );
          if (rows[0].n >= maxDrafts) return { limit: true };
        } else if (!draft && Number.isInteger(maxOpen)) {
          const { rows } = await client.query(
            `SELECT count(*)::int AS n FROM charity_needs
             WHERE application_id = $1 AND status = 'open' AND listing_expires_at > $2`,
            [record.applicationId, iso(nowMs)]
          );
          if (rows[0].n >= maxOpen) return { limit: true };
        }
        const at = iso(nowMs);
        // One global lock for tag allocation (same key as migration 008's backfill), then
        // pick random candidates until one is unused; the unique index is the backstop.
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['charity_needs:destination_tag']);
        let destinationTag = null;
        for (let i = 0; i < TAG_ATTEMPTS && destinationTag === null; i += 1) {
          const candidate = allocateTag();
          if (!isDestinationTag(candidate)) continue;
          const taken = await client.query('SELECT 1 FROM charity_needs WHERE destination_tag = $1', [candidate]);
          if (!taken.rows[0]) destinationTag = candidate;
        }
        if (destinationTag === null) throw new Error('could not allocate a destination tag');
        let claimedArea = null;
        if (record.vendorAddress) {
          const charity = await client.query('SELECT public_bio FROM applications WHERE id = $1 FOR SHARE', [record.applicationId]);
          claimedArea = claimedAreaFor(charity.rows[0]);
        }
        const { rows } = await client.query(
          `INSERT INTO charity_needs (id, application_id, item, quantity, unit_price_drops, total_drops,
             currency, vendor_name, vendor_address, description,
             listing_expires_at, cancel_after_days, created_at, updated_at, status, published_at,
             destination_tag, destination_tag_source, destination_tag_assigned_at, amount_usd_cents,
             shipping_tier, shipping_cutoff_seconds, trade_category, postal_code, claimed_area)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13, $14,
             CASE WHEN $14 = 'open' THEN $13::timestamptz END, $15, 'assigned', $13, $16, $17, $18, $19, $20, $21::jsonb)
           RETURNING ${NEED_COLUMNS}`,
          [record.id, record.applicationId, record.item, record.quantity, record.unitPriceDrops,
            record.totalDrops, record.currency, record.vendorName || null, record.vendorAddress || null,
            record.description, record.listingExpiresAt,
            record.cancelAfterDays, at, draft ? 'draft' : 'open', destinationTag, record.amountUsdCents ?? null,
            record.shippingTier ?? null, record.shippingCutoffSeconds ?? null, record.tradeCategory ?? null, record.postalCode || null,
            claimedArea ? JSON.stringify(claimedArea) : null]
        );
        await client.query(
          `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
           VALUES ($1, 'created', $2, $3, $4)`,
          [record.id, account, method, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async updateNeed(id, applicationId, fields, actor, nowMs = Date.now(), { statuses = ['open', 'draft'], bindVeriProMember = null } = {}) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        if (bindVeriProMember) {
          await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['veripro_claim:' + bindVeriProMember]);
          const member = await client.query('SELECT 1 FROM veripro_members WHERE id = $1 AND deleted_at IS NULL', [bindVeriProMember]);
          if (!member.rows[0]) return { conflict: 'member_not_found' };
        }
        const selected = await client.query(
          `SELECT ${NEED_COLUMNS}, ${FUNDED_SQL('charity_needs')} AS has_funding
             FROM charity_needs WHERE id = $1 AND application_id = $2 FOR UPDATE`,
          [id, applicationId]
        );
        if (!selected.rows[0]) return null;
        const current = needFromRow(selected.rows[0]);
        if (!statuses.includes(current.status)) return { conflict: true, status: current.status };
        if (current.status === 'open' && new Date(current.listingExpiresAt).getTime() <= nowMs) {
          return { conflict: true, status: 'expired' };
        }
        if (lockedDeliveryFields(current, fields, bindVeriProMember)) return { conflict: 'need_claimed_fields_locked', status: current.status };
        const changing = payeeChange(current, fields);
        let native = false;
        if (changing && bindVeriProMember) {
          if (!current.vendorAddress) {
            native = true;
          } else if (!current.claimedAt) {
            const binding = await client.query(
              `SELECT 1 FROM veripro_jobs j
                 JOIN veripro_members p ON p.id = j.accepted_pro_id
                 JOIN veripro_members poster ON poster.id = j.poster_member_id
                WHERE j.need_id = $1 AND j.job_status = 'accepted' AND p.id = $2
                  AND p.id <> poster.id AND p.xrpl_address = $3 AND poster.xrpl_address = $4
                FOR SHARE OF j`,
              [id, bindVeriProMember, fields.vendorAddress || null, current.vendorAddress]
            );
            native = Boolean(binding.rows[0] && fields.vendorName);
          }
        }
        const conflict = { conflict: current.vendorAddress ? 'need_already_claimed' : 'need_reserved', status: current.status };
        if (changing && (selected.rows[0].has_funding || (current.vendorAddress && !native))) return conflict;
        // Binding a native VeriPro job changes only its payee, preserving any concurrent edit.
        if (bindVeriProMember) fields = { ...current, vendorName: fields.vendorName, vendorAddress: fields.vendorAddress };
        const at = iso(nowMs);
        const nextName = changing ? (fields.vendorName || null) : current.vendorName;
        const nextAddress = changing ? (fields.vendorAddress || null) : current.vendorAddress;
        const { rows } = await client.query(
          `UPDATE charity_needs SET item = $3, quantity = $4, unit_price_drops = $5, total_drops = $6,
             currency = $7,
             vendor_name = CASE WHEN NOT $18::boolean THEN vendor_name ELSE $8::text END,
             vendor_address = CASE WHEN NOT $18::boolean THEN vendor_address ELSE $9::text END,
             description = $10, listing_expires_at = $11, cancel_after_days = $12, updated_at = $13, amount_usd_cents = $14,
             shipping_tier = $15, shipping_cutoff_seconds = $16,
             trade_category = CASE WHEN $21::boolean AND vendor_address IS NULL AND claimed_by_member_id IS NULL THEN $22::text ELSE trade_category END,
             postal_code = CASE WHEN $23::boolean AND vendor_address IS NULL AND claimed_by_member_id IS NULL THEN $24::text ELSE postal_code END
           WHERE id = $1 AND application_id = $2
             AND (
               NOT $18::boolean
               OR (
                 vendor_address IS NOT DISTINCT FROM $19::text
                 AND vendor_name IS NOT DISTINCT FROM $20::text
                 AND (vendor_address IS NULL OR $17::boolean)
                 AND NOT ${FUNDED_SQL('charity_needs')}
               )
             )
           RETURNING ${NEED_COLUMNS}`,
          [id, applicationId, fields.item, fields.quantity, fields.unitPriceDrops, fields.totalDrops,
            fields.currency, nextName, nextAddress,
            fields.description, fields.listingExpiresAt, fields.cancelAfterDays, at, fields.amountUsdCents ?? null,
            fields.shippingTier ?? null, fields.shippingCutoffSeconds ?? null,
            native, changing, current.vendorAddress, current.vendorName,
            !bindVeriProMember && fields.tradeCategory !== undefined, fields.tradeCategory ?? null,
            !bindVeriProMember && fields.postalCode !== undefined, fields.postalCode || null]
        );
        if (!rows[0]) return conflict;
        let updated = rows[0];
        if ((bindVeriProMember || changing) && updated.vendor_address && !updated.claimed_area) {
          const charity = await client.query('SELECT public_bio FROM applications WHERE id = $1 FOR SHARE', [applicationId]);
          const claimedArea = claimedAreaFor(charity.rows[0]);
          if (claimedArea) {
            const frozen = await client.query(
              `UPDATE charity_needs SET claimed_area = $2::jsonb WHERE id = $1 RETURNING ${NEED_COLUMNS}`,
              [id, JSON.stringify(claimedArea)]
            );
            updated = frozen.rows[0];
          }
        }
        await client.query(
          `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
           VALUES ($1, 'updated', $2, $3, $4)`,
          [id, account, method, at]
        );
        return needFromRow(updated);
      });
    },
    async claimNeed(id, { vendorName, vendorAddress, claimedByMemberId = null, tradeCategory = null }, actor, nowMs = Date.now()) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        const at = iso(nowMs);
        if (claimedByMemberId) {
          await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['veripro_claim:' + claimedByMemberId]);
          const member = await client.query('SELECT 1 FROM veripro_members WHERE id = $1 AND deleted_at IS NULL', [claimedByMemberId]);
          if (!member.rows[0]) return { conflict: 'member_not_found' };
        }
        const locked = await client.query(
          `SELECT status, vendor_address, listing_expires_at, trade_category, application_id, ${FUNDED_SQL('charity_needs')} AS has_funding
             FROM charity_needs WHERE id = $1 FOR UPDATE`, [id]);
        const before = locked.rows[0];
        if (before && !before.vendor_address && before.status === 'open' && new Date(before.listing_expires_at).getTime() > nowMs) {
          if (before.has_funding) return { conflict: 'need_reserved', status: before.status };
          if (tradeCategory && (before.trade_category || 'general_contracting') !== tradeCategory) {
            return { conflict: 'job_profile_mismatch' };
          }
          if (claimedByMemberId) {
            const active = await client.query(ACTIVE_CLAIMS_SQL, [claimedByMemberId]);
            if (active.rows[0].count >= MAX_ACTIVE_CLAIMS) return { conflict: 'claim_limit_reached' };
          }
        }
        let claimedArea = null;
        if (before && !before.vendor_address && before.status === 'open') {
          // Read the charity while holding the need lock; share lock keeps the bio stable until commit.
          const charity = await client.query('SELECT public_bio FROM applications WHERE id = $1 FOR SHARE', [before.application_id]);
          claimedArea = claimedAreaFor(charity.rows[0]);
        }
        const updated = await client.query(
          `UPDATE charity_needs
              SET vendor_name = $2,
                  vendor_address = $3,
                  claimed_by_member_id = $4,
                  claimed_at = $5,
                  updated_at = $5,
                  claimed_area = $6::jsonb
            WHERE id = $1
              AND status = 'open'
              AND vendor_address IS NULL
              AND listing_expires_at > $5
            RETURNING ${NEED_COLUMNS}`,
          [id, vendorName, vendorAddress, claimedByMemberId || null, at, claimedArea ? JSON.stringify(claimedArea) : null]
        );
        if (updated.rows[0]) {
          await client.query(
            `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
             VALUES ($1, 'claimed', $2, $3, $4)`,
            [id, account, method, at]
          );
          return needFromRow(updated.rows[0]);
        }
        const existing = await client.query(
          'SELECT status, vendor_address, claimed_by_member_id, listing_expires_at FROM charity_needs WHERE id = $1',
          [id]
        );
        if (!existing.rows[0]) return null;
        const row = existing.rows[0];
        if (row.vendor_address) {
          return { conflict: 'need_already_claimed', vendorAddress: row.vendor_address, claimedByMemberId: row.claimed_by_member_id || null };
        }
        if (row.status !== 'open') return { conflict: 'need_not_open', status: row.status };
        if (new Date(row.listing_expires_at).getTime() <= nowMs) return { conflict: 'need_expired', status: 'expired' };
        return { conflict: 'need_not_open', status: row.status };
      });
    },
    async releaseClaim(id, { memberId = null, applicationId = null }, actor, nowMs = Date.now()) {
      const { account, method } = actorOf(actor);
      return inTransaction((client) => releasePgClaim(client, id, { memberId, applicationId }, account, method, nowMs));
    },
    async withdrawNeed(id, applicationId, actor, nowMs = Date.now()) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        const selected = await client.query(
          'SELECT status FROM charity_needs WHERE id = $1 AND application_id = $2 FOR UPDATE',
          [id, applicationId]
        );
        if (!selected.rows[0]) return null;
        if (!['open', 'draft'].includes(selected.rows[0].status)) return { conflict: true, status: selected.rows[0].status };
        const at = iso(nowMs);
        const { rows } = await client.query(
          `UPDATE charity_needs SET status = 'withdrawn', withdrawn_at = $3, updated_at = $3
           WHERE id = $1 AND application_id = $2 RETURNING ${NEED_COLUMNS}`,
          [id, applicationId, at]
        );
        await client.query(
          `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
           VALUES ($1, 'withdrawn', $2, $3, $4)`,
          [id, account, method, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async publishNeed(id, applicationId, actor, { maxOpen, nowMs = Date.now() } = {}) {
      const { account, method } = actorOf(actor);
      return inTransaction(async (client) => {
        await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`charity_needs:${applicationId}`]);
        const selected = await client.query(
          'SELECT status, listing_expires_at FROM charity_needs WHERE id = $1 AND application_id = $2 FOR UPDATE',
          [id, applicationId]
        );
        if (!selected.rows[0]) return null;
        if (selected.rows[0].status !== 'draft') return { conflict: true, status: selected.rows[0].status };
        if (new Date(selected.rows[0].listing_expires_at).getTime() <= nowMs) return { conflict: true, status: 'expired' };
        if (Number.isInteger(maxOpen)) {
          const { rows } = await client.query(
            `SELECT count(*)::int AS n FROM charity_needs
             WHERE application_id = $1 AND status = 'open' AND listing_expires_at > $2`,
            [applicationId, iso(nowMs)]
          );
          if (rows[0].n >= maxOpen) return { limit: true };
        }
        const at = iso(nowMs);
        const { rows } = await client.query(
          `UPDATE charity_needs SET status = 'open', published_at = $3, updated_at = $3
           WHERE id = $1 AND application_id = $2 RETURNING ${NEED_COLUMNS}`,
          [id, applicationId, at]
        );
        await client.query(
          `INSERT INTO charity_need_events (need_id, action, actor_account, actor_method, created_at)
           VALUES ($1, 'published', $2, $3, $4)`,
          [id, account, method, at]
        );
        return needFromRow(rows[0]);
      });
    },
    async createXamanRequest(record) {
      const db = getPool();
      await db.query('DELETE FROM charity_xaman_requests WHERE expires_at < now() - interval \'1 day\'');
      await db.query(
        `INSERT INTO charity_xaman_requests (id, secret_hash, payload_uuid, nonce, message_hash, issued_at,
           ein_data, ein_nonce, ein_auth_tag, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [record.id, record.secretHash, record.payloadUuid, record.nonce, record.messageHash, iso(record.issuedAt),
          record.ein.data, record.ein.nonce, record.ein.authTag, iso(record.expiresAt)]
      );
    },
    async getXamanRequest(id) {
      const { rows } = await getPool().query('SELECT * FROM charity_xaman_requests WHERE id = $1', [id]);
      return rows[0] ? xamanRequestFromRow(rows[0]) : null;
    },
    async finishXamanRequest(id, outcome, nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        'UPDATE charity_xaman_requests SET consumed_at = $2, outcome = $3 WHERE id = $1 AND consumed_at IS NULL',
        [id, iso(nowMs), outcome]
      );
      return rowCount === 1;
    },
    async countEmailCodes(emailHash, sinceMs) {
      const { rows } = await getPool().query(
        'SELECT count(*)::int AS n FROM charity_email_codes WHERE email_hash = $1 AND created_at > $2',
        [emailHash, iso(sinceMs)]
      );
      return rows[0].n;
    },
    async createEmailCode(record) {
      return inTransaction(async (client) => {
        await client.query('DELETE FROM charity_email_codes WHERE expires_at < now() - interval \'1 day\'');
        // Only the newest code for an email works.
        await client.query(
          'UPDATE charity_email_codes SET consumed_at = now() WHERE email_hash = $1 AND consumed_at IS NULL',
          [record.emailHash]
        );
        await client.query(
          `INSERT INTO charity_email_codes (id, email_hash, application_id, code_hash, created_at, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [record.id, record.emailHash, record.applicationId, record.codeHash, iso(record.createdAt ?? Date.now()), iso(record.expiresAt)]
        );
      });
    },
    async attemptEmailCode(emailHash, nowMs, maxAttempts) {
      const { rows } = await getPool().query(
        `UPDATE charity_email_codes SET attempts = attempts + 1
         WHERE id = (
           SELECT id FROM charity_email_codes
           WHERE email_hash = $1 AND consumed_at IS NULL AND expires_at > $2 AND attempts < $3
           ORDER BY created_at DESC LIMIT 1
           FOR UPDATE
         )
         RETURNING id, application_id, code_hash, attempts`,
        [emailHash, iso(nowMs), maxAttempts]
      );
      if (!rows[0]) return null;
      return { id: rows[0].id, applicationId: rows[0].application_id, codeHash: rows[0].code_hash, attempts: rows[0].attempts };
    },
    async consumeEmailCode(id, nowMs = Date.now()) {
      const { rowCount } = await getPool().query(
        'UPDATE charity_email_codes SET consumed_at = $2 WHERE id = $1 AND consumed_at IS NULL',
        [id, iso(nowMs)]
      );
      return rowCount === 1;
    },
    async freezeUnsavedClaimAreas(applicationId, area) {
      const frozen = normalizeArea(area);
      if (!frozen) return;
      await getPool().query(
        `UPDATE charity_needs SET claimed_area = $2::jsonb
          WHERE application_id = $1 AND claimed_area IS NULL
            AND (vendor_address IS NOT NULL OR claimed_by_member_id IS NOT NULL)`,
        [applicationId, JSON.stringify(frozen)]
      );
    },
    async listClaimedNeedsByMember({ memberId, address }) {
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS_N}, a.public_name AS charity_name, a.xrpl_account AS charity_account, a.public_bio AS charity_bio
         FROM charity_needs AS n
         JOIN applications AS a ON a.id = n.application_id
         WHERE n.status <> 'draft' AND n.vendor_address IS NOT NULL
           AND (n.claimed_by_member_id = $1 OR (n.claimed_by_member_id IS NULL AND n.vendor_address = $2))
           AND a.kind = 'charity' AND a.status = 'verified' AND a.public_listing = TRUE
           AND a.flagged_at IS NULL
         ORDER BY n.created_at DESC
         LIMIT 500`,
        [String(memberId), address || null]
      );
      return rows.map((row) => ({
        ...needFromRow(row),
        charity: publicCharity(row.application_id, row.charity_name, row.charity_account, row.charity_bio),
      }));
    },
    async listPublicNeeds({ nowMs = Date.now(), charityId = null } = {}) {
      const { rows } = await getPool().query(
        `SELECT ${NEED_COLUMNS_N}, a.public_name AS charity_name, a.xrpl_account AS charity_account, a.public_bio AS charity_bio
         FROM charity_needs AS n
         JOIN applications AS a ON a.id = n.application_id
         WHERE n.status = 'open' AND n.listing_expires_at > $1
           AND a.kind = 'charity' AND a.status = 'verified' AND a.public_listing = TRUE
           AND a.flagged_at IS NULL
           AND ($2::uuid IS NULL OR n.application_id = $2::uuid)
         ORDER BY n.created_at DESC
         LIMIT 500`,
        [iso(nowMs), charityId]
      );
      return rows.map((row) => ({
        ...needFromRow(row),
        charity: publicCharity(row.application_id, row.charity_name, row.charity_account, row.charity_bio),
      }));
    },
  };
}

/** Postgres when DATABASE_URL is set (production), otherwise in-memory. */
function createDefaultCharityPortalStore(env = process.env, { resolveCharity } = {}) {
  const url = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  return url ? createPgCharityPortalStore() : createMemoryCharityPortalStore({ resolveCharity });
}

module.exports = {
  releasePgClaim,
  createMemoryCharityPortalStore,
  createPgCharityPortalStore,
  createDefaultCharityPortalStore,
  needFromRow,
};
