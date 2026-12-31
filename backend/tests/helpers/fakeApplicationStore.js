'use strict';

/** In-memory stand-in for applicationStore.js (same methods the API uses). */
function createFakeApplicationStore() {
  const rows = new Map();
  const statusEvents = [];
  const TRANSITIONS = {
    submitted: ['in_review'], in_review: ['verified', 'rejected'], rejected: ['in_review'], verified: ['in_review'],
  };
  return {
    rows,
    statusEvents,
    async create(application, encrypted) {
      const row = {
        id: application.id,
        kind: application.kind,
        public_name: application.publicName,
        public_summary: application.publicSummary,
        xrpl_account: application.xrplAccount,
        public_listing: application.publicListing,
        status: 'submitted',
        private_data: encrypted.data,
        private_nonce: encrypted.nonce,
        private_auth_tag: encrypted.authTag,
        wallet_link_hash: application.walletLinkHash || null,
        contact_email_hash: application.contactEmailHash || null,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      rows.set(row.id, row);
      return { id: row.id, kind: row.kind, public_name: row.public_name, status: row.status, created_at: row.created_at };
    },
    async getForReview(id) {
      return rows.get(id) || null;
    },
    async listForReview() {
      return [...rows.values()];
    },
    async listApplicationsPage({ kind, limit = 500, offset = 0 } = {}) {
      if (kind !== 'charity' && kind !== 'vendor') throw new Error('listApplicationsPage supports charity and vendor applications only.');
      return [...rows.values()]
        .filter((r) => r.kind === kind)
        .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
        .slice(offset, offset + limit);
    },
    async listCharityApplicationsPage(after = null, limit = 500) {
      return [...rows.values()]
        .filter((r) => r.kind === 'charity' && (!after || r.id > after))
        .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
        .slice(0, limit);
    },
    async findCharitiesByWalletLink(hash) {
      return [...rows.values()].filter((r) => r.kind === 'charity' && r.wallet_link_hash === hash);
    },
    async listCharitiesWithoutWalletLink() {
      return [...rows.values()].filter((r) => r.kind === 'charity' && !r.wallet_link_hash);
    },
    async setWalletLinkHash(id, hash) {
      const r = rows.get(id);
      if (!r || r.wallet_link_hash) return false;
      r.wallet_link_hash = hash;
      return true;
    },
    async findCharitiesByEmailHash(hash) {
      return [...rows.values()].filter((r) => r.kind === 'charity' && r.contact_email_hash === hash);
    },
    async listCharitiesWithoutEmailHash() {
      return [...rows.values()].filter((r) => r.kind === 'charity' && !r.contact_email_hash);
    },
    async setContactEmailHash(id, hash) {
      const r = rows.get(id);
      if (!r || r.contact_email_hash) return false;
      r.contact_email_hash = hash;
      return true;
    },
    async listPublicCharities() {
      return [...rows.values()].filter((r) => r.kind === 'charity' && r.status === 'verified' && r.public_listing && !r.flagged_at)
        .map((r) => ({ id: r.id, name: r.public_name, summary: r.public_summary, account: r.xrpl_account,
           bio: r.public_bio || r.bio || null }));
    },
    async listCharityBiosForAccount(account) {
      return [...rows.values()].filter((r) => r.kind === 'charity' && (r.xrpl_account === account || r.wallet_proof_account === account))
        .map((r) => r.public_bio || r.bio || null);
    },
    async getPublicCharity(id) {
      const r = rows.get(id);
      if (!r || r.kind !== 'charity' || r.status !== 'verified' || !r.public_listing || r.flagged_at) return null;
      return { id: r.id, name: r.public_name, summary: r.public_summary, bio: r.public_bio || null };
    },
    async setPublicBio(id, bio) {
      const r = rows.get(id);
      if (!r || r.kind !== 'charity') return false;
      r.public_bio = JSON.parse(JSON.stringify(bio));
      return true;
    },
    async getIrsEoBmfRecordByEin() {
      return { source: 'IRS EO BMF', status: 'dataset_not_loaded', checkedAt: null, record: null };
    },
    async review(id, status, reviewerId, publicProfile) {
      const r = rows.get(id);
      if (!r) return null;
      if (!TRANSITIONS[r.status].includes(status)) return { conflict: true, status: r.status };
      statusEvents.push({ id, from: r.status, to: status, reviewerId, publicProfile });
      r.status = status;
      r.public_name = publicProfile?.name || '';
      r.public_summary = publicProfile?.summary || '';
      r.xrpl_account = publicProfile?.account || null;
      r.updated_at = new Date().toISOString();
      return { id, kind: r.kind, public_name: r.public_name, status, updated_at: r.updated_at };
    },
  };
}

module.exports = { createFakeApplicationStore };
