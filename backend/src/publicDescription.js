'use strict';

const { readSessionToken, hashSessionToken } = require('./charityPortal');
const { withoutDescription } = require('./charityBio');

// Public listings remain available to donors. A signed-in professional receives a
// need's description only after accepting that need.
function createDescriptionFilter({ portalStore, veriproStore, now, corsOrigins }) {
  return async function descriptionFilter(request) {
    if (!request) return (view) => view;
    let member = null;
    let failed = false;
    try {
      const token = readSessionToken(request, {
        production: process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER),
        corsOrigins,
      });
      if (!token) return (view) => view;
      if (portalStore && typeof portalStore.getSession === 'function'
          && veriproStore && typeof veriproStore.getMemberByAddress === 'function') {
        const session = await portalStore.getSession(hashSessionToken(token), now());
        if (session) member = await veriproStore.getMemberByAddress(session.address);
      }
    } catch {
      failed = true;
    }
    return (view, need) => {
      if (failed) return withoutDescription(view);
      if (!member || !['professional', 'tradesperson', 'supplier'].includes(member.memberRole)) return view;
      const accepted = member.status === 'verified'
        && (!member.publicRecord || member.publicRecord.matchResult !== 'revoked')
        && need && (need.claimedByMemberId
          ? String(need.claimedByMemberId) === String(member.id)
          : Boolean(need.vendorAddress && need.vendorAddress === member.xrplAddress));
      return accepted ? view : withoutDescription(view);
    };
  };
}

module.exports = { createDescriptionFilter };
