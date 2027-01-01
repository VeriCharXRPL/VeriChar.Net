'use strict';

async function seedPgMembers(pool, members) {
  for (const m of members) {
    await pool.query(
      "INSERT INTO veripro_members (id, member_role, organization_name, trade_category, jurisdiction, xrpl_address, status, public_record_source, public_record_match, public_record_id, contact_email) "
      + "VALUES ($1,'professional','Native member','electrical','TX',$2,'verified','state_business_registry','matched',$1,'test@example.org')",
      [m.id, m.address]);
  }
}

async function seedMemoryMember(store, m) {
  await store.createMember({
    id: m.id, memberRole: 'professional', organizationName: m.name || 'Test Pro',
    tradeCategory: 'electrical', jurisdiction: 'TX', xrplAddress: m.address,
    publicRecord: { source: 'state_business_registry', matchResult: 'matched', recordId: m.id },
    contactEmail: { address: 'test@example.org', verified: true }, status: 'verified',
  });
}

module.exports = { seedPgMembers, seedMemoryMember };
