'use strict';

// Email-first charity / vendor accounts get the XRPL wallet already stored on their verified
// application once the session is full (passcode + second factor). Fail closed on anything
// ambiguous, blocked, mismatched, or unreadable. In-memory stores over HTTP.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes, createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { fixture } = require('./helpers/mobileBackendFixture');
const { encryptPrivateData } = require('../src/applicationData');
const sec = require('../src/accountSecurity');
const { createVerifiedWalletResolver } = require('../src/verifiedWalletResolver');
const { hashSessionToken } = require('../src/charityPortal');

const DATA_KEY = Buffer.alloc(32, 9);
const sha = (v) => createHash('sha256').update(v).digest('hex');

async function addApplication(f, { kind = 'charity', email, address, status = 'verified', ein = '123456789', patch = {}, rawAddress } = {}) {
  const id = randomUUID();
  if (address === undefined) address = kind === 'vendor' ? f.vendor.classicAddress : f.charity.classicAddress;
  const privateData = {
    organizationName: 'Org ' + id.slice(0, 6),
    contactName: 'Private Contact Person',
    contactEmail: email,
    website: '',
    taxId: kind === 'charity' ? ein : '',
    xrplAccount: rawAddress !== undefined ? rawAddress : address,
    publicSummary: '',
  };
  await f.apps.create({ id, kind, publicName: '', publicSummary: '', xrplAccount: null, publicListing: false },
    encryptPrivateData(privateData, DATA_KEY, { id, kind }));
  Object.assign(f.apps.rows.get(id), { status, ...patch });
  return id;
}

async function contactAccount(f, role, email, { method = 'email', address = null, session = {} } = {}) {
  const id = randomUUID();
  const contactEnc = sec.sealSecret(sec.deriveAccountSecurityKey(DATA_KEY), email, id + ':contact');
  await f.accounts.createContactAccount({ id, role, contactMethod: method, contactHash: sha(role + method + email + id), contactEnc }, f.clock);
  if (address) {
    const linked = await f.accounts.linkAddress(id, address, f.clock);
    assert.ok(linked.account, JSON.stringify(linked));
  }
  const token = 'vcas_' + randomBytes(32).toString('hex');
  await f.accounts.createSession({
    tokenHash: sha(token),
    accountId: id,
    expiresAt: new Date(f.clock + (session.expiresIn ?? 3600000)).toISOString(),
    passcodeOk: session.passcodeOk ?? true,
    secondFactorOk: session.secondFactorOk ?? true,
  });
  return { id, token };
}

const storedAddress = async (f, id) => (await f.accounts.getAccountById(id)).address;

describe('verified wallet auto-link on email sign-in', () => {
  it('charity: full email session gets the wallet on its verified application on the first request', async (t) => {
    const f = await fixture(t);
    const email = 'helping.hands@example.org';
    const app = await addApplication(f, { email: '  Helping.Hands@Example.org ' });
    const a = await contactAccount(f, 'charity', email);

    const status = await f.call('GET', '/v1/account/security', { bearer: a.token });
    assert.equal(status.status, 200, status.text);
    assert.equal(status.body.account.address, f.charity.classicAddress);
    assert.equal(status.body.account.walletLinked, true);
    assert.equal(await storedAddress(f, a.id), f.charity.classicAddress);

    for (const path of ['/v1/charity/deliveries', '/v1/charity/needs', '/v1/charity/session']) {
      const r = await f.call('GET', path, { account: a.token });
      assert.equal(r.status, 200, path + ' ' + r.text);
    }
    // No wallet session and no wallet-proof evidence is recorded by an email-based auto-link.
    assert.equal(await f.portal.getSession(hashSessionToken(a.token), f.clock), null);
    const state = await f.reviewStore.getReviewState(app);
    assert.ok(!state || !state.walletProofAt);
  });

  it('vendor: full email session gets the wallet on its verified vendor application', async (t) => {
    const f = await fixture(t);
    const email = 'shop@example.com';
    await addApplication(f, { kind: 'vendor', email, address: f.vendor.classicAddress });
    const a = await contactAccount(f, 'vendor', email);
    const r = await f.call('GET', '/v1/vendor/earnings', { account: a.token });
    assert.equal(r.status, 200, r.text);
    assert.equal(await storedAddress(f, a.id), f.vendor.classicAddress);
  });

  it('an existing full session with no wallet is linked on its next request', async (t) => {
    const f = await fixture(t);
    const a = await contactAccount(f, 'charity', 'later@example.org');
    const before = await f.call('GET', '/v1/charity/deliveries', { account: a.token });
    assert.equal(before.status, 403, before.text);
    assert.equal(before.body.error, 'wallet_link_required');
    await addApplication(f, { email: 'later@example.org' });
    const after = await f.call('GET', '/v1/charity/deliveries', { account: a.token });
    assert.equal(after.status, 200, after.text);
  });

  it('partial sessions (before passcode or before 2-step) neither link nor disclose the wallet', async (t) => {
    const f = await fixture(t);
    await addApplication(f, { email: 'partial@example.org' });
    for (const flags of [
      { passcodeOk: false, secondFactorOk: false },
      { passcodeOk: true, secondFactorOk: false },
      { passcodeOk: false, secondFactorOk: true },
    ]) {
      const a = await contactAccount(f, 'charity', 'partial@example.org', { session: flags });
      const r = await f.call('GET', '/v1/account/security', { bearer: a.token });
      assert.equal(r.status, 200, r.text);
      assert.equal(r.body.account.address, null, JSON.stringify(flags));
      assert.equal(await storedAddress(f, a.id), null);
      const d = await f.call('GET', '/v1/charity/deliveries', { account: a.token });
      assert.equal(d.status, 403);
      assert.equal(d.body.error, 'second_factor_required');
      assert.equal(await storedAddress(f, a.id), null);
    }
  });

  it('SMS sign-in accounts are skipped', async (t) => {
    const f = await fixture(t);
    await addApplication(f, { email: '+15551234567' });
    const a = await contactAccount(f, 'charity', '+15551234567', { method: 'sms' });
    const r = await f.call('GET', '/v1/charity/deliveries', { account: a.token });
    assert.equal(r.status, 403, r.text);
    assert.equal(r.body.error, 'wallet_link_required');
    assert.equal(await storedAddress(f, a.id), null);
  });

  it('unverified, rejected, flagged, suspended, revoked, and deleted applications are not used', async (t) => {
    const f = await fixture(t);
    const cases = [
      { status: 'submitted' }, { status: 'in_review' }, { status: 'rejected' },
      { patch: { flagged_at: new Date(f.clock).toISOString() } },
      { patch: { suspended: true } }, { patch: { suspended_at: new Date(f.clock).toISOString() } },
      { patch: { revoked: true } }, { patch: { revoked_at: new Date(f.clock).toISOString() } },
      { patch: { deleted_at: new Date(f.clock).toISOString() } },
    ];
    let n = 0;
    for (const c of cases) {
      n += 1;
      const email = 'blocked' + n + '@example.org';
      await addApplication(f, { email, address: xrpl.Wallet.generate().classicAddress, ein: String(100000000 + n), ...c });
      const a = await contactAccount(f, 'charity', email);
      const r = await f.call('GET', '/v1/charity/deliveries', { account: a.token });
      assert.equal(r.status, 403, JSON.stringify(c) + ' ' + r.text);
      assert.equal(await storedAddress(f, a.id), null, JSON.stringify(c));
    }
    // A charity flagged by re-screening (review state) is refused too.
    const flagged = await addApplication(f, { email: 'rescreen@example.org', ein: '200000001' });
    await f.reviewStore.raiseFlag(flagged, ['registry_change'], f.clock);
    const a = await contactAccount(f, 'charity', 'rescreen@example.org');
    assert.equal((await f.call('GET', '/v1/charity/deliveries', { account: a.token })).status, 403);
    assert.equal(await storedAddress(f, a.id), null);
  });

  it('an unverified duplicate application does not block the verified match', async (t) => {
    const f = await fixture(t);
    await addApplication(f, { email: 'dup@example.org' });
    await addApplication(f, { email: 'dup@example.org', status: 'submitted', address: xrpl.Wallet.generate().classicAddress });
    await addApplication(f, { email: 'dup@example.org', status: 'rejected', ein: '123456789' });
    const a = await contactAccount(f, 'charity', 'dup@example.org');
    const r = await f.call('GET', '/v1/charity/deliveries', { account: a.token });
    assert.equal(r.status, 200, r.text);
    assert.equal(await storedAddress(f, a.id), f.charity.classicAddress);
  });

  it('more than one verified application with the same email fails closed', async (t) => {
    const f = await fixture(t);
    await addApplication(f, { email: 'two@example.org' });
    await addApplication(f, { email: 'TWO@example.org', address: xrpl.Wallet.generate().classicAddress, ein: '555555555' });
    const a = await contactAccount(f, 'charity', 'two@example.org');
    const r = await f.call('GET', '/v1/charity/deliveries', { account: a.token });
    assert.equal(r.status, 403, r.text);
    assert.equal(r.body.error, 'wallet_link_required');
    assert.equal(await storedAddress(f, a.id), null);

    await addApplication(f, { kind: 'vendor', email: 'twov@example.com', address: f.vendor.classicAddress });
    await addApplication(f, { kind: 'vendor', email: 'twov@example.com', address: xrpl.Wallet.generate().classicAddress });
    const v = await contactAccount(f, 'vendor', 'twov@example.com');
    assert.equal((await f.call('GET', '/v1/vendor/earnings', { account: v.token })).status, 403);
    assert.equal(await storedAddress(f, v.id), null);
  });

  it('another verified application on the same wallet or the same EIN fails closed', async (t) => {
    const f = await fixture(t);
    await addApplication(f, { email: 'wallet-dup@example.org' });
    await addApplication(f, { email: 'someone-else@example.org', ein: '444444444' }); // same wallet
    const a = await contactAccount(f, 'charity', 'wallet-dup@example.org');
    assert.equal((await f.call('GET', '/v1/charity/deliveries', { account: a.token })).status, 403);
    assert.equal(await storedAddress(f, a.id), null);

    const g = await fixture(t);
    await addApplication(g, { email: 'ein-dup@example.org' });
    await addApplication(g, { email: 'other@example.org', address: xrpl.Wallet.generate().classicAddress, ein: '12-3456789' });
    const b = await contactAccount(g, 'charity', 'ein-dup@example.org');
    assert.equal((await g.call('GET', '/v1/charity/deliveries', { account: b.token })).status, 403);
    assert.equal(await storedAddress(g, b.id), null);

    const h = await fixture(t);
    await addApplication(h, { kind: 'vendor', email: 'vdup@example.com', address: h.vendor.classicAddress });
    await addApplication(h, { kind: 'vendor', email: 'vother@example.com', address: h.vendor.classicAddress });
    const c = await contactAccount(h, 'vendor', 'vdup@example.com');
    assert.equal((await h.call('GET', '/v1/vendor/earnings', { account: c.token })).status, 403);
    assert.equal(await storedAddress(h, c.id), null);
  });

  it('roles are isolated: a charity email never matches a vendor application and vice versa', async (t) => {
    const f = await fixture(t);
    await addApplication(f, { kind: 'vendor', email: 'cross@example.org', address: f.vendor.classicAddress });
    const c = await contactAccount(f, 'charity', 'cross@example.org');
    assert.equal((await f.call('GET', '/v1/charity/deliveries', { account: c.token })).status, 403);
    assert.equal(await storedAddress(f, c.id), null);

    await addApplication(f, { email: 'crossv@example.org' });
    const v = await contactAccount(f, 'vendor', 'crossv@example.org');
    assert.equal((await f.call('GET', '/v1/vendor/earnings', { account: v.token })).status, 403);
    assert.equal(await storedAddress(f, v.id), null);

    for (const role of ['enterprise', 'donor']) {
      await addApplication(f, { email: role + '@example.org' });
      const e = await contactAccount(f, role, role + '@example.org');
      const r = await f.call('GET', '/v1/account/security', { bearer: e.token });
      assert.equal(r.status, 200, r.text);
      assert.equal(await storedAddress(f, e.id), null, role);
    }
  });

  it('email matching is exact after trim + lowercase: no dot or plus folding', async (t) => {
    const f = await fixture(t);
    await addApplication(f, { email: 'jane.doe@example.org' });
    for (const email of ['janedoe@example.org', 'jane.doe+charity@example.org']) {
      const a = await contactAccount(f, 'charity', email);
      await f.call('GET', '/v1/account/security', { bearer: a.token });
      assert.equal(await storedAddress(f, a.id), null, email);
    }
  });

  it('an existing linked wallet is never overwritten', async (t) => {
    const f = await fixture(t);
    const other = xrpl.Wallet.generate().classicAddress;
    await addApplication(f, { email: 'linked@example.org' });
    const a = await contactAccount(f, 'charity', 'linked@example.org', { address: other });
    const r = await f.call('GET', '/v1/account/security', { bearer: a.token });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.body.account.address, other);
    assert.equal(await storedAddress(f, a.id), other);
  });

  it('a wallet already held by another account of the same role stays unlinked and sign-in keeps working', async (t) => {
    const f = await fixture(t);
    await addApplication(f, { email: 'taken@example.org' });
    await f.account('charity'); // wallet-first charity account already holds f.charity.classicAddress
    const a = await contactAccount(f, 'charity', 'taken@example.org');
    const r = await f.call('GET', '/v1/account/security', { bearer: a.token });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.body.account.address, null);
    assert.equal(await storedAddress(f, a.id), null);
    const d = await f.call('GET', '/v1/charity/deliveries', { account: a.token });
    assert.equal(d.status, 403);
    assert.equal(d.body.error, 'wallet_link_required');
  });

  it('address mismatches between the encrypted, public, and wallet-proof fields are rejected', async (t) => {
    const stranger = xrpl.Wallet.generate().classicAddress;
    for (const patch of [{ xrpl_account: stranger }, { wallet_proof_account: stranger }, { xrpl_account: 'not-an-address' }]) {
      const f = await fixture(t);
      await addApplication(f, { email: 'mismatch@example.org', patch });
      const a = await contactAccount(f, 'charity', 'mismatch@example.org');
      assert.equal((await f.call('GET', '/v1/charity/deliveries', { account: a.token })).status, 403, JSON.stringify(patch));
      assert.equal(await storedAddress(f, a.id), null);
    }
    // Matching public and proof fields are fine.
    const f = await fixture(t);
    await addApplication(f, { email: 'match@example.org', patch: { xrpl_account: f.charity.classicAddress, wallet_proof_account: f.charity.classicAddress } });
    const a = await contactAccount(f, 'charity', 'match@example.org');
    assert.equal((await f.call('GET', '/v1/charity/deliveries', { account: a.token })).status, 200);
  });

  it('a missing or invalid wallet on the application is rejected', async (t) => {
    for (const rawAddress of [null, '', 'rNotValid']) {
      const f = await fixture(t);
      await addApplication(f, { email: 'nowallet@example.org', rawAddress });
      const a = await contactAccount(f, 'charity', 'nowallet@example.org');
      assert.equal((await f.call('GET', '/v1/charity/deliveries', { account: a.token })).status, 403);
      assert.equal(await storedAddress(f, a.id), null);
    }
  });

  it('unreadable private data or store errors leave the account unlinked without breaking the request', async (t) => {
    const f = await fixture(t);
    const id = await addApplication(f, { email: 'broken@example.org' });
    f.apps.rows.get(id).private_auth_tag = Buffer.alloc(16, 1);
    const a = await contactAccount(f, 'charity', 'broken@example.org');
    const r = await f.call('GET', '/v1/account/security', { bearer: a.token });
    assert.equal(r.status, 200, r.text);
    assert.equal(await storedAddress(f, a.id), null);

    const g = await fixture(t);
    await addApplication(g, { email: 'dberr@example.org' });
    g.apps.listApplicationsPage = async () => { throw new Error('db down'); };
    const b = await contactAccount(g, 'charity', 'dberr@example.org');
    const s = await g.call('GET', '/v1/account/security', { bearer: b.token });
    assert.equal(s.status, 200, s.text);
    assert.equal(await storedAddress(g, b.id), null);
  });
});

describe('verified wallet resolver (unit)', () => {
  function rowsFor(kind, count, make) {
    return Array.from({ length: count }, (_, i) => ({ id: String(i).padStart(6, '0'), kind, status: 'verified', ...make(i) }));
  }

  function resolver({ rows, controlled = new Set(), link }) {
    const calls = [];
    const applicationStore = {
      async listApplicationsPage({ kind, limit, offset }) {
        calls.push({ kind, limit, offset });
        return rows.filter((r) => r.kind === kind).slice(offset, offset + limit);
      },
      async getForReview(id) { return rows.find((r) => r.id === id) || null; },
    };
    const links = [];
    const r = createVerifiedWalletResolver({
      applicationStore,
      dataKey: () => DATA_KEY,
      openPrivate: (row) => row.data,
      openContact: (account) => account.email,
      controlledAddresses: controlled,
      linkAddress: async (id, address) => { links.push({ id, address }); return link ? link(id, address) : { account: { id, address } }; },
      now: () => 1000,
    });
    return { r, calls, links };
  }

  const account = (o = {}) => ({
    id: 'acct', role: 'charity', address: null, contactMethod: 'email', contactVerifiedAt: new Date(0).toISOString(),
    contactEnc: { sealed: true }, email: 'page@example.org', ...o,
  });
  const session = { passcodeOk: true, secondFactorOk: true, expiresAt: new Date(60000).toISOString() };
  const wallet = xrpl.Wallet.generate().classicAddress;

  it('pages through every application of the kind, past the first pages', async () => {
    const rows = rowsFor('charity', 1200, (i) => ({ data: { contactEmail: 'other' + i + '@example.org', xrplAccount: xrpl.Wallet.generate().classicAddress, taxId: String(300000000 + i) } }));
    rows[1199].data = { contactEmail: 'page@example.org', xrplAccount: wallet, taxId: '999999999' };
    const { r, calls, links } = resolver({ rows });
    assert.equal(await r.bindVerifiedWallet({ session, account: account() }), wallet);
    assert.deepEqual(links, [{ id: 'acct', address: wallet }]);
    assert.ok(calls.length >= 3, 'read all pages');
    assert.ok(calls.every((c) => c.kind === 'charity'));
  });

  it('a duplicate verified match on a later page still fails closed', async () => {
    const rows = rowsFor('charity', 700, (i) => ({ data: { contactEmail: 'other' + i + '@example.org', xrplAccount: xrpl.Wallet.generate().classicAddress, taxId: String(300000000 + i) } }));
    rows[0].data = { contactEmail: 'page@example.org', xrplAccount: wallet, taxId: '999999999' };
    rows[650].data = { contactEmail: 'page@example.org', xrplAccount: xrpl.Wallet.generate().classicAddress, taxId: '888888888' };
    const { r, links } = resolver({ rows });
    assert.equal(await r.bindVerifiedWallet({ session, account: account() }), null);
    assert.equal(links.length, 0);
  });

  it('rejects VeriChar-controlled addresses', async () => {
    const rows = [{ id: 'a', kind: 'charity', status: 'verified', data: { contactEmail: 'page@example.org', xrplAccount: wallet, taxId: '999999999' } }];
    const { r, links } = resolver({ rows, controlled: new Set([wallet]) });
    assert.equal(await r.bindVerifiedWallet({ session, account: account() }), null);
    assert.equal(links.length, 0);
    const lazy = resolver({ rows, controlled: () => new Set([wallet]) });
    assert.equal(await lazy.r.bindVerifiedWallet({ session, account: account() }), null);
  });

  it('skips partial sessions, SMS contacts, unverified contacts, locked accounts, other roles, and linked accounts', async () => {
    const rows = [{ id: 'a', kind: 'charity', status: 'verified', data: { contactEmail: 'page@example.org', xrplAccount: wallet, taxId: '999999999' } }];
    const { r, calls, links } = resolver({ rows });
    const skipped = [
      [{ ...session, passcodeOk: false }, account()],
      [{ ...session, secondFactorOk: false }, account()],
      [session, account({ contactMethod: 'sms' })],
      [session, account({ contactVerifiedAt: null })],
      [session, account({ lockedUntil: new Date(5000).toISOString() })],
      [session, account({ role: 'enterprise' })],
      [session, account({ address: wallet })],
      [{ ...session, revokedAt: new Date(0).toISOString() }, account()],
      [{ ...session, expiresAt: new Date(500).toISOString() }, account()],
    ];
    for (const [s, a] of skipped) assert.equal(await r.bindVerifiedWallet({ session: s, account: a }), null);
    assert.equal(calls.length, 0);
    assert.equal(links.length, 0);
  });

  it('a link conflict or error leaves the account unlinked', async () => {
    const rows = [{ id: 'a', kind: 'charity', status: 'verified', data: { contactEmail: 'page@example.org', xrplAccount: wallet, taxId: '999999999' } }];
    const conflict = resolver({ rows, link: async () => ({ conflict: 'address_unavailable' }) });
    assert.equal(await conflict.r.bindVerifiedWallet({ session, account: account() }), null);
    const error = resolver({ rows, link: async () => { throw new Error('db'); } });
    assert.equal(await error.r.bindVerifiedWallet({ session, account: account() }), null);
  });
});
