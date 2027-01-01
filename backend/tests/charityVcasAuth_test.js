'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { fixture } = require('./helpers/mobileBackendFixture');
const { hashSessionToken } = require('../src/charityPortal');

function suite(label, postgres = false, skip = false) {
describe('charity account-session bridge (' + label + ')', { skip }, () => {
  async function setup(t, o = {}) {
    const f = await fixture(t, { postgres });
    f.app = await f.addCharity(o);
    f.s = await f.account('charity');
    return f;
  }

  it('returns the verified charity profile and supports every need route', async (t) => {
    const f = await setup(t);
    const account = f.s.token;
    const session = await f.call('GET', '/v1/charity/session', { account });
    assert.equal(session.status, 200, session.text);
    assert.equal(session.body.session.authMethod, 'account');
    assert.equal(session.body.session.address, f.charity.classicAddress);
    assert.equal(session.body.session.token, undefined);
    assert.equal(session.body.charity.id, f.app);
    assert.equal(session.body.charity.organizationName, 'Lakeside Community Health');
    assert.equal(session.body.charity.ein, '123456789');
    assert.equal(session.body.charity.einMasked, 'XX-XXX6789');
    assert.equal(session.body.charity.xrplAccount, f.charity.classicAddress);
    assert.equal(session.body.charity.canPublish, true);

    assert.equal((await f.call('GET', '/v1/charity/portal-config', { account })).status, 200);
    const bearer = await f.call('GET', '/v1/charity/session', { bearer: account });
    assert.equal(bearer.status, 200, bearer.text);
    assert.equal(bearer.body.charity.id, f.app);

    const created = await f.call('POST', '/v1/charity/needs', { account, body: f.needBody({ draft: true }) });
    assert.equal(created.status, 201, created.text);
    const id = created.body.need.id;
    const edited = await f.call('POST', '/v1/charity/needs/' + id, { account, body: f.needBody({ item: 'Warm blankets' }) });
    assert.equal(edited.status, 200, edited.text);
    const published = await f.call('POST', '/v1/charity/needs/' + id + '/publish', { account });
    assert.equal(published.status, 200, published.text);
    const list = await f.call('GET', '/v1/charity/needs', { account });
    assert.equal(list.status, 200, list.text);
    assert.deepEqual(list.body.needs.map((n) => n.id), [id]);
    const withdrawn = await f.call('POST', '/v1/charity/needs/' + id + '/withdraw', { account });
    assert.equal(withdrawn.status, 200, withdrawn.text);

    for (const path of ['/v1/charity/deliveries', '/v1/charity/delivery-notifications']) {
      const r = await f.call('GET', path, { account });
      assert.equal(r.status, 200, path + ' ' + r.text);
    }
    const missing = randomUUID();
    const decision = await f.call('POST', '/v1/charity/deliveries/' + missing + '/decision', { account, body: { decision: 'dispute', reason: 'not_delivered' } });
    assert.equal(decision.status, 404, decision.text);
    const finish = await f.call('POST', '/v1/charity/deliveries/signatures/' + missing + '/finish', { account, body: {} });
    assert.ok([400, 404].includes(finish.status), finish.text);
    const seen = await f.call('POST', '/v1/charity/delivery-notifications/' + missing + '/seen', { account });
    assert.equal(seen.status, 404, seen.text);

    // No wallet session or wallet-proof evidence is created by the bridge.
    assert.equal(await f.portal.getSession(hashSessionToken(account), f.clock), null);
    const state = await f.reviewStore.getReviewState(f.app);
    assert.ok(!state || !state.walletProofAt);
    if (postgres) {
      const events = await f.pool.query('SELECT actor_method FROM charity_need_events WHERE need_id = $1', [id]);
      assert.equal(events.rows.length, 4);
      assert.ok(events.rows.every((e) => e.actor_method === 'account'));
      const sessions = await f.pool.query('SELECT count(*)::int AS n FROM charity_sessions');
      assert.equal(sessions.rows[0].n, 0);
    }
  });

  it('rejects partial, expired, revoked, deleted, and unlinked account sessions', async (t) => {
    const f = await setup(t);
    for (const flags of [
      { passcodeOk: false, secondFactorOk: false },
      { passcodeOk: true, secondFactorOk: false },
      { passcodeOk: false, secondFactorOk: true },
    ]) {
      const s = await f.account('charity', f.charity.classicAddress, flags);
      for (const path of ['/v1/charity/session', '/v1/charity/needs', '/v1/charity/deliveries', '/v1/charity/delivery-notifications']) {
        const r = await f.call('GET', path, { account: s.token });
        assert.equal(r.status, 403, r.text);
        assert.equal(r.body.error, 'second_factor_required');
      }
      const write = await f.call('POST', '/v1/charity/needs', { bearer: s.token, body: f.needBody() });
      assert.equal(write.status, 403);
    }
    const expired = await f.account('charity', f.charity.classicAddress, { expiresIn: -1000 });
    assert.equal((await f.call('GET', '/v1/charity/session', { account: expired.token })).status, 401);

    const revoked = await f.account('charity');
    await f.accounts.revokeSession(revoked.hash, f.clock);
    assert.equal((await f.call('GET', '/v1/charity/session', { account: revoked.token })).status, 401);

    const unlinked = await f.account('charity', null);
    const noWallet = await f.call('GET', '/v1/charity/session', { account: unlinked.token });
    assert.equal(noWallet.status, 403, noWallet.text);
    assert.equal(noWallet.body.error, 'wallet_link_required');

    assert.equal((await f.call('GET', '/v1/charity/session', { account: 'vcas_bad' })).status, 401);
    assert.equal((await f.call('GET', '/v1/charity/session', { headers: { cookie: '__Host-vc_account_session=' + f.s.token } })).status, 401);
    const other = await f.account('charity');
    const conflict = await f.call('GET', '/v1/charity/session', { account: f.s.token, bearer: other.token });
    assert.equal(conflict.status, 401);
    assert.equal(conflict.body.error, 'conflicting_sessions');

    await f.accounts.deleteAccount(f.s.id, { reason: 'user_request' }, f.clock);
    assert.equal((await f.call('GET', '/v1/charity/session', { account: f.s.token })).status, 401);
  });

  it('rejects non-charity roles and invalid stored addresses', async (t) => {
    const f = await setup(t);
    for (const role of ['vendor', 'enterprise', 'donor', 'clinician']) {
      const s = await f.account(role, f.charity.classicAddress);
      const r = await f.call('GET', '/v1/charity/session', { account: s.token });
      assert.equal(r.status, 403, role + ' ' + r.text);
      assert.equal(r.body.error, 'account_mismatch');
    }
    const original = f.accounts.getAccountById.bind(f.accounts);
    f.accounts.getAccountById = async (id) => {
      const a = await original(id);
      return a ? { ...a, address: 'rNotAValidAddress' } : a;
    };
    const bad = await f.call('GET', '/v1/charity/session', { account: f.s.token });
    assert.equal(bad.status, 403, bad.text);
    assert.equal(bad.body.error, 'invalid_account_address');

    f.accounts.getAccountById = async (id) => {
      const a = await original(id);
      return a ? { ...a, ein: '987654321' } : a;
    };
    const mismatch = await f.call('GET', '/v1/charity/session', { account: f.s.token });
    assert.equal(mismatch.status, 403, mismatch.text);
    assert.equal(mismatch.body.error, 'charity_link_mismatch');
    f.accounts.getAccountById = original;
  });

  it('fails closed for unverified, rejected, suspended, revoked, and flagged charities', async (t) => {
    const f = await setup(t);
    const check = async (expected) => {
      for (const path of ['/v1/charity/session', '/v1/charity/needs', '/v1/charity/deliveries', '/v1/charity/delivery-notifications']) {
        const r = await f.call('GET', path, { account: f.s.token });
        assert.equal(r.status, 403, path + ' ' + r.text);
        assert.equal(r.body.error, expected);
      }
    };
    for (const status of ['submitted', 'in_review', 'rejected']) {
      await f.setApp(f.app, { status });
      await check('charity_not_verified');
    }
    await f.setApp(f.app, { status: 'verified', flagged_at: new Date(f.clock).toISOString() });
    await check('charity_under_review');
    await f.setApp(f.app, { flagged_at: null });
    await f.reviewStore.raiseFlag(f.app, ['registry_change'], f.clock);
    await check('charity_under_review');
    await f.reviewStore.clearFlag(f.app, []);
    assert.equal((await f.call('GET', '/v1/charity/session', { account: f.s.token })).status, 200);

    if (!postgres) {
      for (const status of ['suspended', 'revoked']) {
        await f.setApp(f.app, { status });
        await check('charity_not_verified');
      }
      await f.setApp(f.app, { status: 'verified' });
      for (const field of ['suspended', 'revoked']) {
        await f.setApp(f.app, { [field]: true });
        await check('charity_under_review');
        delete f.apps.rows.get(f.app)[field];
      }
    }
  });

  it('fails closed when verified applications share an address or an EIN', async (t) => {
    const f = await setup(t);
    const sameAddress = await f.addCharity({ ein: '987654321' });
    let r = await f.call('GET', '/v1/charity/session', { account: f.s.token });
    assert.equal(r.status, 403, r.text);
    assert.equal(r.body.error, 'charity_match_ambiguous');
    await f.setApp(sameAddress, { status: 'rejected' });
    assert.equal((await f.call('GET', '/v1/charity/session', { account: f.s.token })).status, 200);

    const other = xrpl.Wallet.generate().classicAddress;
    const sameEin = await f.addCharity({ address: other });
    r = await f.call('GET', '/v1/charity/session', { account: f.s.token });
    assert.equal(r.status, 403, r.text);
    assert.equal(r.body.error, 'charity_match_ambiguous');
    await f.setApp(sameEin, { status: 'rejected' });

    await f.setApp(f.app, { xrpl_account: other });
    r = await f.call('GET', '/v1/charity/session', { account: f.s.token });
    assert.equal(r.status, 403, r.text);
    assert.equal(r.body.error, 'charity_link_mismatch');
  });

  it('does not grant access to another charity or to VeriNow and VeriPro anchors', async (t) => {
    const f = await setup(t);
    const other = xrpl.Wallet.generate().classicAddress;
    const otherApp = await f.addCharity({ address: other, ein: '111223333' });
    const need = await f.addNeed(otherApp);
    const r = await f.call('POST', '/v1/charity/needs/' + need.id + '/withdraw', { account: f.s.token });
    assert.equal(r.status, 404, r.text);

    const anchorAddress = xrpl.Wallet.generate().classicAddress;
    await f.addCharity({ address: anchorAddress, ein: '222334444', kind: 'veripro_member' });
    const s = await f.account('charity', anchorAddress);
    const denied = await f.call('GET', '/v1/charity/session', { account: s.token });
    assert.equal(denied.status, 403, denied.text);
    assert.equal(denied.body.error, 'charity_not_found');
  });

  it('keeps existing vcs_ sessions and VeriPro sessions separate', async (t) => {
    const f = await setup(t);
    const wallet = await f.walletSession(f.app);
    const email = await f.walletSession(f.app, f.charity.classicAddress, 'email');
    const r = await f.call('GET', '/v1/charity/session', { bearer: wallet, account: 'vcas_bad' });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.body.session.authMethod, 'wallet');
    assert.equal(r.body.charity.ein, undefined);

    const e = await f.call('GET', '/v1/charity/session', { bearer: email });
    assert.equal(e.status, 200);
    assert.equal(e.body.charity.canPublish, false);
    const publish = await f.call('POST', '/v1/charity/needs', { bearer: email, body: f.needBody() });
    assert.equal(publish.status, 403);
    assert.equal(publish.body.error, 'wallet_signature_required');

    const proApp = await f.addCharity({ kind: 'veripro_member', address: f.vendor.classicAddress, ein: '333445555' });
    if (postgres) {
      await f.pool.query(
        "INSERT INTO veripro_members (id, member_role, organization_name, trade_category, jurisdiction, xrpl_address, application_id, status, public_record_source, public_record_match, public_record_id, contact_email) "
        + "VALUES ($1,'professional','Test Pro','plumbing','TX',$2,$3,'verified','state_business_registry','matched',$1,'pro@example.org')",
        [randomUUID(), f.vendor.classicAddress, proApp]);
    }
    const pro = await f.walletSession(proApp, f.vendor.classicAddress);
    assert.equal((await f.call('GET', '/v1/charity/session', { bearer: pro })).status, 401);
    assert.equal((await f.call('GET', '/v1/charity/session', { account: pro })).status, 401);

    const job = randomUUID();
    for (const auth of [{ bearer: f.s.token }, { account: f.s.token }]) {
      const p = await f.call('POST', '/v1/veripro/jobs/' + job + '/accept', { ...auth, body: {} });
      assert.ok([401, 404].includes(p.status), p.text);
      assert.notEqual(p.status, 200);
    }
    // The bridge does not open key registration outside /v1/charity/*.
    const need = await f.addNeed(f.app);
    const key = await f.call('POST', '/v1/custody/needs/' + need.id + '/release-keys', { account: f.s.token, body: {} });
    assert.ok(key.status >= 400, key.text);
  });

  it('limits account-session bridging outside charity routes to the handoff POST', async (t) => {
    const f = await setup(t);
    const { selectAccountToken } = require('../src/charityAccountBridge');
    const headers = { 'x-verichar-account-session': f.s.token };
    const path = '/v1/custody/release-kits/A0258020' + 'A'.repeat(64) + '810120/charity-half';
    assert.equal(selectAccountToken({ method: 'POST', url: path, headers }), f.s.token);
    assert.equal(selectAccountToken({ method: 'GET', url: path, headers }), null);
    assert.equal(selectAccountToken({ method: 'POST', url: '/v1/custody/needs/' + randomUUID() + '/release-keys', headers }), null);
    assert.equal(selectAccountToken({ method: 'POST', url: '/v1/veripro/jobs/' + randomUUID() + '/accept', headers }), null);
    const r = await f.call('POST', path, { account: f.s.token, body: { half: {} } });
    assert.equal(r.status, 404, r.text);
    assert.equal(r.body.error, 'release_kit_not_found');
  });

  it('signs out the account session through charity logout', async (t) => {
    const f = await setup(t);
    const out = await f.call('POST', '/v1/charity/session/logout', { account: f.s.token });
    assert.equal(out.status, 200, out.text);
    assert.equal((await f.call('GET', '/v1/charity/session', { account: f.s.token })).status, 401);
  });
});
}

suite('memory');
suite('Postgres', true, !process.env.CHARITY_PORTAL_TEST_DATABASE_URL && 'set CHARITY_PORTAL_TEST_DATABASE_URL');
