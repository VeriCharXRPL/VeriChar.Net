'use strict';

const { randomUUID } = require('node:crypto');
const { after, before, describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { encryptPrivateData } = require('../src/applicationData');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { signOwnershipChallenge } = require('../src/walletProof');
const { signFromInput } = require('../src/signWalletProof');

const DATA_KEY = Buffer.alloc(32, 7);
const DAY = 86400 * 1000;

// Change the first signature byte to a different value. Replacing it with a fixed '00'
// left the signature valid whenever it already began with 00 (about 1 in 256 runs).
function forgeSignature(signature) {
  return (signature.slice(0, 2) === '00' ? '01' : '00') + signature.slice(2);
}

/** In-memory stand-in for applicationStore.js with the same methods the portal uses. */
function createFakeApplicationStore() {
  const rows = new Map();
  return {
    rows,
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
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      rows.set(row.id, row);
      return { id: row.id, kind: row.kind, public_name: row.public_name, status: row.status, created_at: row.created_at };
    },
    async getForReview(id) {
      return rows.get(id) || null;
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
    async listPublicCharities() {
      return [];
    },
    async getIrsEoBmfRecordByEin() {
      return { source: 'IRS EO BMF', status: 'dataset_not_loaded', checkedAt: null, record: null };
    },
  };
}

describe('charity portal API (in-memory stores)', () => {
  let server;
  let baseUrl;
  let apps;
  let portalStore;
  const nonces = createMemoryNonceStore();
  const charityWallet = xrpl.Wallet.generate();
  const otherWallet = xrpl.Wallet.generate();
  const vendorWallet = xrpl.Wallet.generate();
  const EIN = '123456789';
  let applicationId;

  async function call(method, path, { body, token, headers = {} } = {}) {
    const response = await fetch(baseUrl + path, {
      method,
      headers: {
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)),
    });
    return { status: response.status, body: await response.json() };
  }

  async function proofFor(wallet, ein = EIN, domain = undefined) {
    const challengeBody = { address: wallet.classicAddress, ein };
    if (domain) challengeBody.domain = domain;
    const c = await call('POST', '/v1/wallet-proof/challenge', { body: challengeBody });
    assert.equal(c.status, 200);
    return { challenge: c.body.challenge, ...signOwnershipChallenge(c.body.challenge, wallet) };
  }

  async function signIn(wallet = charityWallet, ein = EIN) {
    return call('POST', '/v1/charity/session', { body: await proofFor(wallet, ein) });
  }

  function needBody(overrides = {}) {
    return {
      item: 'Insulin cooler bags',
      quantity: 25,
      unitPriceXrp: '4.2',
      vendorName: 'Lakeside Medical Supply',
      vendorAddress: vendorWallet.classicAddress,
      description: 'Cooler bags for patients in the mobile clinic.',
      listingExpiresAt: new Date(Date.now() + 20 * DAY).toISOString(),
      cancelAfterDays: 21,
      ...overrides,
    };
  }

  before(async () => {
    apps = createFakeApplicationStore();
    portalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) });
    server = createApiServer({
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore: apps,
      applicationDataKey: DATA_KEY.toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: nonces,
      charityPortalStore: portalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;

    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity',
        organizationName: 'Lakeside Community Health',
        contactName: 'Pat Example',
        contactEmail: 'pat@example.org',
        taxId: '12-3456789',
        xrplAccount: charityWallet.classicAddress,
        publicListing: true,
        publicSummary: 'Mobile clinic serving the lake region.',
        privacyConsent: true,
        challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201);
    applicationId = created.body.application.id;
  });

  after(() => new Promise((resolve) => server.close(resolve)));

  it('stores an HMAC wallet link with new charity applications (no plaintext EIN or address)', () => {
    const row = apps.rows.get(applicationId);
    assert.match(row.wallet_link_hash, /^[0-9a-f]{64}$/);
    assert.equal(row.xrpl_account, null);
    assert.ok(!row.wallet_link_hash.includes(EIN));
  });

  it('publishes the portal config: XRP available, RLUSD unavailable, Ripple epoch', async () => {
    const r = await call('GET', '/v1/charity/portal-config');
    assert.equal(r.status, 200);
    assert.equal(r.body.network, 'testnet');
    assert.deepEqual(r.body.currencies.map((c) => [c.code, c.available]), [['XRP', true], ['RLUSD', false]]);
    assert.equal(r.body.xrpl.rippleEpochUnix, 946684800);
    assert.match(r.body.labels.verification, /not an IRS determination/);
  });

  it('fails closed when the proven wallet is not linked to a charity application', async () => {
    const wrongWallet = await signIn(otherWallet);
    assert.deepEqual([wrongWallet.status, wrongWallet.body.error], [403, 'wallet_not_linked']);
    const wrongEin = await signIn(charityWallet, '987654321');
    assert.deepEqual([wrongEin.status, wrongEin.body.error], [403, 'wallet_not_linked']);
  });

  it('refuses bad proofs, replays, other domains, and secret fields', async () => {
    const proof = await proofFor(charityWallet);
    const forged = await call('POST', '/v1/charity/session', {
      body: { ...proof, signature: forgeSignature(signOwnershipChallenge(proof.challenge, charityWallet).signature) },
    });
    assert.equal(forged.status, 401);
    assert.equal(forged.body.error, 'wallet_proof_failed');

    const otherKey = await call('POST', '/v1/charity/session', {
      body: { ...proof, publicKey: otherWallet.publicKey },
    });
    assert.deepEqual([otherKey.status, otherKey.body.reason], [401, 'address_mismatch']);

    const first = await call('POST', '/v1/charity/session', { body: proof });
    assert.equal(first.status, 201);
    const replay = await call('POST', '/v1/charity/session', { body: proof });
    assert.deepEqual([replay.status, replay.body.reason], [401, 'nonce_already_used']);

    const foreign = await proofFor(charityWallet, EIN, 'example.org');
    const wrongDomain = await call('POST', '/v1/charity/session', { body: foreign });
    assert.deepEqual([wrongDomain.status, wrongDomain.body.error], [400, 'invalid_domain']);

    const seeded = await call('POST', '/v1/charity/session', { body: { ...(await proofFor(charityWallet)), seed: charityWallet.seed } });
    assert.deepEqual([seeded.status, seeded.body.error], [400, 'secret_fields_not_accepted']);

    const selfBuilt = await call('POST', '/v1/charity/session', {
      body: (() => {
        const challenge = { ...proof.challenge, nonce: 'ab'.repeat(32) };
        return { challenge, ...signOwnershipChallenge(challenge, charityWallet) };
      })(),
    });
    assert.deepEqual([selfBuilt.status, selfBuilt.body.reason], [401, 'unknown_nonce']);
  });

  it('lets a pending charity see only its application status', async () => {
    const r = await signIn();
    assert.equal(r.status, 201);
    assert.match(r.body.session.token, /^vcs_[0-9a-f]{64}$/);
    assert.equal(r.body.charity.status, 'submitted');
    assert.equal(r.body.charity.canListNeeds, false);
    assert.equal(r.body.charity.einMasked, 'XX-XXX6789');
    assert.equal(r.body.charity.organizationName, 'Lakeside Community Health');
    assert.equal(r.body.charity.contactEmail, undefined, 'contact details are not returned');
    const token = r.body.session.token;

    const me = await call('GET', '/v1/charity/session', { token });
    assert.equal(me.status, 200);
    assert.equal(me.body.charity.status, 'submitted');
    assert.match(me.body.registryCheck.label, /Not an IRS determination/);

    const list = await call('GET', '/v1/charity/needs', { token });
    assert.deepEqual([list.status, list.body.error, list.body.status], [403, 'charity_not_verified', 'submitted']);
    const create = await call('POST', '/v1/charity/needs', { token, body: needBody() });
    assert.equal(create.status, 403);
  });

  it('requires a valid bearer session for every charity route', async () => {
    for (const [method, path] of [['GET', '/v1/charity/session'], ['GET', '/v1/charity/needs'], ['POST', '/v1/charity/needs']]) {
      const none = await call(method, path, { body: method === 'POST' ? needBody() : undefined });
      assert.equal(none.status, 401, `${method} ${path}`);
      const bogus = await call(method, path, { token: `vcs_${'0'.repeat(64)}`, body: method === 'POST' ? needBody() : undefined });
      assert.equal(bogus.status, 401, `${method} ${path}`);
    }
  });

  it('lets a verified charity create, edit, list, publish, and withdraw an itemized need', async () => {
    apps.rows.get(applicationId).status = 'verified';
    apps.rows.get(applicationId).public_name = 'Lakeside Community Health';
    apps.rows.get(applicationId).xrpl_account = charityWallet.classicAddress;
    const { body: { session: { token }, charity } } = await signIn();
    assert.equal(charity.canListNeeds, true);
    assert.equal(charity.publicDirectory, true);

    const created = await call('POST', '/v1/charity/needs', { token, body: needBody() });
    assert.equal(created.status, 201);
    const need = created.body.need;
    assert.equal(need.totalDrops, '105000000');
    assert.equal(need.totalXrp, '105');
    assert.equal(need.vendor.address, vendorWallet.classicAddress);
    assert.equal(need.escrowTerms.destination, vendorWallet.classicAddress);
    assert.equal(need.escrowTerms.cancelAfterSeconds, 21 * 86400);
    assert.equal(need.network, 'testnet');

    const pub = await call('GET', '/v1/public/needs');
    assert.equal(pub.status, 200);
    assert.equal(pub.body.needs.length, 1);
    assert.equal(pub.body.needs[0].charity.name, 'Lakeside Community Health');
    const scoped = await call('GET', `/v1/public/needs?charity=${applicationId}`);
    assert.equal(scoped.body.needs.length, 1);
    assert.equal((await call('GET', `/v1/public/needs?charity=${randomUUID()}`)).body.needs.length, 0);
    assert.equal((await call('GET', '/v1/public/needs?charity=nope')).status, 400);

    const edited = await call('POST', `/v1/charity/needs/${need.id}`, { token, body: needBody({ quantity: 30 }) });
    assert.equal(edited.status, 200);
    assert.equal(edited.body.need.totalDrops, '126000000');

    const invalid = await call('POST', `/v1/charity/needs/${need.id}`, { token, body: needBody({ vendorAddress: charityWallet.classicAddress }) });
    assert.deepEqual([invalid.status, invalid.body.error], [400, 'vendor_is_charity']);
    const rlusd = await call('POST', '/v1/charity/needs', { token, body: needBody({ currency: 'RLUSD' }) });
    assert.deepEqual([rlusd.status, rlusd.body.error], [422, 'currency_unavailable']);

    const mine = await call('GET', '/v1/charity/needs', { token });
    assert.equal(mine.body.needs.length, 1);

    const withdrawn = await call('POST', `/v1/charity/needs/${need.id}/withdraw`, { token });
    assert.equal(withdrawn.status, 200);
    assert.equal(withdrawn.body.need.status, 'withdrawn');
    assert.equal((await call('POST', `/v1/charity/needs/${need.id}/withdraw`, { token })).status, 409);
    assert.equal((await call('POST', `/v1/charity/needs/${need.id}`, { token, body: needBody() })).status, 409);
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 0);
    assert.deepEqual(portalStore.events().map((e) => e.action), ['created', 'updated', 'withdrawn']);
    assert.ok(portalStore.events().every((e) => e.actor === charityWallet.classicAddress));
  });

  it('hides needs publicly unless the charity is verified and listed, and cuts access on status change', async () => {
    const { body: { session: { token } } } = await signIn();
    const created = await call('POST', '/v1/charity/needs', { token, body: needBody() });
    assert.equal(created.status, 201);
    const row = apps.rows.get(applicationId);
    row.public_listing = false;
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 0);
    row.public_listing = true;
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 1);
    row.status = 'in_review';
    assert.equal((await call('GET', '/v1/public/needs')).body.needs.length, 0);
    const blocked = await call('POST', '/v1/charity/needs', { token, body: needBody() });
    assert.deepEqual([blocked.status, blocked.body.error], [403, 'charity_not_verified']);
    row.status = 'verified';
  });

  it('keeps one charity out of another charity\'s needs', async () => {
    const { body: { session: { token } } } = await signIn();
    const created = await call('POST', '/v1/charity/needs', { token, body: needBody() });
    const id2 = randomUUID();
    const other = encryptPrivateData({
      organizationName: 'Second Org', contactName: 'A', contactEmail: 'a@example.org', website: '',
      taxId: '111111111', xrplAccount: otherWallet.classicAddress, publicSummary: '',
    }, DATA_KEY, { id: id2, kind: 'charity' });
    apps.rows.set(id2, {
      id: id2, kind: 'charity', status: 'verified', public_listing: false, public_name: '', xrpl_account: null,
      private_data: other.data, private_nonce: other.nonce, private_auth_tag: other.authTag,
      wallet_link_hash: null, created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
    });
    // Older rows without a wallet link are found by a one-time decrypt and backfilled.
    const second = await signIn(otherWallet, '111111111');
    assert.equal(second.status, 201);
    assert.match(apps.rows.get(id2).wallet_link_hash, /^[0-9a-f]{64}$/);
    const t2 = second.body.session.token;
    const edit = await call('POST', `/v1/charity/needs/${created.body.need.id}`, { token: t2, body: needBody() });
    assert.equal(edit.status, 404);
    const withdraw = await call('POST', `/v1/charity/needs/${created.body.need.id}/withdraw`, { token: t2 });
    assert.equal(withdraw.status, 404);
    assert.equal((await call('GET', '/v1/charity/needs', { token: t2 })).body.needs.length, 0);
  });

  it('signs out by revoking the session', async () => {
    const { body: { session: { token } } } = await signIn();
    assert.equal((await call('POST', '/v1/charity/session/logout', { token })).status, 200);
    assert.equal((await call('GET', '/v1/charity/session', { token })).status, 401);
  });

  it('caps open needs per charity', async () => {
    const { body: { session: { token } } } = await signIn();
    const existing = (await call('GET', '/v1/charity/needs', { token })).body.needs.filter((n) => n.status === 'open').length;
    for (let i = existing; i < 50; i += 1) {
      assert.equal((await call('POST', '/v1/charity/needs', { token, body: needBody() })).status, 201);
    }
    const over = await call('POST', '/v1/charity/needs', { token, body: needBody() });
    assert.deepEqual([over.status, over.body.error], [409, 'open_need_limit']);
  });

  it('leaves the compliance_closed product doors closed and refuses wrong methods', async () => {
    for (const path of ['/v1/donations', '/v1/receipts', `/v1/charities/${applicationId}/verify`, '/v1/networks/testnet/transactions']) {
      const r = await call('POST', path, { body: {} });
      assert.deepEqual([r.status, r.body.error], [403, 'compliance_closed'], path);
    }
    assert.equal((await call('PUT', '/v1/charity/needs', { body: {} })).status, 405);
    assert.equal((await call('GET', `/v1/charity/needs/${randomUUID()}`)).status, 405);
    assert.equal((await call('POST', '/v1/public/needs', { body: {} })).status, 405);
  });

  it('reports 503 (not a session) when the data key is missing', async () => {
    const bare = createApiServer({
      applicationStore: apps,
      applicationDataKey: 'not-a-key',
      walletProofNonces: nonces,
      charityPortalStore: portalStore,
      rateLimiter: null,
      railsEnv: {},
    });
    await new Promise((resolve) => bare.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${bare.address().port}`;
    const c = await (await fetch(`${url}/v1/wallet-proof/challenge`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address: charityWallet.classicAddress, ein: EIN }),
    })).json();
    const r = await fetch(`${url}/v1/charity/session`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ challenge: c.challenge, ...signOwnershipChallenge(c.challenge, charityWallet) }),
    });
    assert.equal(r.status, 503);
    await new Promise((resolve) => bare.close(resolve));
  });

  it('signs a portal challenge locally with the helper script', async () => {
    const c = await call('POST', '/v1/wallet-proof/challenge', { body: { address: charityWallet.classicAddress, ein: EIN } });
    const signed = signFromInput(JSON.stringify(c.body.challenge), charityWallet.seed);
    assert.equal(signed.address, charityWallet.classicAddress);
    const r = await call('POST', '/v1/charity/session', { body: { challenge: c.body.challenge, publicKey: signed.publicKey, signature: signed.signature } });
    assert.equal(r.status, 201);
    assert.throws(() => signFromInput(JSON.stringify(c.body.challenge), ''), /WALLET_SEED/);
    assert.throws(() => signFromInput(JSON.stringify(c.body.challenge), otherWallet.seed), /does not derive/);
  });
});
