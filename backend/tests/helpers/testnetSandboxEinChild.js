'use strict';

// Child process for testnetSandboxEin_test.js: runs the reviewer flow in-process on one network.
process.env.NETWORK = process.env.SANDBOX_CHILD_NETWORK;
if (process.env.NETWORK === 'mainnet') process.env.MAINNET_ENABLED = 'true';

const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { NETWORK } = require('../../src/config');
const { createApiServer } = require('../../src/api');
const { createMemoryNonceStore } = require('../../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../../src/charityPortalStore');
const { createMemoryReviewStore } = require('../../src/reviewStore');
const { createRegistryService } = require('../../src/reviewerApi');
const { signOwnershipChallenge } = require('../../src/walletProof');
const { registriesFromLookups } = require('../../src/publicRegistryCheck');
const { createFakeApplicationStore } = require('./fakeApplicationStore');
const { MANUAL_KEYS } = require('../../src/reviewerChecklist');

const REVIEWER = 'reviewer-test-token-0123456789abcdef-xyz';
const hash = (t) => createHash('sha256').update(t).digest('hex');
const DAY = 86400 * 1000;

(async () => {
  const apps = createFakeApplicationStore();
  const reviewStore = createMemoryReviewStore({
    listVerifiedCharities: async () => [...apps.rows.values()].filter((a) => a.kind === 'charity' && a.status === 'verified'),
  });
  // Registry with no datasets loaded at all.
  const registryService = createRegistryService({
    pool: {},
    sync: async () => ({ results: [] }),
    getStatus: async () => ({ datasets: [], allLoaded: false, allFresh: false, syncRunning: false }),
    lookup: { async forEin() { return { registries: registriesFromLookups({}), eoBmfRecord: null }; } },
  });
  const resolveCharity = async (id) => {
    const a = await apps.getForReview(id);
    if (!a) return null;
    const s = await reviewStore.getReviewState(id);
    return { ...a, flagged_at: s?.flaggedAt || null };
  };
  const server = createApiServer({
    tokenRecords: [{ keyHash: hash(REVIEWER), tenantId: 'reviewer-1', scopes: ['applications:review'] }],
    corsOrigins: [],
    applicationStore: apps,
    applicationDataKey: Buffer.alloc(32, 9).toString('hex'),
    verifyApplication: async () => true,
    walletProofNonces: createMemoryNonceStore(),
    reviewStore,
    resolveCharity,
    charityPortalStore: createMemoryCharityPortalStore({ resolveCharity }),
    registryService,
    rateLimiter: null,
    railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = 'http://127.0.0.1:' + server.address().port;
  async function call(method, p, { body, token } = {}) {
    const res = await fetch(baseUrl + p, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: await res.json() };
  }
  const rv = (method, p, body) => call(method, p, { body, token: REVIEWER });

  async function flow(ein) {
    const wallet = xrpl.Wallet.generate();
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'VeriChar Testnet Demo Charity', contactName: 'Demo Officer',
        contactEmail: 'demo@example.org', website: 'https://verichar.net', taxId: ein, xrplAccount: wallet.classicAddress,
        publicListing: true, publicSummary: 'Testnet demo charity.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    if (created.status !== 201) throw new Error('application create failed ' + created.status + ' ' + JSON.stringify(created.body));
    const id = created.body.application.id;
    const ap = (s) => '/v1/reviewer/applications/' + id + '/' + s;
    await rv('POST', ap('status'), { status: 'in_review' });
    const screen = await rv('POST', ap('screen'), {});
    const ch = await call('POST', '/v1/wallet-proof/challenge', { body: { address: wallet.classicAddress, ein } });
    const session = await call('POST', '/v1/charity/session', { body: { challenge: ch.body.challenge, ...signOwnershipChallenge(ch.body.challenge, wallet) } });
    if (session.status !== 201) throw new Error('wallet session failed ' + session.status);
    const read = await call('GET', '/v1/charity/session', { token: session.body.session.token });
    const review = await rv('GET', ap('review'));
    const registryStatuses = review.body.checklist.items.filter((i) => i.kind === 'registry').map((i) => i.status);
    // Verify before manual checks: must be blocked.
    const verifyBeforeManual = await rv('POST', ap('status'), { status: 'verified' });
    for (const k of MANUAL_KEYS) {
      const r = await rv('POST', ap('checks'), { item: k, result: k === 'state_ag_registration' ? 'exempt' : 'pass', evidenceUrl: 'https://www.example.gov/record', note: 'demo' });
      if (r.status !== 201) throw new Error('manual check failed ' + k + ' ' + r.status);
    }
    const verify = await rv('POST', ap('status'), { status: 'verified', note: 'done' });
    return {
      screen: { status: screen.status, sandbox: screen.body.screening?.details?.sandbox ?? screen.body.screening?.sandbox, sandboxNote: screen.body.screening?.details?.sandboxNote ?? screen.body.screening?.sandboxNote },
      registryStatuses,
      verifyBeforeManual: { status: verifyBeforeManual.status, error: verifyBeforeManual.body.error, missing: verifyBeforeManual.body.missing },
      verify: { status: verify.status, error: verify.body.error, missing: verify.body.missing },
      sessionRegistryStatus: read.body.registryCheck?.status ?? null,
    };
  }

  const out = { network: NETWORK, sandbox: await flow('99-0000001'), other: await flow('99-0000002') };
  await new Promise((resolve) => server.close(resolve));
  process.stdout.write('RESULT ' + JSON.stringify(out) + '\n');
  process.exit(0);
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
