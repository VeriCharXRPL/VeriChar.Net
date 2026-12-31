import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { createApiClient, type FetchLike, type SecurityStatus } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';
import { assertCompanionRoute, type CompanionRole } from '../src/security/scopeGuard.ts';
import { createAppLock, renderLockGate, type UnlockOptions } from '../src/auth/appLock.ts';
import { profileFromSecurity, resolveAccountRole, workspaceRouteFor } from '../src/state/identity.ts';
import { emptyNeedForm, filterNeeds, formFromNeed, needPreview, validateNeedForm, vendorChoices, type CharityNeed } from '../src/state/charityNeeds.ts';
import {
  availableYears, buildEarningsReport, csvCell, EARNINGS_DISCLAIMER, EARNINGS_USD_NOTE, earningsCsv, earningsSummary,
  loadAllCompletedOrders, loadVendorEarningsYear, parseVendorEarningsPage, recordsFromCompletedOrders, VENDOR_EARNINGS_PATH, vendorEarningsRequest,
  type CompletedOrder,
} from '../src/shared/earningsExport.ts';
import { GOOD_ENV, TOKEN, UUID_A } from './helpers.ts';

import { nextStep } from '../src/auth/signInSteps.ts';

import { entryTheme } from '../src/ui/theme.ts';

const root = fileURLToPath(new URL('..', import.meta.url).href);
const src = (p: string) => readFileSync(root + 'src/' + p, 'utf8');
const require = createRequire(import.meta.url);
const ADDR = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
const PORTAL = 'vcs_' + 'fedcba9876543210'.repeat(4);

type Call = { url: string; init: Parameters<FetchLike>[1] };
function make(role: CompanionRole, account: string | null = TOKEN, reply: unknown = { network: 'testnet' }, status = 200) {
  const calls: Call[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    calls.push({ url, init });
    return { status, text: async () => JSON.stringify(reply) };
  };
  const client = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV), fetchImpl, charityAccountFallback: true,
    getAccountToken: () => account, getPortalToken: () => null, getRole: () => role,
  });
  return { client, calls };
}

test('direct sign-in: both roles open their workspace without a second sign-in gate', () => {
  assert.equal(workspaceRouteFor('charity'), 'charity-queue');
  assert.equal(workspaceRouteFor('vendor'), 'vendor-orders');
  assert.equal(existsSync(root + 'src/screens/charity/CharitySignIn.tsx'), false);
  const app = src('App.tsx');
  assert.match(app, /charityAccountFallback: true/);
  assert.match(app, /status\.session\.passcodeOk !== true \|\| status\.session\.secondFactorOk !== true/);
  assert.doesNotMatch(app, /charity-signin/);
  assert.doesNotMatch(src('ui/Sidebar.tsx'), /Connect charity in Xaman|Manage charity Xaman/);
});

test('direct sign-in: only the server-linked address is used, and it never carries across accounts', () => {
  const sec = (id: string, address: string | null) => ({
    account: { id, role: 'vendor', address, walletLinked: !!address, signInContact: null },
    passcode: { set: true, lockedUntil: null }, secondFactor: { enabled: true },
  }) as unknown as SecurityStatus;
  const prev = { role: 'vendor' as const, contact: 'old@example.org', accountId: 'a', signingAddress: ADDR };
  assert.equal(profileFromSecurity(sec('a', null), prev).signingAddress, null);
  const other = profileFromSecurity(sec('b', null), prev);
  assert.equal(other.signingAddress, null);
  assert.equal(other.contact, null);
  assert.equal(profileFromSecurity(sec('a', ADDR), prev).signingAddress, ADDR);
  const vendor = src('screens/vendor/VendorOrders.tsx');
  assert.doesNotMatch(vendor, /loadItem\('vc\.vendorAddress'\)|Paste the public/);
  assert.match(src('App.tsx'), /const signingAddress = signedIn && serverIdentity \? linkedAddress\(serverIdentity\) : null/);
});

test('navigation: screens with the sidebar have no duplicate bottom Settings button', () => {
  for (const f of ['screens/AccountSignIn.tsx', 'screens/charity/CharityQueue.tsx', 'screens/vendor/VendorOrders.tsx', 'screens/charity/CharityNeeds.tsx', 'screens/vendor/VendorEarnings.tsx']) {
    const s = src(f);
    assert.doesNotMatch(s, /label="Settings"/, f);
    for (const m of s.matchAll(/<Workspace\b[^>]*>/g)) assert.match(m[0], /onMenu=/, f + ': ' + m[0]);
  }
  assert.match(src('ui/Sidebar.tsx'), /Account & security/);
});

test('charity auth: full account session is sent in X-VeriChar-Account-Session; missing sessions and server refusals fail closed', async () => {
  const c = make('charity');
  await c.client.listCharityDeliveries();
  await c.client.getCharityProfile();
  await c.client.getCharityPortalConfig();
  await c.client.decideDelivery(UUID_A, { decision: 'dispute', reason: 'damaged' });
  await c.client.finishCharitySignature(UUID_A, 'f'.repeat(64));
  for (const call of c.calls) {
    assert.equal(call.init.headers['x-verichar-account-session'], TOKEN);
    assert.equal(call.init.headers.authorization, undefined);
  }
  for (const token of [null, 'vcas_bad', PORTAL]) {
    const none = make('charity', token);
    await assert.rejects(() => none.client.listCharityNeeds(), { status: 401 });
    assert.equal(none.calls.length, 0);
  }
  const refused = make('charity', TOKEN, { error: 'charity_not_linked' }, 403);
  await assert.rejects(() => refused.client.listCharityNeeds(), { status: 403, code: 'charity_not_linked' });
  assert.equal(refused.calls.length, 1);

  let sent: Record<string, string> = {};
  const legacy = createApiClient({
    config: loadRuntimeConfig(GOOD_ENV), charityAccountFallback: true,
    fetchImpl: async (_u, init) => { sent = init.headers; return { status: 200, text: async () => '{"network":"testnet"}' }; },
    getAccountToken: () => TOKEN, getPortalToken: () => PORTAL, getRole: () => 'charity',
  });
  await legacy.listCharityNeeds();
  assert.equal(sent.authorization, undefined);
  assert.equal(sent['x-verichar-account-session'], TOKEN);
});

function lockFixture() {
  let session: string | null = TOKEN;
  let time = 1000;
  let result: { success: boolean; error?: string } = { success: true };
  let verifyError: unknown = null;
  const options: UnlockOptions[] = [];
  const counts = { verify: 0, expired: 0, signOut: 0 };
  const lock = createAppLock({
    authenticate: async (o) => { options.push(o); return result; },
    currentSession: () => session,
    verifySession: async () => { counts.verify += 1; if (verifyError) throw verifyError; },
    onExpired: () => { counts.expired += 1; session = null; lock.cleared(); },
    onSignOut: async () => { counts.signOut += 1; session = null; lock.cleared(); },
    now: () => time,
  });
  return {
    lock, options, counts,
    setResult: (r: typeof result) => { result = r; },
    setSession: (s: string | null) => { session = s; },
    setVerifyError: (e: unknown) => { verifyError = e; },
    advance: (ms: number) => { time += ms; },
  };
}

test('app lock: restored sessions start locked; cancellation and failure stay locked; device passcode is allowed', async () => {
  const f = lockFixture();
  assert.equal(f.lock.isBlocked(), true);
  f.lock.restored();
  assert.equal(f.lock.getState().phase, 'locked');
  f.setResult({ success: false, error: 'user_cancel' });
  assert.equal(await f.lock.unlock(), false);
  assert.equal(f.lock.isBlocked(), true);
  f.setResult({ success: false, error: 'not_available' });
  assert.equal(await f.lock.unlock(), false);
  assert.equal(f.counts.verify, 0);
  f.setResult({ success: true });
  assert.equal(await f.lock.unlock(), true);
  assert.equal(f.lock.getState().phase, 'unlocked');
  assert.equal(f.counts.verify, 1);
  for (const o of f.options) assert.equal(o.disableDeviceFallback, false);

  const empty = lockFixture();
  empty.setSession(null);
  empty.lock.restored();
  assert.equal(empty.lock.getState().phase, 'signedOut');
});

test('app lock: background locks immediately, inactive does not, and the first background time is kept', async () => {
  const f = lockFixture();
  f.lock.restored();
  await f.lock.unlock();
  f.lock.appState('inactive');
  assert.equal(f.lock.getState().phase, 'unlocked');
  f.lock.appState('active');
  f.lock.appState('background');
  assert.equal(f.lock.isBlocked(), true);
  assert.equal(await f.lock.unlock(), false);
  f.advance(30_000);
  f.lock.appState('background');
  f.lock.appState('inactive');
  f.advance(31_000);
  assert.equal(f.lock.appState('active'), 61_000);
  assert.equal(f.lock.isBlocked(), true);
});

test('app lock: expired or unverifiable sessions never unlock; sign-out is always available', async () => {
  const f = lockFixture();
  f.lock.restored();
  f.setVerifyError(new Error('offline'));
  assert.equal(await f.lock.unlock(), false);
  assert.equal(f.lock.isBlocked(), true);
  f.setVerifyError(Object.assign(new Error('expired'), { status: 401 }));
  assert.equal(await f.lock.unlock(), false);
  assert.equal(f.counts.expired, 1);
  assert.equal(f.lock.getState().phase, 'signedOut');

  const g = lockFixture();
  g.lock.restored();
  g.setSession(null);
  assert.equal(await g.lock.unlock(), false);
  assert.equal(g.counts.expired, 1);
  assert.equal(g.options.length, 0);

  const h = lockFixture();
  h.lock.restored();
  await h.lock.signOut();
  assert.equal(h.counts.signOut, 1);
  assert.equal(h.lock.getState().phase, 'signedOut');
});

test('app lock: overlapping prompts are combined and a late result after sign-out cannot unlock', async () => {
  let session: string | null = TOKEN;
  let resolve!: (r: { success: boolean }) => void;
  let prompts = 0;
  const lock = createAppLock({
    authenticate: () => { prompts += 1; return new Promise((r) => { resolve = r; }); },
    currentSession: () => session,
    verifySession: async () => undefined,
    onExpired: () => undefined,
    onSignOut: async () => { session = null; lock.cleared(); },
  });
  lock.restored();
  const a = lock.unlock();
  const b = lock.unlock();
  assert.equal(prompts, 1);
  await lock.signOut();
  resolve({ success: true });
  assert.equal(await a, false);
  assert.equal(await b, false);
  assert.equal(lock.getState().phase, 'signedOut');

  session = TOKEN;
  lock.restored();
  const c = lock.unlock();
  lock.appState('background'); // Android device-passcode screen
  resolve({ success: true });
  assert.equal(await c, false);
  assert.equal(lock.isBlocked(), true);
  lock.appState('active');
  assert.equal(lock.getState().phase, 'unlocked');
});

test('app lock: UI, notifications and signing returns respect the lock without changing stored sessions', () => {
  const app = src('App.tsx');
  assert.match(app, /LocalAuthentication\.authenticateAsync/);
  assert.match(app, /if \(!pendingTap \|\| !boot\?\.ok \|\| locked \|\| appLock\.isBlocked\(\)\) return;/);
  assert.match(app, /open=\{menuOpen && !locked\}/);
  assert.match(app, /<SignerProvider[\s\S]*<LockScreen[\s\S]*<\/SignerProvider>/);
  assert.match(src('screens/LockScreen.tsx'), /Sign out and sign in again/);
  assert.match(src('screens/LockScreen.tsx'), /usePrivateScreen\('app-lock'\)/);
  for (const f of ['sheets/XamanSheet.tsx', 'sheets/StepUpSheet.tsx']) assert.match(src(f), /visible=\{p\.visible && !locked\}/);
  assert.match(src('flows/signer.tsx'), /useXamanReturn\([^\n]*locked\)/);
  assert.doesNotMatch(src('auth/appLock.ts'), /sessionStore|saveItem|setStepUp|verifyPasscode/);
  assert.doesNotMatch(src('veripro/VeriProApp.tsx'), /createAppLock/);
});

const form = () => ({
  ...emptyNeedForm(), item: 'Blankets', quantity: '4', amountUsd: '120', unitPriceXrp: '2.5',
  vendorName: 'Supply Co', vendorAddress: ADDR, description: 'Warm blankets for winter.',
});
function need(over: Partial<CharityNeed> = {}): CharityNeed {
  const v = validateNeedForm(form());
  assert.ok(v.ok);
  const b = v.body;
  return {
    id: UUID_A, status: 'open', item: b.item, quantity: b.quantity, unitPriceXrp: b.unitPriceXrp, totalXrp: '10',
    amountUsd: b.amountUsd, currency: 'XRP', vendor: { name: b.vendorName, address: b.vendorAddress },
    description: b.description, listingExpiresAt: b.listingExpiresAt, cancelAfterDays: b.cancelAfterDays, shippingTier: b.shippingTier,
    ...over,
  };
}

test('charity needs: form builds a full payload accepted by the backend and rejects invalid input', () => {
  const backend = require('../../backend/src/charityPortal.js');
  const v = validateNeedForm(form());
  assert.ok(v.ok);
  assert.equal(v.body.amountUsd, '120.00');
  assert.equal(v.body.unitPriceXrp, '2.5');
  assert.equal(v.body.currency, 'XRP');
  assert.doesNotThrow(() => backend.validateNeedInput(v.body));
  for (const bad of [{ item: '' }, { quantity: '0' }, { quantity: '1.5' }, { amountUsd: '' }, { unitPriceXrp: '' }, { vendorAddress: 'bad' }, { cancelAfterDays: '0' }]) {
    assert.equal(validateNeedForm({ ...form(), ...bad }).ok, false, JSON.stringify(bad));
  }
  const n = need();
  const edited = validateNeedForm({ ...formFromNeed(n), quantity: '5' }, Date.now(), n);
  assert.ok(edited.ok);
  assert.equal(edited.body.quantity, 5);
  assert.equal(edited.body.amountUsd, '120.00');
  assert.equal(edited.body.listingExpiresAt, n.listingExpiresAt);
  assert.equal('shippingTier' in edited.body, false);
  assert.doesNotThrow(() => backend.validateNeedInput(edited.body));
  assert.deepEqual(needPreview(form()), { amountUsd: '120', totalXrp: '10', currency: 'XRP' });
  assert.deepEqual(filterNeeds([n, need({ id: 'd', status: 'draft' }), need({ id: 'w', status: 'withdrawn' })], 'closed').map((x) => x.id), ['w']);
  assert.deepEqual(vendorChoices([n, n]), [{ name: 'Supply Co', address: ADDR }]);
});

test('charity needs: list, create, draft, edit, publish and withdraw use the private charity routes', async () => {
  const c = make('charity');
  const v = validateNeedForm(form());
  assert.ok(v.ok);
  await c.client.listCharityNeeds();
  await c.client.createCharityNeed(v.body);
  await c.client.createCharityNeed(v.body, true);
  await c.client.updateCharityNeed(UUID_A, v.body);
  await c.client.publishCharityNeed(UUID_A);
  await c.client.withdrawCharityNeed(UUID_A);
  assert.deepEqual(c.calls.map((x) => x.init.method + ' ' + new URL(x.url).pathname), [
    'GET /v1/charity/needs', 'POST /v1/charity/needs', 'POST /v1/charity/needs',
    'POST /v1/charity/needs/' + UUID_A, 'POST /v1/charity/needs/' + UUID_A + '/publish', 'POST /v1/charity/needs/' + UUID_A + '/withdraw',
  ]);
  assert.equal(JSON.parse(c.calls[2]!.init.body!).draft, true);
  assert.deepEqual(JSON.parse(c.calls[3]!.init.body!), v.body);
  assert.throws(() => assertCompanionRoute('vendor', 'GET', '/v1/charity/needs'));
  assert.throws(() => assertCompanionRoute('charity', 'DELETE', '/v1/charity/needs/' + UUID_A));
  assert.match(src('screens/charity/CharityNeeds.tsx'), /<AmountText/);
  assert.match(src('screens/charity/CharityNeeds.tsx'), /<AmountReveal/);
  assert.match(src('ui/Sidebar.tsx'), /role === 'charity' \? \(\s*(?:<>\s*)?<Button label="Items needed"/);
});

function order(over: Partial<CompletedOrder> = {}): CompletedOrder {
  return {
    id: 'o1', needId: 'n1', status: 'released', item: 'Blankets', quantity: 2, charityName: 'Helping Hands',
    invoiceUsd: '10.10', amountDrops: '2500000', totalXrp: '2.5', currency: 'XRP',
    closedAt: '2026-12-31T23:30:00-02:00', closeTxHash: 'AB'.repeat(32), ...over,
  };
}

test('vendor earnings: only released payments count; invoice dollars are counted once and never converted', () => {
  const records = recordsFromCompletedOrders([
    order({ closedAt: '2026-03-01T00:00:00Z' }),
    order({ closedAt: '2026-03-01T00:00:00Z' }),
    order({ id: 'o2', closedAt: '2026-03-02T00:00:00Z' }),
    order({ id: 'o3', needId: 'n3', invoiceUsd: '0.20', closedAt: '2026-04-01T00:00:00Z' }),
    order({ id: 'o4', needId: 'n4', invoiceUsd: null, closedAt: '2026-05-01T00:00:00Z' }),
    order({ id: 'o5', needId: 'n5', status: 'funded' }),
    order({ id: 'o6', needId: 'n6', status: 'refunded' }),
    order({ id: 'o7', needId: 'n7', closedAt: null }),
  ]);
  const all = buildEarningsReport(records);
  assert.deepEqual(all.rows.map((r) => r.id), ['o1', 'o2', 'o3', 'o4', 'o7']);
  assert.equal(all.totalUsdCents, 1010 + 20 + 1010);
  assert.equal(all.missingUsdCount, 1);
  assert.equal(all.undatedCount, 1);
  assert.equal(all.rows[1]!.countedUsdCents, null);
  const boundary = recordsFromCompletedOrders([order()]);
  assert.deepEqual(availableYears(boundary), [2027]);
  assert.equal(buildEarningsReport(boundary, { year: 2026 }).completedCount, 0);
  assert.equal(buildEarningsReport(boundary, { year: 2027 }).completedCount, 1);
});

test('vendor earnings: CSV uses CRLF, quotes special characters, neutralizes formulas and excludes private fields', () => {
  const records = recordsFromCompletedOrders([
    order({ item: 'Coats, "large"\nsize', charityName: '=HYPERLINK("x")', ...({ gps: 'SECRET-GPS', email: 'private@example.org' } as object) }),
  ]);
  const report = buildEarningsReport(records);
  const csv = earningsCsv(report);
  assert.ok(csv.endsWith('\r\n'));
  assert.ok(csv.includes('"Coats, ""large""\nsize"'));
  assert.ok(csv.includes('"\'=HYPERLINK(""x"")"'));
  assert.doesNotMatch(csv, /SECRET-GPS|private@example.org/);
  for (const v of ['=1+1', '+1', '-1', '@SUM(A1)', '  =1', '\tplain', '\rplain', '\nplain']) {
    assert.ok(csvCell(v).replace(/^"/, '').startsWith("'"), JSON.stringify(v));
  }
  assert.equal(csvCell('plain'), 'plain');
  assert.equal(csvCell(null), '');
  assert.ok(csv.includes(csvCell(EARNINGS_DISCLAIMER)));
  assert.ok(earningsSummary(report).includes(EARNINGS_DISCLAIMER));
  assert.equal(EARNINGS_DISCLAIMER, 'Testnet bookkeeping export for your records. These are payments for goods and services, not charitable donations, and this is not a Form 1099-K. VeriChar fee: 0%. Network fees are separate.');
  assert.equal(EARNINGS_USD_NOTE, 'USD amounts are the invoice totals entered for each need and are counted once per need.');
  const backend = require('../../backend/src/earningsExport.js');
  assert.equal(backend.BOOKKEEPING_NOTE, EARNINGS_DISCLAIMER);
  assert.equal(backend.USD_NOTE, EARNINGS_USD_NOTE);
  assert.ok(csv.includes(csvCell(EARNINGS_USD_NOTE)));
  assert.ok(earningsSummary(report).includes(EARNINGS_USD_NOTE));
});

test('VeriPro earnings exports use the per-job USD note', () => {
  const records = recordsFromCompletedOrders([order({ closedAt: '2026-03-01T00:00:00Z' })]);
  const report = buildEarningsReport(records, { year: 2026, product: 'VeriPro' });
  const jobNote = 'USD amounts are the amounts entered for each job and are counted once per job.';
  for (const output of [earningsCsv(report), earningsSummary(report)]) {
    assert.ok(output.includes(jobNote));
    assert.equal(output.includes(EARNINGS_USD_NOTE), false);
  }
  const vendor = buildEarningsReport(records, { year: 2026, product: 'VeriChar' });
  for (const output of [earningsCsv(vendor), earningsSummary(vendor)]) {
    assert.ok(output.includes(EARNINGS_USD_NOTE));
    assert.equal(output.includes(jobNote), false);
  }
});

test('vendor earnings: adapter calls the authenticated paginated endpoint and refuses partial or invalid data', async () => {
  const backend = require('../../backend/src/earningsExport.js');
  const id = (n: number) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
  const record = (n: number, cents: number | null, closedAt = '2027-01-02T00:00:00.000Z') => backend.earningsRecord(
    { id: id(n), needId: id(n + 100), status: 'released', amountDrops: '2500000', amountUsdCents: null, closedAt, closeTxHash: 'AB'.repeat(32) },
    { id: id(n + 100), item: 'Blankets', quantity: 2, charityName: 'Helping Hands', amountUsdCents: cents, unitPriceDrops: '1250000', totalDrops: '2500000' },
  );
  const records = [record(1, 1010), record(2, 20), record(3, null)];
  const response = (cursor: string | null = null, list = records, year = 2027) => {
    const params = new URLSearchParams({ taxYear: String(year), limit: '2', timeZone: 'UTC' });
    if (cursor) params.set('cursor', cursor);
    const q = backend.parseEarningsQuery(params);
    return backend.earningsResponse(backend.buildEarningsPage(list, q), { year: q.year, vendorAddress: ADDR });
  };
  const firstRaw = response();
  assert.equal(firstRaw.hasMore, true);
  assert.equal(firstRaw.orders[0].amountUsdCents, null);

  assert.equal(VENDOR_EARNINGS_PATH, '/v1/vendor/earnings');
  const c = make('vendor', TOKEN, { ...firstRaw, summary: { raw: 'ignored' } });
  const page = await c.client.vendorCompletedOrders({ year: 2027, cursor: 'next', limit: 50 });
  const u = new URL(c.calls[0]!.url);
  assert.equal(u.pathname, '/v1/vendor/earnings');
  assert.equal(u.searchParams.get('taxYear'), '2027');
  assert.equal(u.searchParams.get('cursor'), 'next');
  assert.equal(u.searchParams.get('timeZone'), 'UTC');
  assert.equal(c.calls[0]!.init.headers['x-verichar-account-session'], TOKEN);
  assert.equal(c.calls[0]!.init.headers.authorization, undefined);
  assert.equal('summary' in page, false);
  assert.deepEqual(page.orders.map((o) => [o.id, o.invoiceUsd, o.totalXrp]), [[id(3), null, '2.5'], [id(2), '0.20', '2.5']]);
  assert.equal(page.filter.year, 2027);
  assert.deepEqual(page.totals, { count: 3, invoiceUsdCents: 1030, amountXrp: '7.5' });
  assert.throws(() => assertCompanionRoute('charity', 'GET', VENDOR_EARNINGS_PATH));
  assert.throws(() => assertCompanionRoute('vendor', 'POST', VENDOR_EARNINGS_PATH));
  assert.throws(() => vendorEarningsRequest({ limit: 0 }));
  for (const bad of [
    { ...firstRaw, network: 'mainnet' },
    { ...firstRaw, scope: 'veripro' },
    { ...firstRaw, timeZone: 'America/Chicago' },
    { ...firstRaw, taxYear: 2026 },
    { ...firstRaw, hasMore: false },
    { ...firstRaw, totals: { ...firstRaw.totals, vericharFeePercent: 1 } },
    { network: 'testnet', orders: [] },
  ]) assert.throws(() => parseVendorEarningsPage(bad));

  const requested: (number | null | undefined)[] = [];
  const yearly = await loadVendorEarningsYear(async (q) => {
    requested.push(q.year);
    return parseVendorEarningsPage(response(q.cursor ?? null));
  }, 2027);
  assert.equal(yearly.orders.length, 3);
  assert.deepEqual(requested, [2027, 2027]);
  const report = buildEarningsReport(recordsFromCompletedOrders(yearly.orders), { year: 2027 });
  assert.equal(report.totalUsdCents, 1030);
  assert.equal(report.missingUsdCount, 1);
  assert.equal(report.year, 2027);

  const empty = await loadVendorEarningsYear(async () => parseVendorEarningsPage(response(null, [])), 2027);
  assert.equal(empty.orders.length, 0);
  const noUsd = await loadVendorEarningsYear(async () => parseVendorEarningsPage(response(null, [record(3, null)])), 2027);
  assert.equal(noUsd.orders[0]!.invoiceUsd, null);
  await assert.rejects(() => loadVendorEarningsYear(async () => parseVendorEarningsPage(response(null, [], 2026)), 2027), /invalid_completed_orders/);
  await assert.rejects(() => loadVendorEarningsYear(async () => parseVendorEarningsPage({ ...firstRaw, orders: firstRaw.orders.slice(0, 1), nextCursor: null, hasMore: false }), 2027), /completed_orders_changed/);

  const first = parseVendorEarningsPage(firstRaw);
  const second = parseVendorEarningsPage({ ...response(firstRaw.nextCursor), orders: [firstRaw.orders[0], ...response(firstRaw.nextCursor).orders] });
  const all = await loadAllCompletedOrders(async (cursor) => cursor ? second : first);
  assert.equal(all.orders.length, 3);
  await assert.rejects(() => loadAllCompletedOrders(async () => first), /invalid_completed_orders_cursor/);
  await assert.rejects(() => loadAllCompletedOrders(async (cursor) => { if (cursor) throw new Error('offline'); return first; }), /offline/);

  const screen = src('screens/vendor/VendorEarnings.tsx');
  assert.match(screen, /Share\.share/);
  assert.match(screen, /loadVendorEarningsYear/);
  assert.doesNotMatch(screen, /All years/);
  assert.doesNotMatch(screen, /expo-file-system|analytics|veripro/i);
  assert.doesNotMatch(src('shared/earningsExport.ts'), /^import /m);
});


test('regression: cold-start restored full session stays locked after a cancelled biometric prompt', async () => {
  const ts = require('typescript');
  const vm = require('node:vm');
  const app = src('App.tsx');
  const signIn = src('screens/AccountSignIn.tsx');
  const between = (text: string, start: string, end: string) => {
    const a = text.indexOf(start);
    assert.ok(a >= 0, start);
    const b = text.indexOf(end, a);
    assert.ok(b > a, end);
    return text.slice(a, b + end.length);
  };
  const compile = (code: string, context: Record<string, unknown>) => {
    const js = ts.transpileModule(code, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
    return vm.runInNewContext(js, context);
  };

  // The real App keeps one SignerProvider and gates every underlying screen through the live lock.
  assert.match(app, /<SignerProvider[^>]*>[\s\S]*?\{boot\?\.ok \? renderLockGate\(appLock, route\.at, renderScreen\) : renderScreen\(\)\}[\s\S]*?<LockScreen[^>]*\/>[\s\S]*?<\/SignerProvider>/);
  assert.match(app, /case 'signin':\s*if \(locked \|\| appLock\.isBlocked\(\)\) \{ screen = null; break; \}\s*screen = \(\s*<AccountSignIn/);
  assert.equal((app.match(/<AccountSignIn\b/g) ?? []).length, 1);

  for (const role of ['charity', 'vendor'] as const) {
    const full = {
      account: { id: 'acct_1', role, address: ADDR },
      passcode: { set: true, lockedUntil: null },
      secondFactor: { enabled: true },
      session: { passcodeOk: true, secondFactorOk: true },
    };
    let biometricSuccess = false;
    let route = 'signin';
    const navigations: string[] = [];
    const mounted: string[] = [];
    let securityCalls = 0;
    const lock = createAppLock({
      authenticate: async () => biometricSuccess ? { success: true } : { success: false, error: 'user_cancel' },
      currentSession: () => TOKEN,
      verifySession: async () => {
        route = workspaceRouteFor(role);
        navigations.push(route);
      },
      onExpired: () => undefined,
      onSignOut: async () => undefined,
    });
    const setRoute = (r: { at: string }) => { route = r.at; navigations.push(r.at); };
    const lockedRef = { current: true };
    const context: Record<string, unknown> = {
      appLock: lock,
      sessions: { account: () => ({ token: TOKEN }) },
      resolveAccountRole, workspaceRoute: (r: CompanionRole) => ({ at: workspaceRouteFor(r) }),
      role, setRoute,
      setServerIdentity: () => undefined,
      coldRestore: { current: true },
      devicePush: { registerAfterSignIn: async () => undefined },
      lockedRef,
      api: { getSession: async () => { securityCalls += 1; return full; } },
      onAccount: () => undefined,
      onIdentity: () => undefined,
      nextStep,
      setCode: () => undefined,
      setChallengeId: () => undefined,
      setStage: () => undefined,
      reverifyAccount: { current: undefined },
      reverifying: { current: false },
    };
    const readyCode = between(app, 'onReady={(sec) => {', '\n            }}');
    const ready = compile('(' + readyCode.slice('onReady={'.length, -1) + ')', context) as (s: unknown) => void;
    context.onReady = ready;
    const advanceCode = between(signIn, 'const advance = async', '\n  };');
    const advance = compile(advanceCode + '\nadvance;', context) as () => Promise<void>;

    const render = () => {
      const content = renderLockGate(lock, route, () => {
        mounted.push(route === 'signin' ? 'AccountSignIn' : route);
        return route === 'signin' ? 'AccountSignIn' : route;
      });
      return lock.isBlocked() ? 'LockScreen' : content;
    };

    lock.restored();
    assert.equal(lock.getState().phase, 'locked');
    assert.equal(render(), 'LockScreen');
    assert.equal(await lock.unlock(), false);
    assert.equal(lock.getState().phase, 'locked');
    assert.equal(render(), 'LockScreen');
    assert.deepEqual(mounted, []);

    // Even a stale or hidden sign-in screen cannot advance or unlock the restored session.
    await advance();
    assert.equal(securityCalls, 0);
    lockedRef.current = false;
    await advance();
    assert.equal(securityCalls, 1);
    assert.equal(lock.signedIn(), false);
    assert.equal(lock.getState().phase, 'locked');
    assert.equal(route, 'signin');
    assert.deepEqual(navigations, []);
    assert.equal(render(), 'LockScreen');
    assert.deepEqual(mounted, []);

    biometricSuccess = true;
    assert.equal(await lock.unlock(), true);
    assert.equal(lock.getState().phase, 'unlocked');
    assert.equal(render(), role === 'charity' ? 'charity-queue' : 'vendor-orders');

    // Returning from the background locks again and covers the preserved workspace.
    lock.appState('background');
    mounted.length = 0;
    assert.equal(render(), 'LockScreen');
    assert.deepEqual(mounted, [role === 'charity' ? 'charity-queue' : 'vendor-orders']);
    lock.appState('active');
    assert.equal(lock.signedIn(), false);
    assert.equal(lock.getState().phase, 'locked');
  }

  // A fresh, unlocked sign-in still works.
  const fresh = createAppLock({
    authenticate: async () => ({ success: false }),
    currentSession: () => TOKEN,
    verifySession: async () => undefined,
    onExpired: () => undefined,
    onSignOut: async () => undefined,
  });
  assert.equal(fresh.signedIn(), false); // still starting
  let session: string | null = null;
  const signingIn = createAppLock({
    authenticate: async () => ({ success: false }),
    currentSession: () => session,
    verifySession: async () => undefined,
    onExpired: () => undefined,
    onSignOut: async () => undefined,
  });
  signingIn.restored();
  session = TOKEN;
  assert.equal(signingIn.signedIn(), true);
  assert.equal(signingIn.getState().phase, 'unlocked');
});

test('regression: background lock preserves authenticated workspaces behind an opaque, non-interactive cover', async () => {
  const ts = require('typescript');
  const vm = require('node:vm');
  const React = require('react');
  const app = src('App.tsx');
  const start = app.indexOf('          {/* Keep the same container while locked');
  const end = app.indexOf('        </SignerProvider>', start);
  assert.ok(start >= 0 && end > start);
  const jsx = app.slice(start, end);
  const js = ts.transpileModule('<>' + jsx + '</>', {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React },
  }).outputText;

  const flatten = (node: any): any[] => {
    if (node == null || typeof node !== 'object') return [];
    if (Array.isArray(node)) return node.flatMap(flatten);
    return [node, ...flatten(node.props?.children)];
  };

  for (const workspace of ['vendor-proof', 'charity-confirm', 'charity-queue', 'charity-needs', 'vendor-orders', 'vendor-earnings', 'settings']) {
    let route = 'signin';
    const lock = createAppLock({
      authenticate: async () => ({ success: true }),
      currentSession: () => TOKEN,
      verifySession: async () => undefined,
      onExpired: () => undefined,
      onSignOut: async () => undefined,
    });
    const render = () => {
      const locked = lock.isBlocked();
      const tree = vm.runInNewContext(js, {
        React, View: 'View', LockScreen: 'LockScreen',
        st: { root: { flex: 1 }, lockCover: { position: 'absolute', backgroundColor: '#08182e' } },
        boot: { ok: true }, fontsLoaded: true, locked, appLock: lock, lockState: lock.getState(),
        route: { at: route }, renderLockGate,
        renderScreen: () => React.createElement(route === 'signin' ? 'AccountSignIn' : workspace, { key: route }),
      });
      return flatten(tree);
    };
    const types = () => render().map((n) => n.type);

    // Starting and cold-restored locked states mount neither sign-in nor a workspace.
    assert.equal(lock.getState().phase, 'starting');
    assert.ok(!types().includes('AccountSignIn'));
    route = workspace;
    assert.ok(!types().includes(workspace));
    route = 'signin';
    lock.restored();
    assert.ok(!types().includes('AccountSignIn'));
    route = workspace;
    assert.ok(!types().includes(workspace));

    assert.equal(await lock.unlock(), true);
    const before = render();
    assert.ok(before.some((n) => n.type === workspace));
    assert.ok(!before.some((n) => n.type === 'LockScreen'));

    lock.appState('background'); // Android camera or document picker
    assert.equal(lock.getState().phase, 'locked');
    const during = render();
    assert.ok(during.some((n) => n.type === workspace));
    assert.ok(!during.some((n) => n.type === 'AccountSignIn'));
    assert.equal(during[1].type, 'View');
    assert.equal(during[1].props.pointerEvents, 'none');
    assert.equal(during[1].props.accessibilityElementsHidden, true);
    assert.equal(during[1].props.importantForAccessibility, 'no-hide-descendants');
    assert.ok(flatten(during[1]).some((n) => n.type === workspace));
    const cover = during.findIndex((n) => n.props?.style?.position === 'absolute');
    assert.ok(cover > during.findIndex((n) => n.type === workspace));
    assert.ok(flatten(during[cover]).some((n) => n.type === 'LockScreen'));

    // Even if the route changes to sign-in while locked, sign-in is not mounted.
    route = 'signin';
    assert.ok(!types().includes('AccountSignIn'));
    route = workspace;

    lock.appState('active');
    assert.equal(await lock.unlock(), true);
    const after = render();
    assert.equal(after[1].type, during[1].type);
    assert.equal(after[1].props.pointerEvents, 'auto');
    assert.ok(after.some((n) => n.type === workspace));
    assert.ok(!after.some((n) => n.type === 'LockScreen'));

    // Signing out forgets the permission to preserve a workspace.
    lock.cleared();
    lock.restored();
    assert.ok(!types().includes(workspace));
  }

  assert.match(app, /lockCover: \{ position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: entryTheme\.bg, opacity: 1,/);
  assert.match(entryTheme.bg, /^#[0-9a-f]{6}$/i);
  assert.match(src('screens/LockScreen.tsx'), /usePrivateScreen\('app-lock'\)/);
});
