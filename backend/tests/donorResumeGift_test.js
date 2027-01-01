'use strict';

/**
 * Runtime regression test: a donor returns to a prepared gift from a new browser session.
 * The same test runs against main and against the earlier PR head.
 */

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, createHash } = require('node:crypto');
const xrpl = require('xrpl');

const { createApiServer } = require('../src/api');
const createCheckoutQuoteService = fs.existsSync(path.join(__dirname, '../src/checkoutQuote.js')) ? require('../src/checkoutQuote').createCheckoutQuoteService : () => undefined;
const { validateNeedInput } = require('../src/charityPortal');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createApplicationStore } = require('../src/applicationStore');
const { encryptPrivateData } = require('../src/applicationData');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createNoLlsReconciler } = require('../src/noLlsReconcile');
const { readNeedMemo } = require('../src/needMemo');
const { generateHybridPartyKeyPair, createVerifiedReleaseKit } = require('../src/releaseKit');
const { keyStatement, signStatement } = require('../src/partyKeys');
const { RULES } = require('../src/oracleRules');
const Vault = require('../src/keyVault');
const sec = require('../src/accountSecurity');

const ROOT = path.resolve(__dirname, '..', '..');
const DATA_KEY = Buffer.from('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'hex');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

const ORACLE_A = { account: 'rsNvoAZ9MquZSRhu4cEY9wTv1VqHXpVPPt', oracle_document_id: 1 };
const ORACLE_B = { account: 'rP24Lp7bcUHvEW7T7c8xkxtQKKd9fZyra7', oracle_document_id: 42 };
const TESTNET_RLUSD = 'rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV';

function makeFakeLedger(getClock) {
  const escrows = new Map();
  const txs = new Map();
  let seq = 100;
  return {
    escrows,
    txs,
    addEscrow(tx, owner, overrideAmount = null) {
      seq += 1;
      const hash = sha256('tx-' + seq + '-' + tx.Condition).toUpperCase();
      const amount = overrideAmount !== null ? String(overrideAmount) : String(tx.Amount);
      const facts = {
        owner,
        sequence: seq,
        destination: tx.Destination,
        destinationTag: tx.DestinationTag ?? null,
        amount,
        condition: tx.Condition,
        cancelAfter: tx.CancelAfter,
        finishAfter: null,
        createTxHash: hash,
        createLedgerIndex: 5000010,
        createdAt: new Date(getClock()).toISOString(),
        needMemo: tx.Memos ? readNeedMemo(tx.Memos) : null,
      };
      escrows.set(owner + ':' + seq, facts);
      txs.set(hash, { status: 'ok', owner, sequence: seq, hash, amount, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null, condition: tx.Condition });
      return { hash, owner, sequence: seq, facts };
    },
    async validatedLedgerIndex() { return 5000000; },
    async readEscrow({ owner, sequence }) { return escrows.get(owner + ':' + sequence) || null; },
    async listEscrowsTo(dest) { return [...escrows.values()].filter((e) => e.destination === dest); },
    async inspectEscrowCreateTx(hash) { return txs.get(String(hash).toUpperCase()) || { status: 'not_found' }; },
    async readEscrowCreateTx(hash) { const t = txs.get(String(hash).toUpperCase()); return t && t.status === 'ok' ? t : null; },
    async readRecipientCredential() { return { exists: true, accepted: true, expiration: 999999999, closeTime: 850000000 }; },
    async readAccountInfo() { return { sequence: 100, balanceDrops: '5000000000' }; },
    async checkDonorReserve() { return { sufficient: true }; },
  };
}

function makeFakeXaman() {
  const payloads = new Map();
  let n = 0;
  return {
    payloads,
    async createPayload(body) {
      n += 1;
      const uuid = `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
      payloads.set(uuid, { body, signed: false, txid: null, account: null });
      return { uuid, signUrl: 'https://xumm.app/sign/' + uuid, qrUrl: 'https://xumm.app/sign/' + uuid + '_q.png', websocketUrl: 'wss://xumm.app/sign/' + uuid };
    },
    markSigned(uuid, { txid, account }) {
      const p = payloads.get(uuid);
      if (p) { p.signed = true; p.txid = txid; p.account = account; }
    },
    async getPayload(uuid) {
      const p = payloads.get(uuid);
      if (!p) return { meta: { exists: false } };
      return {
        meta: { uuid, exists: true, resolved: p.signed, signed: p.signed, expired: false, cancelled: false },
        payload: { tx_type: 'EscrowCreate', request_json: p.body.txjson },
        response: p.signed ? { txid: p.txid, account: p.account, dispatched_result: 'tesSUCCESS' } : {},
      };
    },
  };
}

describe('donor returns to a prepared gift in a new browser session', () => {
  it('restores the same gift for its owner and finishes it without a second reservation', async () => {
    let clockMs = Date.parse('2027-01-01T12:00:00Z');
    const now = () => clockMs;
    const charityWallet = xrpl.Wallet.generate();
    const vendorWallet = xrpl.Wallet.generate();
    const donorWallet = xrpl.Wallet.generate();
    const entWallet = xrpl.Wallet.generate();
    const appId = randomUUID();

    const apps = createApplicationStore();
    const enc = encryptPrivateData({ xrplAccount: charityWallet.classicAddress, organizationName: 'Shelter Aid' }, DATA_KEY, { id: appId, kind: 'charity' });
    const charityApp = {
      id: appId, kind: 'charity', status: 'verified', public_listing: true, public_name: 'Shelter Aid',
      xrpl_account: charityWallet.classicAddress, walletAddress: charityWallet.classicAddress,
      private_data: enc.data, private_nonce: enc.nonce, private_auth_tag: enc.authTag,
    };
    const portalStore = createMemoryCharityPortalStore({
      now,
      resolveCharity: async (id) => id === appId ? charityApp : null,
    });
    const deliveryStore = createMemoryDeliveryStore({ now });
    const donorStore = createMemoryDonorStore({ now, portalStore, deliveryStore });
    const accountStore = createMemoryAccountSecurityStore({ now });
    const ledger = makeFakeLedger(now);
    const xaman = makeFakeXaman();
    const emails = [];
    const quoteSvc = createCheckoutQuoteService({
      signingSecret: DATA_KEY.toString('hex'),
      now,
      rateProvider: async () => ({ rateUsdPerXrp: '2.00', source: 'xrpl_oracle' }),
    });

    const server = createApiServer({
      verifyContactStartChallenge: async () => true,
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore: apps,
      applicationDataKey: DATA_KEY.toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: portalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: async (id) => id === appId ? charityApp : null,
      xamanClient: xaman,
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      verifyEmailChallenge: async () => true,
      portalUrl: 'https://verichar.net/charity',
      now,
      codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore,
      deliveryLedger: ledger,
      donorStore,
      accountSecurityStore: accountStore,
      screeningGate: { async check() { return { ok: true }; } },
      accountSecurityEnforced: false,
      checkoutQuote: quoteSvc,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;


    const call = async (method, p, { body, token, headers = {} } = {}) => {
      const res = await fetch(base + p, {
        method,
        headers: {
          origin: 'https://verichar.net',
          'x-verichar-csrf': '1',
          ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
          ...(token ? { authorization: 'Bearer ' + token, 'x-verichar-account-session': token } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      let json = null; try { json = await res.json(); } catch {}
      return { status: res.status, body: json, cookies: res.headers.getSetCookie() };
    };

    const pages = [];
    try {
      const { fullSession } = require('./helpers/accountSession');
      const donorSession = await fullSession(base, 'donor', donorWallet, now);
      const otherWallet = xrpl.Wallet.generate();
      const otherSession = await fullSession(base, 'donor', otherWallet, now);
      const vKey = await generateHybridPartyKeyPair();
      const cKey = await generateHybridPartyKeyPair();

      async function makeNeed(label, usd = false) {
        const fields = validateNeedInput({
          item: label, quantity: 1, ...(usd ? { amountUsd: '20.22' } : { unitPriceXrp: '10.11' }),
          currency: 'XRP', description: 'Prepared gift',
          listingExpiresAt: new Date(clockMs + 30 * 86400 * 1000).toISOString(), cancelAfterDays: 30,
          vendorName: 'Pro Supply', vendorAddress: vendorWallet.classicAddress,
        }, { nowMs: clockMs, charityAddress: charityWallet.classicAddress });
        const need = await portalStore.createNeed({ id: randomUUID(), applicationId: appId, ...fields }, { account: charityWallet.classicAddress, method: 'wallet' }, { nowMs: clockMs });
        for (const [role, pair, wallet] of [['vendor', vKey, vendorWallet], ['charity', cKey, charityWallet]]) {
          const stmt = keyStatement({ needId: need.id, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
          const k = await call('POST', '/v1/custody/needs/' + need.id + '/release-keys', {
            body: { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey, ...signStatement(stmt, wallet) },
          });
          assert.equal(k.status, 201, JSON.stringify(k.body));
        }
        return need;
      }

      async function giftBody(need, wallet, token, method = 'manual') {
        const listed = (await call('GET', '/v1/donor/needs')).body.needs.find((n) => n.id === need.id);
        let quote = null;
        if (need.amountUsdCents != null && quoteSvc) {
          const q = await call('POST', '/v1/donor/needs/' + need.id + '/quote', { token, body: {} });
          assert.equal(q.status, 200, JSON.stringify(q.body));
          quote = q.body.quote;
        }
        const kit = await createVerifiedReleaseKit({
          need: { id: need.id, vendorAddress: vendorWallet.classicAddress, destinationTag: need.destinationTag, totalDrops: quote ? quote.amountDrops : String(need.totalDrops) },
          keys: { vendor: listed.releaseKeys.vendor, charity: listed.releaseKeys.charity },
          network: 'testnet', requirePostQuantum: true,
        });
        return {
          method, ...(wallet ? { account: wallet.classicAddress } : {}),
          condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares,
          ...(quote ? { quote } : {}),
        };
      }

      async function prepare(need, method = 'manual', wallet = donorWallet) {
        const token = wallet ? donorSession.token : null;
        const body = await giftBody(need, wallet, token, method);
        const started = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { token, body });
        assert.equal(started.status, 201, JSON.stringify(started.body));
        return { ...started, request: body };
      }

      // Runs the whole donor page script with empty browser storage: a new browser session.
      function openPage({ token = null, cookie = null, search = '' } = {}) {
        const html = fs.readFileSync(path.join(ROOT, 'web/donate.html'), 'utf8');
        const begin = html.indexOf('<script id="vc-donate">') + '<script id="vc-donate">'.length;
        const script = html.slice(begin, html.indexOf('<\/script>', begin));
        const elements = new Map();
        const decode = (v) => v.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
        function element(id) {
          const listeners = new Map();
          let inner = '';
          const e = {
            id, textContent: '', value: '', hidden: false, disabled: false, children: [], style: {}, dataset: {},
            classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
            get innerHTML() { return inner; },
            set innerHTML(v) {
              inner = String(v);
              this.children = [];
              if (id === '#signArea') this.rendered = inner;
              if (id === '#signArea') {
                const pre = inner.match(/<pre[^>]*id="txJson"[^>]*>([\s\S]*?)<\/pre>/);
                elements.get('#txHash') && (elements.get('#txHash').value = '');
                if (pre) ensure('#txJson').textContent = decode(pre[1]);
              }
            },
            addEventListener(type, fn) { if (!listeners.has(type)) listeners.set(type, []); listeners.get(type).push(fn); },
            removeEventListener() {},
            async fire(type, event = {}) { for (const fn of listeners.get(type) || []) await fn({ target: this, preventDefault() {}, ...event }); },
            setAttribute(k, v) { this.attrs[k] = String(v); },
            getAttribute(k) { return this.attrs[k] ?? null; },
            removeAttribute(k) { delete this.attrs[k]; },
            attrs: {},
            appendChild(c) { this.children.push(c); return c; },
            append(...c) { this.children.push(...c); },
            insertAdjacentHTML(_p, v) { inner += v; },
            focus() {}, click() { return this.fire('click'); },
            querySelector(sel) { return ensure(sel); },
            querySelectorAll() { return []; },
            closest() { return null; },
          };
          return e;
        }
        function ensure(id) { if (!elements.has(id)) elements.set(id, element(id)); return elements.get(id); }
        ensure('#giveView').hidden = true;
        ensure('#mineView').hidden = true;
        ensure('#bioView').hidden = true;
        const storageData = new Map();
        const storage = {
          getItem: (k) => storageData.has(k) ? storageData.get(k) : null,
          setItem: (k, v) => storageData.set(k, String(v)),
          removeItem: (k) => storageData.delete(k),
        };
        const requests = [];
        let active = true;
        const timers = new Set();
        const sandbox = {
          console, URL, URLSearchParams, AbortController, Intl, Date, Math, Map, Set, Promise, JSON, BigInt,
          Uint8Array, TextEncoder, TextDecoder, crypto: require('node:crypto').webcrypto,
          setTimeout(fn, ms, ...args) {
            if (!active) return 0;
            const t = setTimeout(fn, Math.min(ms || 0, ms >= 5000 ? ms : (ms || 0)));
            t.unref(); timers.add(t); return t;
          },
          clearTimeout,
          setInterval() { return 0; }, clearInterval() {},
          location: { hostname: 'localhost', search: '?api=' + encodeURIComponent(base) + (search ? '&' + search : ''), pathname: '/donate', href: 'http://localhost/donate' },
          history: { replaceState() {}, pushState() {} },
          navigator: { userAgent: 'test', clipboard: { async writeText() {} } },
          localStorage: storage, sessionStorage: storage,
          fetch(url, opts = {}) {
            const u = new URL(url);
            requests.push({ method: opts.method || 'GET', path: u.pathname, body: opts.body ? JSON.parse(opts.body) : null });
            return fetch(url, { ...opts, headers: {
              ...opts.headers, origin: 'https://verichar.net',
              ...(token ? { authorization: 'Bearer ' + token, 'x-verichar-account-session': token } : {}),
              ...(cookie ? { cookie } : {}),
            } });
          },
          matchMedia() { return { matches: false, addEventListener() {}, addListener() {} }; },
        };
        const document = {
          title: '', hidden: false, body: ensure('body'), documentElement: ensure('html'),
          getElementById(id) { return ensure('#' + id); },
          querySelector(sel) {
            if (sel.startsWith('meta[')) return null;
            if (sel === '#txHash' || sel === '#txJson' || sel === '#copyTx' || sel === '#dlTx' || sel === '#finishBtn') {
              const shown = ensure('#signArea').innerHTML;
              if (!shown.includes('id="' + sel.slice(1) + '"')) return null;
            }
            return ensure(sel);
          },
          querySelectorAll() { return []; },
          createElement() { return element('created'); },
          addEventListener() {}, removeEventListener() {},
        };
        document.body.contains = () => true;
        sandbox.document = document;
        sandbox.window = sandbox;
        sandbox.addEventListener = () => {};
        sandbox.removeEventListener = () => {};
        sandbox.VeriCharSafeUrl = require('./helpers/safeUrl');
        sandbox.VeriCharXamanWatch = () => ({ close() {} });
        sandbox.VeriCharReleaseKit = {
          isEmbeddedInAppWebView: () => false,
          createVerifiedReleaseKit,
          buildReleaseKitBackup: require('../src/releaseKit').buildReleaseKitBackup,
          backupFilenameForCondition: () => 'backup.json',
        };
        vm.createContext(sandbox);
        vm.runInContext(script, sandbox);
        const page = {
          ensure, requests, storageData,
          async close() { active = false; for (const t of timers) clearTimeout(t); },
        };
        pages.push(page);
        return page;
      }

      async function until(fn, message, page) {
        for (let i = 0; i < 100; i += 1) {
          if (await fn()) return;
          await new Promise((r) => setTimeout(r, 20));
        }
        const detail = page ? JSON.stringify({
          sign: page.ensure('#signArea').innerHTML.slice(0, 500),
          needs: page.ensure('#needsMsg').innerHTML,
          give: page.ensure('#giveMsg').innerHTML,
          finish: page.ensure('#finishMsg').innerHTML,
          requests: page.requests,
        }) : '';
        assert.fail(message + ' ' + detail);
      }

      const need = await makeNeed('Resume manual gift');
      const first = await prepare(need);
      const giftId = first.body.gift.id;

      // Another donor and an anonymous visitor cannot read or take the reservation.
      for (const token of [null, otherSession.token]) {
        const stranger = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', {
          token, body: await giftBody(need, token ? otherWallet : otherWallet, token),
        });
        assert.deepEqual([stranger.status, stranger.body.error], [409, 'need_reserved']);
      }

      const page = openPage({ token: donorSession.token });
      await until(() => page.ensure('#txJson').textContent && page.ensure('#signArea').innerHTML.includes('id="txHash"'),
        'A new browser session must restore the prepared gift', page);
      assert.deepEqual(JSON.parse(page.ensure('#txJson').textContent), first.body.unsignedTx);
      assert.equal(page.ensure('#giveView').hidden, false);
      assert.equal(page.requests.filter((r) => r.method === 'POST' && /\/needs\/[^/]+\/gifts$/.test(r.path)).length, 0);

      // Pressing Prepare again returns to the same gift instead of creating another one.
      page.ensure('#mManual');
      await page.ensure('#prepare').fire('click');
      await until(() => page.ensure('#signArea').innerHTML.includes('id="txHash"'), 'Prepare restores the same gift', page);
      assert.equal((await donorStore.listAllRequestsByAccount(donorWallet.classicAddress)).filter((r) => r.needId === need.id).length, 1);

      for (const token of [null, otherSession.token]) {
        const list = await call('POST', '/v1/donor/resume', { token, body: { needId: need.id } });
        assert.equal(list.status, 200);
        assert.equal(list.body.gift, null);
        const specific = await call('POST', '/v1/donor/resume', { token, body: { giftId } });
        assert.equal(specific.status, 404);
        const finish = await call('POST', '/v1/donor/gifts/' + giftId + '/finish', { token, body: { txHash: 'A'.repeat(64) } });
        assert.equal(finish.status, 404);
      }

      const landed = ledger.addEscrow(first.body.unsignedTx, donorWallet.classicAddress);
      page.ensure('#txHash').value = landed.hash;
      await page.ensure('#finishBtn').fire('click');
      await until(() => page.ensure('#signArea').innerHTML.includes('Your gift is locked.'), 'Restored gift finishes by transaction hash', page);
      assert.equal((await donorStore.getRequest(giftId)).status, 'linked');
      await page.close();

      // A gift that landed before the donor returned links itself and offers no second transaction.
      const hasQuotes = fs.existsSync(path.join(ROOT, 'backend/src/checkoutQuote.js'));
      const landedNeed = await makeNeed('Already landed gift', hasQuotes);
      const second = await prepare(landedNeed);
      const secondLanded = ledger.addEscrow(second.body.unsignedTx, donorWallet.classicAddress);
      const resumedLanded = await call('POST', '/v1/donor/resume', { token: donorSession.token, body: { needId: landedNeed.id } });
      assert.equal(resumedLanded.status, 200, JSON.stringify(resumedLanded.body));
      assert.equal(resumedLanded.body.unsignedTx, null);
      assert.equal(resumedLanded.body.landedTxHash, secondLanded.hash);
      assert.equal(resumedLanded.body.requestSecret, undefined);
      const auto = openPage({ token: donorSession.token, search: 'gift=' + second.body.gift.id });
      await until(() => auto.ensure('#signArea').innerHTML.includes('Your gift is locked.'), 'Already landed gift links automatically', auto);
      assert.equal((await donorStore.getRequest(second.body.gift.id)).status, 'linked');
      await auto.close();

      if (hasQuotes) {
        // The quote was consumed by the original gift and cannot start another.
        const stored = await donorStore.getRequest(second.body.gift.id);
        assert.equal(stored.quoteId, second.request.quote.quoteId);
        const reuse = await donorStore.startRequest({
          ...stored, id: randomUUID(), condition: 'A0258020' + 'EF'.repeat(32) + '810120',
          expiresAt: now() + 60000,
        }, now());
        assert.deepEqual(reuse, { conflict: 'quote_already_used' });
      }
      // Xaman return in another browser restores the same signing request; no new Xaman payload.
      const xNeed = await makeNeed('Resume Xaman gift');
      const x = await prepare(xNeed, 'xaman');
      const payloads = xaman.payloads.size;
      const xp = openPage({ token: donorSession.token, search: 'gift=' + x.body.gift.id });
      await until(() => xp.ensure('#signArea').innerHTML.includes(x.body.xaman.signUrl), 'Xaman return restores the original signing request', xp);
      assert.equal(xaman.payloads.size, payloads);
      const xLanded = ledger.addEscrow(x.body.unsignedTx, donorWallet.classicAddress);
      xaman.markSigned(x.body.xaman.signUrl.split('/').pop(), { txid: xLanded.hash, account: donorWallet.classicAddress });
      for (let i = 0; i < 50 && (await donorStore.getRequest(x.body.gift.id)).status !== 'linked'; i += 1) {
        await xp.ensure('#finishBtn').fire('click');
        await new Promise((r) => setTimeout(r, 20));
      }
      assert.equal((await donorStore.getRequest(x.body.gift.id)).status, 'linked');
      await xp.close();

      // A Xaman gift started without an account is restored by its browser cookie only.
      const cNeed = await makeNeed('Resume cookie gift');
      const c = await prepare(cNeed, 'xaman', null);
      const giftCookie = c.cookies.find((v) => v.includes('vc_xaman_gift='));
      assert.ok(giftCookie, JSON.stringify(c.cookies));
      const cookie = giftCookie.split(';')[0];
      const byCookie = await call('POST', '/v1/donor/resume', { body: {}, headers: { cookie } });
      assert.equal(byCookie.body.gift.id, c.body.gift.id);
      const noCsrf = await call('POST', '/v1/donor/resume', { body: {}, headers: { cookie, 'x-verichar-csrf': '' } });
      assert.equal(noCsrf.body.gift, null);

      // A donor who signed and returns after the hold ended still gets that gift linked.
      const lateNeed = await makeNeed('Late landed gift');
      const late = await prepare(lateNeed);
      const lateLanded = ledger.addEscrow(late.body.unsignedTx, donorWallet.classicAddress);
      await donorStore.releaseReservation(late.body.gift.id, now()); clockMs += 1000;
      const strangerLate = await call('POST', '/v1/donor/resume', { token: otherSession.token, body: { needId: lateNeed.id } });
      assert.equal(strangerLate.body.gift, null);
      const lateResume = await call('POST', '/v1/donor/resume', { token: donorSession.token, body: { needId: lateNeed.id } });
      assert.equal(lateResume.status, 200, JSON.stringify(lateResume.body));
      assert.equal(lateResume.body.gift && lateResume.body.gift.id, late.body.gift.id);
      assert.equal(lateResume.body.unsignedTx, null);
      assert.equal(lateResume.body.landedTxHash, lateLanded.hash);
      const latePage = openPage({ token: donorSession.token });
      await until(async () => (await donorStore.getRequest(late.body.gift.id)).status === 'linked',
        'Gift signed before its hold ended links automatically in a new browser', latePage);
      await latePage.close();
      assert.equal((await donorStore.listAllRequestsByAccount(donorWallet.classicAddress)).filter((r) => r.needId === lateNeed.id).length, 1);

      // After an unsigned manual hold ends normally, another donor can reserve the need.
      const eNeed = await makeNeed('Expired manual gift');
      const exp = await prepare(eNeed);
      await donorStore.releaseReservation(exp.body.gift.id, now()); clockMs += 1000;
      const none = await call('POST', '/v1/donor/resume', { token: donorSession.token, body: { needId: eNeed.id } });
      assert.equal(none.body.gift, null);
      const otherStart = await call('POST', '/v1/donor/needs/' + eNeed.id + '/gifts', {
        token: otherSession.token, body: await giftBody(eNeed, otherWallet, otherSession.token),
      });
      assert.equal(otherStart.status, 201, JSON.stringify(otherStart.body));
    } finally {
      for (const p of pages) await p.close();
      server.closeAllConnections();
      await new Promise((r) => server.close(r));
    }
  });
});
