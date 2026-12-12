/*
 * VeriChar release kit: the donor-side release lock for a conditional escrow, own-oracle
 * model (Q1, decided December 2026): the need's registered VENDOR key and CHARITY key are
 * the two oracles. One file, two homes: the donor's browser loads it as
 * /assets/verichar-release-kit.js (scripts/publish-static-site.sh copies it), and Node
 * (tests, the party key tool, the vendor's auto-release engine) loads it with require().
 * It uses only the Web Crypto API (globalThis.crypto), which browsers and Node 22 both
 * provide. No network calls, no dependencies.
 *
 * Design rule (stated in the Nov 30, 2026 code comment that introduced this file; it is
 * NOT a quotation from whitepaper v0.9): the party creating the escrow, the donor's own
 * device, makes the PREIMAGE-SHA-256 condition and fulfillment. Whitepaper v0.9.3 says the
 * donor creates the conditional escrow from their own wallet and that VeriChar never holds
 * the funds, the keys, or the fulfillment (verichar-whitepaper-v0.9.3.md, sections 3 and 5).
 *
 * createReleaseKit() runs on the donor's device when they give:
 *   1. a fresh random 32-byte preimage; condition and fulfillment in the exact
 *      PREIMAGE-SHA-256 crypto-condition encoding XRPL accepts (the only type it supports);
 *   2. the fulfillment is sealed with AES-256-GCM under a fresh random 32-byte key; the
 *      AAD binds the envelope to this gift (condition, need, vendor, gift tag, amount);
 *   3. the sealing key is split 2-of-2 (Shamir over GF(2^8), same field and share format
 *      as backend/src/fulfillmentCustody.js), so one share alone reveals nothing;
 *   4. share 1 is encrypted to the need's registered vendor key and share 2 to the need's
 *      registered charity key (ephemeral ECDH P-256, HKDF-SHA-256, AES-256-GCM), so only
 *      that party can read it (oracle-rules R10);
 *   5. the preimage, fulfillment, sealing key and share bytes are overwritten.
 * What leaves the device: the condition (public, it goes on the ledger), the sealed
 * envelope, and the two encrypted shares. None of them can release a gift.
 *
 * The charity's key is DEVICE-BOUND: the charity portal makes it in the charity's browser as
 * a non-extractable Web Crypto key (generateDeviceKeyPair), keeps it in that browser's
 * IndexedDB, and unlocks it only after a WebAuthn user-verification prompt (passcode,
 * fingerprint or Face ID; charityDevice below). The charity never sees, copies or pastes a
 * crypto key; only its public key is registered, under the charity's wallet sign-in.
 *
 * Release (vendor delivers, charity confirms):
 *   - the charity, when it confirms delivery, unlocks its device key and its browser opens
 *     the charity share and re-locks it to the vendor's registered key (relockCharityHalf;
 *     oracle-rules R35), all on the charity's device;
 *   - the vendor's own machine (releaseEngine.js) opens its share and the re-locked charity
 *     half, rebuilds the sealing key, opens the envelope, checks the fulfillment derives the
 *     on-ledger condition (R36) and submits EscrowFinish itself. VeriChar stores only
 *     ciphertext and never sees a share, the sealing key or the fulfillment.
 *
 * XRPL references (xrpl.org):
 *   https://xrpl.org/docs/concepts/payment-types/escrow
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate
 *   https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish
 * Crypto-condition encoding: draft-thomas-crypto-conditions-04 (PREIMAGE-SHA-256, type 0):
 *   condition   = A0 25 80 20 <SHA-256(preimage)> 81 01 <cost = preimage length = 0x20>
 *   fulfillment = A0 22 80 20 <preimage>
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.VeriCharReleaseKit = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const KIT_VERSION = 2; // 2: shares target the need's vendor and charity keys (own-oracle)
  const ENVELOPE_VERSION = 3; // fulfillmentCustody.js: v1 escrow-bound, v3 donor gift
  const SHARE_VERSION = 1; // fulfillmentCustody.splitSecret share format { v, threshold, x, y }
  const ORACLE_SHARE_VERSION = 2;
  const ENVELOPE_PURPOSE = 'verichar-donor-gift';
  const ORACLE_SHARE_PURPOSE = 'verichar-oracle-share';
  const RELOCKED_PURPOSE = 'verichar-relocked-half';
  const ROLES = Object.freeze(['vendor', 'charity']); // share 1 -> vendor key, share 2 -> charity key
  const ENVELOPE_ALG = 'AES-256-GCM';
  const ORACLE_SHARE_ALG = 'ECDH-ES-P256+HKDF-SHA256+A256GCM';
  const PREIMAGE_BYTES = 32;
  const KEY_BYTES = 32;
  const IV_BYTES = 12;
  const TAG_BYTES = 16;
  const SALT_BYTES = 32;
  const FULFILLMENT_BYTES = 4 + PREIMAGE_BYTES;
  const CONDITION_RE = /^A0258020[0-9A-F]{64}810120$/;
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
  const CLASSIC_RE = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
  const B64URL_32_RE = /^[A-Za-z0-9_-]{43}$/;

  function webCrypto() {
    const c = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
    if (!c || !c.subtle || typeof c.getRandomValues !== 'function') {
      throw new Error('Web Crypto is not available, so a release lock cannot be made on this device.');
    }
    return c;
  }

  // ---------- encoding ----------
  const HEX = '0123456789ABCDEF';
  function toHex(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i += 1) out += HEX[bytes[i] >> 4] + HEX[bytes[i] & 15];
    return out;
  }
  function fromHex(hex) {
    if (typeof hex !== 'string' || !/^(?:[0-9a-fA-F]{2})*$/.test(hex)) throw new Error('not hexadecimal');
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  const utf8 = (text) => new TextEncoder().encode(text);
  const fromUtf8 = (bytes) => new TextDecoder().decode(bytes);
  function randomBytes(n) {
    const out = new Uint8Array(n);
    webCrypto().getRandomValues(out);
    return out;
  }
  const wipe = (...arrays) => { for (const a of arrays) if (a && typeof a.fill === 'function') a.fill(0); };

  /** Canonical JSON: sorted keys, no whitespace. Same output as backend auditMemo.canonicalize. */
  function canonicalize(value) {
    if (value === null) return 'null';
    const type = typeof value;
    if (type === 'string' || type === 'boolean') return JSON.stringify(value);
    if (type === 'number') {
      if (!Number.isFinite(value)) throw new Error('canonical JSON cannot include non-finite numbers');
      return JSON.stringify(value);
    }
    if (type !== 'object') throw new Error('canonical JSON cannot include ' + type);
    if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
    const keys = Object.keys(value).sort();
    return '{' + keys.map((k) => {
      if (value[k] === undefined) throw new Error('canonical JSON cannot include undefined at key ' + k);
      return JSON.stringify(k) + ':' + canonicalize(value[k]);
    }).join(',') + '}';
  }

  // ---------- GF(256), AES polynomial 0x11B, generator 3 (same tables as fulfillmentCustody.js) ----------
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  (function () {
    let x = 1;
    for (let i = 0; i < 255; i += 1) {
      EXP[i] = x;
      LOG[x] = i;
      x ^= (x << 1) ^ ((x & 0x80) ? 0x11b : 0);
      x &= 0xff;
    }
    for (let i = 255; i < 512; i += 1) EXP[i] = EXP[i - 255];
  }());
  const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);
  const gfDiv = (a, b) => {
    if (b === 0) throw new Error('division by zero');
    return a === 0 ? 0 : EXP[(LOG[a] + 255 - LOG[b]) % 255];
  };

  /** Shamir split: any threshold of shares rebuild the secret; fewer reveal nothing. */
  function splitSecret(secret, shares, threshold) {
    if (!(secret instanceof Uint8Array) || secret.length === 0) throw new Error('secret must be non-empty bytes');
    if (!Number.isInteger(threshold) || !Number.isInteger(shares) || threshold < 2 || shares < threshold || shares > 255) {
      throw new Error('need integers 2 <= threshold <= shares <= 255');
    }
    const ys = Array.from({ length: shares }, () => new Uint8Array(secret.length));
    const coeffs = new Uint8Array(threshold - 1);
    for (let i = 0; i < secret.length; i += 1) {
      webCrypto().getRandomValues(coeffs);
      for (let s = 0; s < shares; s += 1) {
        const x = s + 1;
        let y = 0;
        for (let c = coeffs.length - 1; c >= 0; c -= 1) y = gfMul(y ^ coeffs[c], x);
        ys[s][i] = y ^ secret[i];
      }
    }
    wipe(coeffs);
    return ys.map((y, s) => ({ x: s + 1, y, threshold }));
  }

  /** Rebuild a secret from 2-of-2 shares ({ x, y: hex }), same math as fulfillmentCustody.reconstructSecret. */
  function combineShares(shares) {
    if (!Array.isArray(shares) || shares.length !== 2) throw new Error('exactly two shares are required');
    const ys = shares.map((sh) => {
      if (!sh || sh.v !== SHARE_VERSION || sh.threshold !== 2 || !Number.isInteger(sh.x) || sh.x < 1 || sh.x > 255) throw new Error('share is malformed');
      if (typeof sh.y !== 'string' || sh.y.length !== KEY_BYTES * 2) throw new Error('share is malformed');
      return fromHex(sh.y);
    });
    if (shares[0].x === shares[1].x) throw new Error('duplicate share index');
    const out = new Uint8Array(KEY_BYTES);
    try {
      for (let j = 0; j < 2; j += 1) {
        const m = 1 - j;
        const basis = gfDiv(shares[m].x, shares[m].x ^ shares[j].x);
        for (let i = 0; i < KEY_BYTES; i += 1) out[i] ^= gfMul(ys[j][i], basis);
      }
      return out;
    } finally {
      wipe(...ys);
    }
  }

  // ---------- PREIMAGE-SHA-256 ----------
  async function sha256(bytes) {
    return new Uint8Array(await webCrypto().subtle.digest('SHA-256', bytes));
  }

  /** Condition (public) and fulfillment (secret bytes) from a preimage. */
  async function conditionFromPreimage(preimage) {
    if (!(preimage instanceof Uint8Array) || preimage.length !== PREIMAGE_BYTES) throw new Error('preimage must be 32 bytes');
    const fingerprint = await sha256(preimage);
    const condition = 'A0258020' + toHex(fingerprint) + '810120';
    const fulfillment = new Uint8Array(FULFILLMENT_BYTES);
    fulfillment.set([0xa0, 0x22, 0x80, 0x20], 0);
    fulfillment.set(preimage, 4);
    return { condition, fulfillment };
  }

  /** True when a fulfillment (hex) is the canonical PREIMAGE-SHA-256 fulfillment for the condition. */
  async function fulfillmentMatchesCondition(fulfillmentHex, condition) {
    if (typeof fulfillmentHex !== 'string' || !/^A0228020[0-9A-Fa-f]{64}$/.test(fulfillmentHex)) return false;
    const bytes = fromHex(fulfillmentHex);
    try {
      const derived = await conditionFromPreimage(bytes.slice(4));
      wipe(derived.fulfillment);
      return derived.condition === String(condition).toUpperCase();
    } finally {
      wipe(bytes);
    }
  }

  // ---------- gift binding ----------
  /** What a sealed envelope is bound to (the AES-GCM AAD). Public data only. */
  function donorGiftBinding({ condition, needId, destination, destinationTag, amountDrops } = {}) {
    const c = typeof condition === 'string' ? condition.toUpperCase() : '';
    if (!CONDITION_RE.test(c)) throw new Error('condition must be a PREIMAGE-SHA-256 condition');
    const n = typeof needId === 'string' ? needId.toLowerCase() : '';
    if (!UUID_RE.test(n)) throw new Error('needId must be a UUID');
    if (typeof destination !== 'string' || !CLASSIC_RE.test(destination)) throw new Error('destination must be a classic XRPL address');
    if (!Number.isInteger(destinationTag) || destinationTag < 1 || destinationTag > 4294967295) throw new Error('destinationTag must be a UInt32 of at least 1');
    const amount = String(amountDrops);
    if (!/^[1-9][0-9]{0,17}$/.test(amount)) throw new Error('amountDrops must be a positive whole number of drops');
    return { amountDrops: amount, condition: c, destination, destinationTag, needId: n, purpose: ENVELOPE_PURPOSE, v: ENVELOPE_VERSION };
  }

  async function sealFulfillment(fulfillment, binding) {
    const subtle = webCrypto().subtle;
    const key = randomBytes(KEY_BYTES);
    const iv = randomBytes(IV_BYTES);
    const aesKey = await subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['encrypt']);
    const out = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(canonicalize(binding)), tagLength: TAG_BYTES * 8 }, aesKey, fulfillment));
    const envelope = Object.assign({ alg: ENVELOPE_ALG }, binding, {
      iv: toHex(iv),
      ciphertext: toHex(out.slice(0, out.length - TAG_BYTES)),
      tag: toHex(out.slice(out.length - TAG_BYTES)),
    });
    return { envelope, key };
  }

  // ---------- party keys (vendor, charity) and encrypted shares ----------
  function publicJwk(jwk) {
    if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !B64URL_32_RE.test(jwk.x || '') || !B64URL_32_RE.test(jwk.y || '')) {
      throw new Error('release key must be a P-256 public JWK');
    }
    return { crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y };
  }

  /** Fingerprint of a release public key: SHA-256 of its canonical public JWK, lowercase hex. */
  async function keyIdOf(jwk) {
    return toHex(await sha256(utf8(canonicalize(publicJwk(jwk))))).toLowerCase();
  }

  function shareAad({ condition, epk, keyId, purpose, recipient, role }) {
    return { condition, epk, keyId, purpose, recipient, role, v: ORACLE_SHARE_VERSION };
  }

  async function shareKey(sharedBits, salt, aad, usage) {
    const subtle = webCrypto().subtle;
    const hkdf = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: utf8(canonicalize(aad)) }, hkdf, { name: 'AES-GCM', length: 256 }, false, [usage]);
  }

  /**
   * Encrypt one plain share to one party's public key. role = whose half it is;
   * recipient = whose key can open it (equal for the kit's shares; the re-locked charity
   * half has role 'charity' and recipient 'vendor').
   */
  async function encryptShare(share, { role, recipient, publicKeyJwk, purpose }, condition) {
    const subtle = webCrypto().subtle;
    const keyId = await keyIdOf(publicKeyJwk);
    const recipientKey = await subtle.importKey('jwk', Object.assign(publicJwk(publicKeyJwk), { ext: true }), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const epk = publicJwk(await subtle.exportKey('jwk', eph.publicKey));
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: recipientKey }, eph.privateKey, 256));
    const aad = shareAad({ condition, epk, keyId, purpose, recipient, role });
    const salt = randomBytes(SALT_BYTES);
    const iv = randomBytes(IV_BYTES);
    const plaintext = utf8(canonicalize({ threshold: share.threshold, v: SHARE_VERSION, x: share.x, y: typeof share.y === 'string' ? share.y.toUpperCase() : toHex(share.y) }));
    try {
      const key = await shareKey(shared, salt, aad, 'encrypt');
      const out = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(canonicalize(aad)), tagLength: TAG_BYTES * 8 }, key, plaintext));
      return {
        alg: ORACLE_SHARE_ALG,
        ciphertext: toHex(out.slice(0, out.length - TAG_BYTES)),
        condition,
        epk,
        iv: toHex(iv),
        keyId,
        purpose,
        recipient,
        role,
        salt: toHex(salt),
        tag: toHex(out.slice(out.length - TAG_BYTES)),
        v: ORACLE_SHARE_VERSION,
      };
    } finally {
      wipe(shared, plaintext);
    }
  }

  /** The need's two registered release keys: { vendor: { publicKeyJwk }, charity: { publicKeyJwk } }. */
  function checkPartyKeys(keys) {
    if (!keys || typeof keys !== 'object') throw new Error('the need\'s vendor and charity release keys are required');
    for (const role of ROLES) {
      if (!keys[role]) throw new Error('the need has no registered ' + role + ' release key');
      publicJwk(keys[role].publicKeyJwk);
    }
    if (canonicalize(publicJwk(keys.vendor.publicKeyJwk)) === canonicalize(publicJwk(keys.charity.publicKeyJwk))) {
      throw new Error('the vendor and charity release keys must be different');
    }
  }

  /**
   * Make the release lock for one gift on this device.
   * @param {{ need: { id: string, vendorAddress: string, destinationTag: number, totalDrops: string|number },
   *   keys: { vendor: { publicKeyJwk: object }, charity: { publicKeyJwk: object } } }} input
   * @returns {Promise<{ version: number, condition: string, sealedEnvelope: object, oracleShares: object[] }>}
   *   Public parts only: oracleShares[0] opens only with the vendor key, [1] only with the
   *   charity key. The fulfillment, sealing key and plain shares never leave this call.
   */
  async function createReleaseKit({ need, keys } = {}) {
    checkPartyKeys(keys);
    const preimage = randomBytes(PREIMAGE_BYTES);
    let fulfillment;
    let key;
    let shares = [];
    try {
      const pair = await conditionFromPreimage(preimage);
      fulfillment = pair.fulfillment;
      const binding = donorGiftBinding({
        condition: pair.condition, needId: need && need.id, destination: need && need.vendorAddress,
        destinationTag: need && need.destinationTag, amountDrops: need && need.totalDrops,
      });
      const sealed = await sealFulfillment(fulfillment, binding);
      key = sealed.key;
      shares = splitSecret(key, 2, 2);
      const oracleShares = [];
      for (let i = 0; i < 2; i += 1) {
        const role = ROLES[i];
        oracleShares.push(await encryptShare(shares[i], { role, recipient: role, publicKeyJwk: keys[role].publicKeyJwk, purpose: ORACLE_SHARE_PURPOSE }, binding.condition));
      }
      return { version: KIT_VERSION, condition: binding.condition, sealedEnvelope: sealed.envelope, oracleShares };
    } finally {
      // Best effort: typed arrays are overwritten. JavaScript gives no stronger guarantee.
      wipe(preimage, fulfillment, key, ...shares.map((sh) => sh.y));
    }
  }

  // ---------- shape checks (public data; used by the API before it stores anything) ----------
  const HEXN = (n) => new RegExp('^[0-9A-F]{' + n + '}$');
  const sameKeys = (o, keys) => o && typeof o === 'object' && !Array.isArray(o)
    && Object.keys(o).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k));
  const ENVELOPE_KEYS = ['alg', 'amountDrops', 'ciphertext', 'condition', 'destination', 'destinationTag', 'iv', 'needId', 'purpose', 'tag', 'v'];
  const SHARE_KEYS = ['alg', 'ciphertext', 'condition', 'epk', 'iv', 'keyId', 'purpose', 'recipient', 'role', 'salt', 'tag', 'v'];

  /** Public shape of one encrypted share. @returns {Promise<boolean>} */
  async function shareShapeOk(sh, { condition, role, recipient, purpose, keyId }) {
    if (!sameKeys(sh, SHARE_KEYS) || sh.alg !== ORACLE_SHARE_ALG || sh.purpose !== purpose || sh.v !== ORACLE_SHARE_VERSION) return 'invalid';
    if (sh.condition !== condition) return 'wrong_gift';
    if (sh.role !== role || sh.recipient !== recipient || sh.keyId !== keyId) return 'wrong_key';
    if (!sameKeys(sh.epk, ['crv', 'kty', 'x', 'y'])) return 'invalid';
    try { publicJwk(sh.epk); } catch (e) { return 'invalid'; }
    if (!HEXN(SALT_BYTES * 2).test(sh.salt) || !HEXN(IV_BYTES * 2).test(sh.iv) || !HEXN(TAG_BYTES * 2).test(sh.tag)) return 'invalid';
    if (!/^[0-9A-F]+$/.test(sh.ciphertext) || sh.ciphertext.length < 80 || sh.ciphertext.length > 400) return 'invalid';
    try {
      // The ephemeral key must be a real P-256 point (import fails otherwise).
      await webCrypto().subtle.importKey('jwk', Object.assign({}, sh.epk, { ext: true }), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    } catch (e) { return 'invalid'; }
    return 'ok';
  }

  /**
   * oracle-rules R10: the kit's envelope binding (condition, need, vendor, gift tag, amount)
   * matches the gift, and the two locked halves name the need's registered vendor key and
   * charity key. Says nothing about the secrets inside (only those two parties can open them).
   * @returns {Promise<string|null>} an error code, or null when the shape is right
   */
  async function checkReleaseKitShape(kit, expectedBinding, keys) {
    if (!kit || typeof kit !== 'object') return 'release_kit_missing';
    checkPartyKeys(keys);
    const binding = donorGiftBinding(expectedBinding);
    const env = kit.sealedEnvelope;
    if (!sameKeys(env, ENVELOPE_KEYS) || env.alg !== ENVELOPE_ALG) return 'release_kit_envelope_invalid';
    for (const k of Object.keys(binding)) if (env[k] !== binding[k]) return 'release_kit_wrong_gift';
    if (!HEXN(IV_BYTES * 2).test(env.iv) || !HEXN(TAG_BYTES * 2).test(env.tag) || !HEXN(FULFILLMENT_BYTES * 2).test(env.ciphertext)) return 'release_kit_envelope_invalid';
    const shares = kit.oracleShares;
    if (!Array.isArray(shares) || shares.length !== 2) return 'release_kit_shares_invalid';
    for (let i = 0; i < 2; i += 1) {
      const role = ROLES[i];
      const r = await shareShapeOk(shares[i], { condition: binding.condition, role, recipient: role, purpose: ORACLE_SHARE_PURPOSE, keyId: await keyIdOf(keys[role].publicKeyJwk) });
      if (r === 'wrong_gift') return 'release_kit_wrong_gift';
      if (r === 'wrong_key') return 'release_kit_wrong_key';
      if (r !== 'ok') return 'release_kit_shares_invalid';
    }
    if (shares[0].epk.x === shares[1].epk.x) return 'release_kit_shares_invalid';
    return null;
  }

  /**
   * oracle-rules R35: the re-locked charity half exists, names this gift (condition), and is
   * locked to the need's registered vendor key. @returns {Promise<string|null>} error code or null
   */
  async function checkCharityHalfShape(half, condition, vendorKey) {
    if (!half) return 'charity_half_missing';
    const c = String(condition || '').toUpperCase();
    if (!CONDITION_RE.test(c)) return 'charity_half_wrong_gift';
    const r = await shareShapeOk(half, { condition: c, role: 'charity', recipient: 'vendor', purpose: RELOCKED_PURPOSE, keyId: await keyIdOf(vendorKey.publicKeyJwk) });
    if (r === 'ok') return null;
    return r === 'wrong_gift' ? 'charity_half_wrong_gift' : r === 'wrong_key' ? 'charity_half_wrong_key' : 'charity_half_invalid';
  }

  // ---------- party side (run on the vendor's or the charity's own machine) ----------
  /** New release key pair. The private JWK is secret: keep it on that party's machine only. */
  async function generatePartyKeyPair() {
    const subtle = webCrypto().subtle;
    const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const pub = publicJwk(await subtle.exportKey('jwk', pair.publicKey));
    const priv = await subtle.exportKey('jwk', pair.privateKey);
    return { publicKeyJwk: pub, privateKeyJwk: { crv: priv.crv, d: priv.d, kty: priv.kty, x: priv.x, y: priv.y }, keyId: await keyIdOf(pub) };
  }

  /**
   * New DEVICE-BOUND release key pair (the charity's browser): the private key is a
   * non-extractable CryptoKey, so no script, not even this one, can read or export it. It can
   * be stored in IndexedDB (structured clone keeps it non-extractable) and used only to
   * derive bits. Returns { privateKey: CryptoKey, publicKeyJwk, keyId }.
   */
  async function generateDeviceKeyPair() {
    const subtle = webCrypto().subtle;
    const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const pub = publicJwk(await subtle.exportKey('jwk', pair.publicKey));
    return { privateKey: pair.privateKey, publicKeyJwk: pub, keyId: await keyIdOf(pub) };
  }

  /** A device key ({ privateKey: CryptoKey, publicKeyJwk }) or a private JWK, as an ECDH key and its keyId. */
  async function privateKeyOf(key) {
    const subtle = webCrypto().subtle;
    if (key && key.privateKey && typeof key.privateKey === 'object' && key.privateKey.type === 'private' && key.publicKeyJwk) {
      return { priv: key.privateKey, keyId: await keyIdOf(key.publicKeyJwk) };
    }
    if (!key || typeof key.d !== 'string') throw new Error('not a release private key');
    const priv = await subtle.importKey('jwk', { crv: 'P-256', kty: 'EC', x: key.x, y: key.y, d: key.d, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    return { priv, keyId: await keyIdOf(key) };
  }

  /**
   * Open an encrypted share addressed to me (recipient) with my private key (a private JWK,
   * or a device key { privateKey: CryptoKey, publicKeyJwk }). Returns the plain share
   * ({ v, threshold, x, y }) in fulfillmentCustody's format. Secret: never send it.
   */
  async function openShare(encrypted, privateKeyJwk, { recipient, condition } = {}) {
    const subtle = webCrypto().subtle;
    if (!sameKeys(encrypted, SHARE_KEYS) || encrypted.alg !== ORACLE_SHARE_ALG || encrypted.v !== ORACLE_SHARE_VERSION) throw new Error('not a release share');
    if (![ORACLE_SHARE_PURPOSE, RELOCKED_PURPOSE].includes(encrypted.purpose)) throw new Error('not a release share');
    if (encrypted.recipient !== recipient) throw new Error('this share is locked to the other party');
    if (encrypted.condition !== String(condition).toUpperCase()) throw new Error('this share is for a different gift');
    const { priv, keyId: myKeyId } = await privateKeyOf(privateKeyJwk);
    if (encrypted.keyId !== myKeyId) throw new Error('this share was locked to a different key');
    const epk = await subtle.importKey('jwk', Object.assign(publicJwk(encrypted.epk), { ext: true }), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: epk }, priv, 256));
    const aad = shareAad({ condition: encrypted.condition, epk: publicJwk(encrypted.epk), keyId: encrypted.keyId, purpose: encrypted.purpose, recipient: encrypted.recipient, role: encrypted.role });
    let plain;
    try {
      const key = await shareKey(shared, fromHex(encrypted.salt), aad, 'decrypt');
      const sealed = new Uint8Array([...fromHex(encrypted.ciphertext), ...fromHex(encrypted.tag)]);
      plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: fromHex(encrypted.iv), additionalData: utf8(canonicalize(aad)), tagLength: TAG_BYTES * 8 }, key, sealed));
    } catch (e) {
      throw new Error('share authentication failed (wrong key, wrong gift, or tampered)');
    } finally {
      wipe(shared);
    }
    const share = JSON.parse(fromUtf8(plain));
    wipe(plain);
    if (!sameKeys(share, ['threshold', 'v', 'x', 'y']) || share.v !== SHARE_VERSION || share.threshold !== 2 || !Number.isInteger(share.x) || !HEXN(KEY_BYTES * 2).test(share.y)) {
      throw new Error('share is malformed');
    }
    return { v: share.v, threshold: share.threshold, x: share.x, y: share.y.toLowerCase() };
  }

  /**
   * The charity, after confirming delivery, on its own device: open the charity share of the
   * kit with the charity's device key (charityDeviceKey: { privateKey: CryptoKey,
   * publicKeyJwk }; or charityPrivateKeyJwk for the command-line fallback) and re-lock it to
   * the need's registered vendor key. The plain share never leaves this call. Returns the
   * re-locked half (public ciphertext).
   */
  async function relockCharityHalf({ kit, charityDeviceKey, charityPrivateKeyJwk, vendorKey }) {
    if (!kit || !Array.isArray(kit.oracleShares) || !kit.oracleShares[1]) throw new Error('not a release kit');
    const plain = await openShare(kit.oracleShares[1], charityDeviceKey || charityPrivateKeyJwk, { recipient: 'charity', condition: kit.condition });
    const y = fromHex(plain.y);
    try {
      return await encryptShare({ threshold: plain.threshold, x: plain.x, y }, { role: 'charity', recipient: 'vendor', publicKeyJwk: vendorKey.publicKeyJwk, purpose: RELOCKED_PURPOSE }, String(kit.condition).toUpperCase());
    } finally {
      wipe(y);
      plain.y = '';
    }
  }

  async function openFulfillment(envelope, key) {
    const subtle = webCrypto().subtle;
    const binding = {};
    for (const k of ['amountDrops', 'condition', 'destination', 'destinationTag', 'needId', 'purpose', 'v']) binding[k] = envelope[k];
    const aesKey = await subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt']);
    try {
      const sealed = new Uint8Array([...fromHex(envelope.ciphertext), ...fromHex(envelope.tag)]);
      return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: fromHex(envelope.iv), additionalData: utf8(canonicalize(binding)), tagLength: TAG_BYTES * 8 }, aesKey, sealed));
    } catch (e) {
      throw new Error('envelope authentication failed (wrong shares, wrong gift, or tampered)');
    }
  }

  /**
   * The vendor's own machine: open the vendor share and the re-locked charity half with the
   * vendor private key, rebuild the sealing key, open the envelope, and check that the
   * fulfillment derives exactly the expected condition (oracle-rules R36).
   * @param {{ kit: object, charityHalf: object, vendorPrivateKeyJwk: object, expectedBinding: object }} input
   * @returns {Promise<string>} fulfillment hex (uppercase). Secret until it is on the ledger.
   */
  async function recoverFulfillmentAsVendor({ kit, charityHalf, vendorPrivateKeyJwk, expectedBinding }) {
    const binding = donorGiftBinding(expectedBinding);
    if (!kit || !kit.sealedEnvelope || !Array.isArray(kit.oracleShares)) throw new Error('not a release kit');
    for (const k of Object.keys(binding)) if (kit.sealedEnvelope[k] !== binding[k]) throw new Error('the release kit does not match this gift (' + k + ')');
    const vendorShare = await openShare(kit.oracleShares[0], vendorPrivateKeyJwk, { recipient: 'vendor', condition: binding.condition });
    if (!charityHalf || charityHalf.purpose !== RELOCKED_PURPOSE || charityHalf.role !== 'charity') throw new Error('charity_half_missing');
    const charityShare = await openShare(charityHalf, vendorPrivateKeyJwk, { recipient: 'vendor', condition: binding.condition });
    const key = combineShares([vendorShare, charityShare]);
    vendorShare.y = '';
    charityShare.y = '';
    let fulfillment;
    try {
      fulfillment = await openFulfillment(kit.sealedEnvelope, key);
      const hex = toHex(fulfillment);
      if (!(await fulfillmentMatchesCondition(hex, binding.condition))) throw new Error('fulfillment_mismatch: the recovered fulfillment does not derive the condition');
      return hex;
    } finally {
      wipe(key, fulfillment);
    }
  }

  // ---------- charity device vault (browser only: IndexedDB + WebAuthn) ----------
  /*
   * The charity's release key lives only in the charity's browser: a non-extractable
   * CryptoKey in IndexedDB, opened only after WebAuthn user verification on this device
   * (platform authenticator, userVerification "required": passcode, fingerprint or Face ID).
   * The WebAuthn check is a local unlock gate: the assertion is checked here (UV flag) and is
   * not sent to VeriChar. The key itself cannot be exported, so it never leaves the device.
   * If the browser data is cleared, the key is gone: gifts already locked to it can then only
   * be refunded after CancelAfter (keys are write-once per need).
   */
  const DEVICE_STORE = 'release-key';
  function idb(dbName, mode, fn) {
    return new Promise((resolve, reject) => {
      const open = globalThis.indexedDB.open(dbName, 1);
      open.onupgradeneeded = () => open.result.createObjectStore(DEVICE_STORE);
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const tx = open.result.transaction(DEVICE_STORE, mode);
        const req = fn(tx.objectStore(DEVICE_STORE));
        tx.oncomplete = () => { open.result.close(); resolve(req && req.result); };
        tx.onerror = () => { open.result.close(); reject(tx.error); };
      };
    });
  }
  function deviceSupported() {
    return typeof globalThis.indexedDB !== 'undefined' && typeof globalThis.PublicKeyCredential !== 'undefined'
      && !!(globalThis.navigator && globalThis.navigator.credentials);
  }
  /** WebAuthn user verification; resolves only if the authenticator verified the user (UV flag). */
  async function verifyUser(credentialId) {
    const challenge = webCrypto().getRandomValues(new Uint8Array(32));
    const cred = await globalThis.navigator.credentials.get({ publicKey: {
      challenge, timeout: 120000, userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: fromHex(credentialId) }],
    } });
    const flags = new Uint8Array(cred.response.authenticatorData)[32];
    if (!(flags & 0x04)) throw new Error('device_unlock_not_verified');
  }
  /*
   * The same vault, one per party and browser: the charity's (charityDevice) and, on the vendor
   * page, the vendor's (vendorDevice). Separate IndexedDB databases, so the two never mix.
   */
  function deviceVault(dbName, defaultLabel) {
    const vault = {
      supported: deviceSupported,
      /** The stored device key's public part, or null (no unlock prompt). */
      async info() {
        const rec = await idb(dbName, 'readonly', (st) => st.get('key'));
        return rec ? { publicKeyJwk: rec.publicKeyJwk, keyId: rec.keyId } : null;
      },
      /**
       * Set up this device once: a platform WebAuthn credential (user verification required)
       * and a non-extractable release key. Returns the public key to register.
       */
      async setup({ rpId, rpName = 'VeriChar', userLabel = defaultLabel } = {}) {
        const existing = await vault.info();
        if (existing) return existing;
        const userId = webCrypto().getRandomValues(new Uint8Array(16));
        const cred = await globalThis.navigator.credentials.create({ publicKey: {
          challenge: webCrypto().getRandomValues(new Uint8Array(32)),
          rp: rpId ? { id: rpId, name: rpName } : { name: rpName },
          user: { id: userId, name: userLabel, displayName: userLabel },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
          timeout: 120000, attestation: 'none',
        } });
        const pair = await generateDeviceKeyPair();
        const rec = { credentialId: toHex(new Uint8Array(cred.rawId)), privateKey: pair.privateKey, publicKeyJwk: pair.publicKeyJwk, keyId: pair.keyId };
        await idb(dbName, 'readwrite', (st) => st.put(rec, 'key'));
        return { publicKeyJwk: pair.publicKeyJwk, keyId: pair.keyId };
      },
      /** Unlock (passcode / fingerprint / Face ID) and return the device key for relockCharityHalf. */
      async unlock() {
        const rec = await idb(dbName, 'readonly', (st) => st.get('key'));
        if (!rec) throw new Error('device_not_set_up');
        await verifyUser(rec.credentialId);
        return { privateKey: rec.privateKey, publicKeyJwk: rec.publicKeyJwk };
      },
    };
    return vault;
  }
  const charityDevice = deviceVault('verichar-charity-device', 'Charity release key');
  const vendorDevice = deviceVault('verichar-vendor-device', 'Vendor release key');

  return {
    KIT_VERSION,
    ENVELOPE_VERSION,
    ENVELOPE_PURPOSE,
    ORACLE_SHARE_ALG,
    ORACLE_SHARE_PURPOSE,
    RELOCKED_PURPOSE,
    ROLES,
    CONDITION_RE,
    canonicalize,
    toHex,
    fromHex,
    splitSecret,
    combineShares,
    conditionFromPreimage,
    fulfillmentMatchesCondition,
    donorGiftBinding,
    keyIdOf,
    publicJwk,
    checkPartyKeys,
    createReleaseKit,
    checkReleaseKitShape,
    checkCharityHalfShape,
    generatePartyKeyPair,
    generateDeviceKeyPair,
    charityDevice,
    vendorDevice,
    openShare,
    relockCharityHalf,
    recoverFulfillmentAsVendor,
  };
}));
