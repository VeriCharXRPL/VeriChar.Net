/*
 * VeriChar release kit: the donor-side release lock for a conditional escrow.
 * One file, two homes: the donor's browser loads it as /assets/verichar-release-kit.js
 * (scripts/publish-static-site.sh copies it), and Node (tests, the oracle tool, the
 * release tool) loads it with require(). It uses only the Web Crypto API (globalThis.crypto),
 * which browsers and Node 22 both provide. No network calls, no dependencies.
 *
 * Whitepaper v0.9: the party creating the escrow, "for example the donor's own client",
 * generates the PREIMAGE-SHA-256 condition and fulfillment. VeriChar never holds the funds,
 * never holds private keys or release keys, and never holds the escrow fulfillment.
 *
 * createReleaseKit() runs on the donor's device when they give:
 *   1. a fresh random 32-byte preimage; condition and fulfillment in the exact
 *      PREIMAGE-SHA-256 crypto-condition encoding XRPL accepts (the only type it supports);
 *   2. the fulfillment is sealed with AES-256-GCM under a fresh random 32-byte key; the
 *      AAD binds the envelope to this gift (condition, need, vendor, gift tag, amount);
 *   3. the sealing key is split 2-of-2 (Shamir over GF(2^8), same field and share format
 *      as backend/src/fulfillmentCustody.js), so one share alone reveals nothing;
 *   4. each share is encrypted to one independent oracle's published P-256 public key
 *      (ephemeral ECDH, HKDF-SHA-256, AES-256-GCM), so only that oracle can read it;
 *   5. the preimage, fulfillment, sealing key and share bytes are overwritten.
 * What leaves the device: the condition (public, it goes on the ledger), the sealed
 * envelope, and the two oracle-encrypted shares. None of them can release a gift.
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

  const KIT_VERSION = 1;
  const ENVELOPE_VERSION = 3; // fulfillmentCustody.js: v1 escrow-bound, v2 pool (retired), v3 donor gift
  const SHARE_VERSION = 1; // fulfillmentCustody.splitSecret share format { v, threshold, x, y }
  const ORACLE_SHARE_VERSION = 1;
  const ENVELOPE_PURPOSE = 'verichar-donor-gift';
  const ORACLE_SHARE_PURPOSE = 'verichar-oracle-share';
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
  const ORACLE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,47}$/;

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

  // ---------- oracle keys and oracle-encrypted shares ----------
  function publicJwk(jwk) {
    if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !B64URL_32_RE.test(jwk.x || '') || !B64URL_32_RE.test(jwk.y || '')) {
      throw new Error('oracle public key must be a P-256 JWK');
    }
    return { crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y };
  }

  /** Fingerprint of an oracle public key: SHA-256 of its canonical public JWK, hex. */
  async function oracleKeyId(jwk) {
    return toHex(await sha256(utf8(canonicalize(publicJwk(jwk))))).toLowerCase();
  }

  function oracleShareAad({ condition, epk, keyId, oracleId }) {
    return { condition, epk, keyId, oracleId, purpose: ORACLE_SHARE_PURPOSE, v: ORACLE_SHARE_VERSION };
  }

  async function shareKey(sharedBits, salt, aad, usage) {
    const subtle = webCrypto().subtle;
    const hkdf = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: utf8(canonicalize(aad)) }, hkdf, { name: 'AES-GCM', length: 256 }, false, [usage]);
  }

  async function encryptShareForOracle(share, oracle, condition) {
    const subtle = webCrypto().subtle;
    const keyId = await oracleKeyId(oracle.publicKeyJwk);
    const recipient = await subtle.importKey('jwk', Object.assign(publicJwk(oracle.publicKeyJwk), { ext: true }), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const epk = publicJwk(await subtle.exportKey('jwk', eph.publicKey));
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: recipient }, eph.privateKey, 256));
    const aad = oracleShareAad({ condition, epk, keyId, oracleId: oracle.id });
    const salt = randomBytes(SALT_BYTES);
    const iv = randomBytes(IV_BYTES);
    const plaintext = utf8(canonicalize({ threshold: share.threshold, v: SHARE_VERSION, x: share.x, y: toHex(share.y) }));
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
        oracleId: oracle.id,
        purpose: ORACLE_SHARE_PURPOSE,
        salt: toHex(salt),
        tag: toHex(out.slice(out.length - TAG_BYTES)),
        v: ORACLE_SHARE_VERSION,
      };
    } finally {
      wipe(shared, plaintext);
    }
  }

  function checkOracles(oracles) {
    if (!Array.isArray(oracles) || oracles.length !== 2) throw new Error('exactly two independent oracles are required');
    for (const o of oracles) {
      if (!o || typeof o.id !== 'string' || !ORACLE_ID_RE.test(o.id)) throw new Error('oracle id is missing or invalid');
      publicJwk(o.publicKeyJwk);
    }
    if (oracles[0].id === oracles[1].id) throw new Error('the two oracles must be different');
    if (canonicalize(publicJwk(oracles[0].publicKeyJwk)) === canonicalize(publicJwk(oracles[1].publicKeyJwk))) {
      throw new Error('the two oracles must have different keys');
    }
  }

  /**
   * Make the release lock for one gift on this device.
   * @param {{ need: { id: string, vendorAddress: string, destinationTag: number, totalDrops: string|number },
   *   oracles: { id: string, name?: string, publicKeyJwk: object }[] }} input
   * @returns {Promise<{ version: number, condition: string, sealedEnvelope: object, oracleShares: object[] }>}
   *   Public parts only. The fulfillment, sealing key and plain shares never leave this call.
   */
  async function createReleaseKit({ need, oracles } = {}) {
    checkOracles(oracles);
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
      for (let i = 0; i < 2; i += 1) oracleShares.push(await encryptShareForOracle(shares[i], oracles[i], binding.condition));
      return { version: KIT_VERSION, condition: binding.condition, sealedEnvelope: sealed.envelope, oracleShares };
    } finally {
      // Best effort: typed arrays are overwritten. JavaScript gives no stronger guarantee.
      wipe(preimage, fulfillment, key, ...shares.map((s) => s.y));
    }
  }

  // ---------- shape checks (public data; used by the API before it stores anything) ----------
  const HEXN = (n) => new RegExp('^[0-9A-F]{' + n + '}$');
  const sameKeys = (o, keys) => o && typeof o === 'object' && !Array.isArray(o)
    && Object.keys(o).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k));
  const ENVELOPE_KEYS = ['alg', 'amountDrops', 'ciphertext', 'condition', 'destination', 'destinationTag', 'iv', 'needId', 'purpose', 'tag', 'v'];
  const SHARE_KEYS = ['alg', 'ciphertext', 'condition', 'epk', 'iv', 'keyId', 'oracleId', 'purpose', 'salt', 'tag', 'v'];

  /**
   * Check a release kit's public parts against the gift it is for and the configured oracles.
   * Says nothing about the secrets inside (nobody but the oracles can open them).
   * @returns {string|null} an error code, or null when the shape is right
   */
  async function checkReleaseKitShape(kit, expectedBinding, oracles) {
    if (!kit || typeof kit !== 'object') return 'release_kit_missing';
    const binding = donorGiftBinding(expectedBinding);
    const env = kit.sealedEnvelope;
    if (!sameKeys(env, ENVELOPE_KEYS) || env.alg !== ENVELOPE_ALG) return 'release_kit_envelope_invalid';
    for (const k of Object.keys(binding)) if (env[k] !== binding[k]) return 'release_kit_wrong_gift';
    if (!HEXN(IV_BYTES * 2).test(env.iv) || !HEXN(TAG_BYTES * 2).test(env.tag) || !HEXN(FULFILLMENT_BYTES * 2).test(env.ciphertext)) return 'release_kit_envelope_invalid';
    const shares = kit.oracleShares;
    if (!Array.isArray(shares) || shares.length !== 2) return 'release_kit_shares_invalid';
    const ids = await Promise.all(oracles.map((o) => oracleKeyId(o.publicKeyJwk)));
    for (let i = 0; i < 2; i += 1) {
      const s = shares[i];
      if (!sameKeys(s, SHARE_KEYS) || s.alg !== ORACLE_SHARE_ALG || s.purpose !== ORACLE_SHARE_PURPOSE || s.v !== ORACLE_SHARE_VERSION) return 'release_kit_shares_invalid';
      if (s.condition !== binding.condition) return 'release_kit_wrong_gift';
      if (s.oracleId !== oracles[i].id || s.keyId !== ids[i]) return 'release_kit_wrong_oracle';
      try { publicJwk(s.epk); } catch (e) { return 'release_kit_shares_invalid'; }
      if (!sameKeys(s.epk, ['crv', 'kty', 'x', 'y'])) return 'release_kit_shares_invalid';
      if (!HEXN(SALT_BYTES * 2).test(s.salt) || !HEXN(IV_BYTES * 2).test(s.iv) || !HEXN(TAG_BYTES * 2).test(s.tag)) return 'release_kit_shares_invalid';
      if (!/^[0-9A-F]+$/.test(s.ciphertext) || s.ciphertext.length < 80 || s.ciphertext.length > 400) return 'release_kit_shares_invalid';
      try {
        // The ephemeral key must be a real P-256 point (import fails otherwise).
        await webCrypto().subtle.importKey('jwk', Object.assign({}, s.epk, { ext: true }), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      } catch (e) { return 'release_kit_shares_invalid'; }
    }
    if (shares[0].epk.x === shares[1].epk.x) return 'release_kit_shares_invalid';
    return null;
  }

  // ---------- oracle side (run on an oracle's own machine) ----------
  /** New oracle key pair. The private JWK is secret: keep it on the oracle's machine only. */
  async function generateOracleKeyPair() {
    const subtle = webCrypto().subtle;
    const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const pub = publicJwk(await subtle.exportKey('jwk', pair.publicKey));
    const priv = await subtle.exportKey('jwk', pair.privateKey);
    return { publicKeyJwk: pub, privateKeyJwk: { crv: priv.crv, d: priv.d, kty: priv.kty, x: priv.x, y: priv.y }, keyId: await oracleKeyId(pub) };
  }

  /**
   * An oracle opens its own share with its private key. Returns the plain share
   * ({ v, threshold, x, y }) in the format fulfillmentCustody.reconstructSecret takes. Secret.
   */
  async function openOracleShare(encrypted, privateKeyJwk, { oracleId, condition } = {}) {
    const subtle = webCrypto().subtle;
    if (!sameKeys(encrypted, SHARE_KEYS) || encrypted.alg !== ORACLE_SHARE_ALG) throw new Error('not an oracle share');
    if (encrypted.oracleId !== oracleId) throw new Error('this share is for a different oracle');
    if (encrypted.condition !== String(condition).toUpperCase()) throw new Error('this share is for a different gift');
    const myKeyId = await oracleKeyId(privateKeyJwk);
    if (encrypted.keyId !== myKeyId) throw new Error('this share was encrypted to a different key');
    const priv = await subtle.importKey('jwk', { crv: 'P-256', kty: 'EC', x: privateKeyJwk.x, y: privateKeyJwk.y, d: privateKeyJwk.d, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const epk = await subtle.importKey('jwk', Object.assign(publicJwk(encrypted.epk), { ext: true }), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: epk }, priv, 256));
    const aad = oracleShareAad({ condition: encrypted.condition, epk: publicJwk(encrypted.epk), keyId: encrypted.keyId, oracleId: encrypted.oracleId });
    let plain;
    try {
      const key = await shareKey(shared, fromHex(encrypted.salt), aad, 'decrypt');
      const sealed = new Uint8Array([...fromHex(encrypted.ciphertext), ...fromHex(encrypted.tag)]);
      plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: fromHex(encrypted.iv), additionalData: utf8(canonicalize(aad)), tagLength: TAG_BYTES * 8 }, key, sealed));
    } catch (e) {
      throw new Error('oracle share authentication failed (wrong key, wrong gift, or tampered)');
    } finally {
      wipe(shared);
    }
    const share = JSON.parse(fromUtf8(plain));
    wipe(plain);
    if (!sameKeys(share, ['threshold', 'v', 'x', 'y']) || share.v !== SHARE_VERSION || share.threshold !== 2 || !Number.isInteger(share.x) || !HEXN(KEY_BYTES * 2).test(share.y)) {
      throw new Error('oracle share is malformed');
    }
    return { v: share.v, threshold: share.threshold, x: share.x, y: share.y.toLowerCase() };
  }

  return {
    KIT_VERSION,
    ENVELOPE_VERSION,
    ENVELOPE_PURPOSE,
    ORACLE_SHARE_ALG,
    CONDITION_RE,
    canonicalize,
    toHex,
    fromHex,
    splitSecret,
    conditionFromPreimage,
    fulfillmentMatchesCondition,
    donorGiftBinding,
    oracleKeyId,
    publicJwk,
    createReleaseKit,
    checkReleaseKitShape,
    generateOracleKeyPair,
    openOracleShare,
  };
}));
