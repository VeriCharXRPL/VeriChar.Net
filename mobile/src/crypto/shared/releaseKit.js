/*
 * VeriChar release kit: the donor-side release lock for a conditional escrow, own-oracle
 * model (Q1, decided December 2026): the need's registered VENDOR key and CHARITY key are
 * the own oracle's two release keys. One file, two homes: the donor's browser loads it as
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
 * Post-quantum (FIPS 203, December 2026 hardening pass, M1): when a party's registered
 * release key also carries an ML-KEM-768 public key (a "hybrid" key), its share is wrapped
 * with HYBRID ML-KEM-768 + P-256 ECDH (share v3, alg HYBRID_SHARE_ALG): the AES-256-GCM key
 * is HKDF-SHA-256 over (ML-KEM shared secret || ECDH shared secret) with the transcript
 * (ephemeral P-256 key, SHA-256 of the ML-KEM ciphertext, key id, condition, role,
 * recipient, purpose) as HKDF info and AES-GCM AAD. Breaking EITHER primitive alone reveals
 * nothing, so a harvest-now-decrypt-later attacker with a quantum computer still needs to
 * break ML-KEM. The key id of a hybrid key commits to both public keys, and that key id is
 * what the party's XRPL account signs (partyKeys.keyStatement), so the signature covers the
 * ML-KEM key too. Nothing on the ledger changes: condition, fulfillment, EscrowCreate /
 * EscrowFinish / EscrowCancel are exactly as before (XRPL account signatures stay
 * secp256k1 / Ed25519 until the XRP Ledger itself adds a post-quantum signature amendment).
 * ML-KEM comes from the vendored, pinned @noble/post-quantum bundle (vendor/verichar-pq.js),
 * the same file in Node and in the browser.
 *
 * Client-side key verification (H2): verifyPartyKeys() checks, in the donor's own browser,
 * that each release key was signed by the right XRPL account (wallet signature, or the
 * Xaman-signed SignIn memo blob) before any share is encrypted to it, so a compromised API
 * cannot silently swap a key. createVerifiedReleaseKit() does both steps.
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
  const HYBRID_SHARE_VERSION = 3;
  const HYBRID_SHARE_ALG = 'ECDH-ES-P256+ML-KEM-768+HKDF-SHA256+A256GCM';
  const MLKEM_ALG = 'ML-KEM-768';
  const MLKEM_PUBLIC_BYTES = 1184;
  const MLKEM_CT_BYTES = 1088;
  const MLKEM_SEED_BYTES = 64;
  const KEY_STATEMENT_KIND = 'verichar/release-key';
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
  const b64uLen = (n) => Math.floor(n / 3) * 4 + [0, 2, 3][n % 3];
  const MLKEM_PUBLIC_RE = new RegExp('^[A-Za-z0-9_-]{' + b64uLen(MLKEM_PUBLIC_BYTES) + '}$');
  const MLKEM_SEED_RE = new RegExp('^[A-Za-z0-9_-]{' + b64uLen(MLKEM_SEED_BYTES) + '}$');

  /** The vendored post-quantum / XRPL-signature bundle (vendor/verichar-pq.js). */
  function pq() {
    const g = typeof globalThis !== 'undefined' ? globalThis : {};
    if (g.VeriCharPQ && g.VeriCharPQ.ml_kem768) return g.VeriCharPQ;
    if (typeof require === 'function') return require('./vendor/verichar-pq.js');
    throw new Error('The VeriChar post-quantum module (verichar-pq.js) is not loaded on this page.');
  }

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
  const B64U = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  /** base64url without padding (RFC 4648 section 5). */
  function toB64u(bytes) {
    let out = '';
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += B64U[n >> 18] + B64U[(n >> 12) & 63] + B64U[(n >> 6) & 63] + B64U[n & 63];
    }
    if (bytes.length - i === 1) { const n = bytes[i] << 16; out += B64U[n >> 18] + B64U[(n >> 12) & 63]; }
    if (bytes.length - i === 2) { const n = (bytes[i] << 16) | (bytes[i + 1] << 8); out += B64U[n >> 18] + B64U[(n >> 12) & 63] + B64U[(n >> 6) & 63]; }
    return out;
  }
  function fromB64u(text) {
    if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw new Error('not base64url');
    const out = new Uint8Array(Math.floor(text.length * 3 / 4));
    let bits = 0; let acc = 0; let o = 0;
    for (let i = 0; i < text.length; i += 1) {
      acc = (acc << 6) | B64U.indexOf(text[i]);
      bits += 6;
      if (bits >= 8) { bits -= 8; out[o] = (acc >> bits) & 255; o += 1; }
    }
    if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) throw new Error('not canonical base64url');
    return out;
  }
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

  // ---------- GF(256), AES polynomial 0x11B (same field as fulfillmentCustody.js) ----------
  // Constant-time, branchless, table-free: Russian-peasant multiply with xtime masks,
  // and inversion as a^254 (Fermat) so Shamir share bytes never index a table or
  // take a secret-dependent branch.
  function gfMul(a, b) {
    a &= 0xff;
    b &= 0xff;
    let p = 0;
    for (let i = 0; i < 8; i += 1) {
      p ^= a & -(b & 1);
      const hi = (a >>> 7) & 1;
      a = ((a << 1) & 0xff) ^ (0x1b & -hi);
      b >>>= 1;
    }
    return p & 0xff;
  }
  /** Multiplicative inverse: a^{254} in GF(256); 0 maps to 0. */
  function gfInv(a) {
    a &= 0xff;
    const a2 = gfMul(a, a);
    const a4 = gfMul(a2, a2);
    const a8 = gfMul(a4, a4);
    const a16 = gfMul(a8, a8);
    const a32 = gfMul(a16, a16);
    const a64 = gfMul(a32, a32);
    const a128 = gfMul(a64, a64);
    return gfMul(gfMul(gfMul(gfMul(gfMul(gfMul(a128, a64), a32), a16), a8), a4), a2);
  }
  function gfDiv(a, b) {
    if (b === 0) throw new Error('division by zero');
    return gfMul(a, gfInv(b));
  }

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

  /**
   * General M-of-N Shamir reconstruction over GF(256) via Lagrange interpolation at x = 0.
   * Supports any threshold 2 <= t <= 255 and shares with y as hex string or Uint8Array.
   */
  function reconstructSecret(shares) {
    if (!Array.isArray(shares) || shares.length < 2) throw new Error('at least two shares are required');
    const seen = new Set();
    let expectedThreshold = null;
    let byteLen = null;
    const ys = [];
    const xs = [];
    try {
      for (const sh of shares) {
        if (!sh || typeof sh !== 'object') throw new Error('share is malformed');
        if (sh.v !== undefined && sh.v !== SHARE_VERSION) throw new Error('share is malformed');
        if (!Number.isInteger(sh.x) || sh.x < 1 || sh.x > 255) throw new Error('share is malformed');
        if (seen.has(sh.x)) throw new Error('duplicate share index');
        seen.add(sh.x);
        if (sh.threshold !== undefined) {
          if (!Number.isInteger(sh.threshold) || sh.threshold < 2 || sh.threshold > 255) throw new Error('share is malformed');
          if (expectedThreshold === null) expectedThreshold = sh.threshold;
          else if (expectedThreshold !== sh.threshold) throw new Error('mismatched share threshold');
        }
        let yBytes;
        if (sh.y instanceof Uint8Array) yBytes = new Uint8Array(sh.y);
        else if (typeof sh.y === 'string' && sh.y.length > 0 && sh.y.length % 2 === 0) yBytes = fromHex(sh.y);
        else throw new Error('share is malformed');
        if (byteLen === null) byteLen = yBytes.length;
        else if (yBytes.length !== byteLen) throw new Error('share is malformed');
        xs.push(sh.x);
        ys.push(yBytes);
      }
      if (expectedThreshold !== null && shares.length < expectedThreshold) {
        throw new Error('insufficient shares for threshold ' + expectedThreshold);
      }
      const k = expectedThreshold !== null ? expectedThreshold : shares.length;
      const out = new Uint8Array(byteLen);
      for (let j = 0; j < k; j += 1) {
        let basis = 1;
        for (let m = 0; m < k; m += 1) {
          if (m === j) continue;
          basis = gfMul(basis, gfDiv(xs[m], xs[m] ^ xs[j]));
        }
        for (let i = 0; i < byteLen; i += 1) out[i] ^= gfMul(ys[j][i], basis);
      }
      return out;
    } finally {
      wipe(...ys);
    }
  }

  /** Rebuild a secret from 2-of-2 shares ({ x, y: hex }), same math as fulfillmentCustody.reconstructSecret. */
  function combineShares(shares) {
    if (!Array.isArray(shares) || shares.length !== 2) throw new Error('exactly two shares are required');
    for (const sh of shares) {
      if (!sh || sh.v !== SHARE_VERSION || sh.threshold !== 2 || !Number.isInteger(sh.x) || sh.x < 1 || sh.x > 255) throw new Error('share is malformed');
      if (typeof sh.y !== 'string' || sh.y.length !== KEY_BYTES * 2) throw new Error('share is malformed');
    }
    return reconstructSecret(shares);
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
      const derived = await conditionFromPreimage(bytes.subarray(4));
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
    try {
      const envelope = Object.assign({ alg: ENVELOPE_ALG }, binding, {
        iv: toHex(iv),
        ciphertext: toHex(out.subarray(0, out.length - TAG_BYTES)),
        tag: toHex(out.subarray(out.length - TAG_BYTES)),
      });
      return { envelope, key };
    } finally {
      wipe(iv, out);
    }
  }

  // ---------- party keys (vendor, charity) and encrypted shares ----------
  function publicJwk(jwk) {
    if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !B64URL_32_RE.test(jwk.x || '') || !B64URL_32_RE.test(jwk.y || '')) {
      throw new Error('release key must be a P-256 public JWK');
    }
    return { crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y };
  }

  /** A registered ML-KEM-768 public key (base64url, 1,184 bytes), or throws. */
  function mlKemPublicKeyOf(value) {
    if (typeof value !== 'string' || !MLKEM_PUBLIC_RE.test(value)) throw new Error('ML-KEM-768 public key must be 1,184 bytes of base64url');
    fromB64u(value);
    return value;
  }

  /**
   * Fingerprint of a release public key, lowercase hex. Classical key: SHA-256 of its
   * canonical public JWK (unchanged). Hybrid key: SHA-256 of the canonical public JWK plus
   * { mlkem768: <base64url ML-KEM-768 public key> }, so one id (the one the party's XRPL
   * account signs) commits to both public keys.
   */
  async function keyIdOf(jwk, mlKemPublicKey) {
    const pub = publicJwk(jwk);
    if (mlKemPublicKey === undefined || mlKemPublicKey === null) return toHex(await sha256(utf8(canonicalize(pub)))).toLowerCase();
    return toHex(await sha256(utf8(canonicalize(Object.assign({}, pub, { mlkem768: mlKemPublicKeyOf(mlKemPublicKey) }))))).toLowerCase();
  }
  /** keyIdOf for a key record { publicKeyJwk, mlKemPublicKey? }. */
  const keyIdOfKey = (key) => keyIdOf(key.publicKeyJwk, key.mlKemPublicKey);
  const isHybridKey = (key) => Boolean(key && typeof key.mlKemPublicKey === 'string' && key.mlKemPublicKey.length > 0);

  function shareAad({ condition, epk, keyId, purpose, recipient, role }) {
    return { condition, epk, keyId, purpose, recipient, role, v: ORACLE_SHARE_VERSION };
  }
  /** Hybrid transcript: everything both sides must agree on, including the KEM ciphertext hash. */
  function hybridAad({ condition, epk, kemCtHash, keyId, purpose, recipient, role }) {
    return { alg: HYBRID_SHARE_ALG, condition, epk, kemCtHash, keyId, purpose, recipient, role, v: HYBRID_SHARE_VERSION };
  }
  /** IKM = ML-KEM shared secret || ECDH shared secret (KEM first, X-Wing style ordering). */
  function hybridIkm(ssKem, ssEc) {
    if (!(ssKem instanceof Uint8Array) || ssKem.length !== 32 || !(ssEc instanceof Uint8Array) || ssEc.length !== 32) throw new Error('hybrid shared secrets must be 32 bytes each');
    const ikm = new Uint8Array(64);
    ikm.set(ssKem, 0);
    ikm.set(ssEc, 32);
    return ikm;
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
  async function encryptShare(share, { role, recipient, publicKeyJwk, mlKemPublicKey, purpose }, condition) {
    if (mlKemPublicKey) return encryptShareHybrid(share, { role, recipient, publicKeyJwk, mlKemPublicKey, purpose }, condition);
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
      try {
        return {
          alg: ORACLE_SHARE_ALG,
          ciphertext: toHex(out.subarray(0, out.length - TAG_BYTES)),
          condition,
          epk,
          iv: toHex(iv),
          keyId,
          purpose,
          recipient,
          role,
          salt: toHex(salt),
          tag: toHex(out.subarray(out.length - TAG_BYTES)),
          v: ORACLE_SHARE_VERSION,
        };
      } finally {
        wipe(out);
      }
    } finally {
      wipe(shared, plaintext);
    }
  }

  /** Hybrid ML-KEM-768 + P-256 ECDH share wrapping (share v3). */
  async function encryptShareHybrid(share, { role, recipient, publicKeyJwk, mlKemPublicKey, purpose }, condition) {
    const subtle = webCrypto().subtle;
    const keyId = await keyIdOf(publicKeyJwk, mlKemPublicKey);
    const recipientKey = await subtle.importKey('jwk', Object.assign(publicJwk(publicKeyJwk), { ext: true }), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const epk = publicJwk(await subtle.exportKey('jwk', eph.publicKey));
    const ssEc = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: recipientKey }, eph.privateKey, 256));
    const kem = pq().ml_kem768.encapsulate(fromB64u(mlKemPublicKeyOf(mlKemPublicKey)));
    const ssKem = new Uint8Array(kem.sharedSecret);
    const kemCt = toHex(kem.cipherText);
    const aad = hybridAad({ condition, epk, kemCtHash: toHex(await sha256(kem.cipherText)).toLowerCase(), keyId, purpose, recipient, role });
    const salt = randomBytes(SALT_BYTES);
    const iv = randomBytes(IV_BYTES);
    const ikm = hybridIkm(ssKem, ssEc);
    const plaintext = utf8(canonicalize({ threshold: share.threshold, v: SHARE_VERSION, x: share.x, y: typeof share.y === 'string' ? share.y.toUpperCase() : toHex(share.y) }));
    try {
      const key = await shareKey(ikm, salt, aad, 'encrypt');
      const out = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(canonicalize(aad)), tagLength: TAG_BYTES * 8 }, key, plaintext));
      try {
        return {
          alg: HYBRID_SHARE_ALG,
          ciphertext: toHex(out.subarray(0, out.length - TAG_BYTES)),
          condition,
          epk,
          iv: toHex(iv),
          kemCt,
          keyId,
          purpose,
          recipient,
          role,
          salt: toHex(salt),
          tag: toHex(out.subarray(out.length - TAG_BYTES)),
          v: HYBRID_SHARE_VERSION,
        };
      } finally {
        wipe(out);
      }
    } finally {
      wipe(ssEc, ssKem, ikm, plaintext, kem.sharedSecret);
    }
  }

  /** The need's two registered release keys: { vendor: { publicKeyJwk }, charity: { publicKeyJwk } }. */
  function checkPartyKeys(keys, { requirePostQuantum = false } = {}) {
    if (!keys || typeof keys !== 'object') throw new Error('the need\'s vendor and charity release keys are required');
    for (const role of ROLES) {
      if (!keys[role]) throw new Error('the need has no registered ' + role + ' release key');
      publicJwk(keys[role].publicKeyJwk);
      if (keys[role].mlKemPublicKey !== undefined && keys[role].mlKemPublicKey !== null) mlKemPublicKeyOf(keys[role].mlKemPublicKey);
      else if (requirePostQuantum) throw new Error('release_key_not_post_quantum: the ' + role + ' release key has no ML-KEM-768 key');
    }
    if (isHybridKey(keys.vendor) && isHybridKey(keys.charity) && keys.vendor.mlKemPublicKey === keys.charity.mlKemPublicKey) {
      throw new Error('the vendor and charity release keys must be different');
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
  function checkBackupKeys(keys, {
    backupCharityKeys = [],
    backupVendorKeys = [],
    requirePostQuantum = false,
    requireSignedBinding = false,
    verifyBackupBinding = null,
  } = {}) {
    if (!Array.isArray(backupCharityKeys) || !Array.isArray(backupVendorKeys)) {
      throw new Error('backup keys must be arrays');
    }
    if (requireSignedBinding && typeof verifyBackupBinding !== 'function') {
      throw new Error('backup_key_verifier_required');
    }
    const vendorCanonical = new Set([canonicalize(publicJwk(keys.vendor.publicKeyJwk))]);
    const charityCanonical = new Set([canonicalize(publicJwk(keys.charity.publicKeyJwk))]);
    const validateList = (list, ownSet, otherSet, label) => {
      const expectedRole = label + '_backup';
      for (const bk of list) {
        if (!bk || typeof bk !== 'object') throw new Error('invalid ' + label + ' backup key');
        if (bk.role !== undefined && bk.role !== expectedRole) {
          throw new Error('backup_' + label + '_role_mismatch');
        }
        const c = canonicalize(publicJwk(bk.publicKeyJwk));
        if (bk.mlKemPublicKey !== undefined && bk.mlKemPublicKey !== null) mlKemPublicKeyOf(bk.mlKemPublicKey);
        else if (requirePostQuantum) throw new Error('release_key_not_post_quantum: backup ' + label + ' release key has no ML-KEM-768 key');
        if (otherSet.has(c)) throw new Error('backup ' + label + ' key cannot match the opposite party key');
        if (ownSet.has(c)) throw new Error('duplicate ' + label + ' release key');
        if (typeof verifyBackupBinding === 'function') {
          const reason = verifyBackupBinding(bk, expectedRole);
          if (reason) throw new Error('backup_' + label + '_binding_invalid: ' + reason);
        }
        ownSet.add(c);
      }
    };
    validateList(backupVendorKeys, vendorCanonical, charityCanonical, 'vendor');
    validateList(backupCharityKeys, charityCanonical, vendorCanonical, 'charity');
  }

  async function createReleaseKit({
    need,
    keys,
    backupCharityKeys = [],
    backupVendorKeys = [],
    requirePostQuantum = false,
    requireSignedBinding = false,
    verifyBackupBinding = null,
  } = {}) {
    checkPartyKeys(keys, { requirePostQuantum });
    checkBackupKeys(keys, { backupCharityKeys, backupVendorKeys, requirePostQuantum, requireSignedBinding, verifyBackupBinding });
    for (const [label, list] of [['charity', backupCharityKeys], ['vendor', backupVendorKeys]]) {
      for (const bk of list) {
        if (bk.keyId !== undefined && bk.keyId !== await keyIdOfKey(bk)) {
          throw new Error('backup_' + label + '_key_id_mismatch');
        }
      }
    }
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
        oracleShares.push(await encryptShare(shares[i], { role, recipient: role, publicKeyJwk: keys[role].publicKeyJwk, mlKemPublicKey: keys[role].mlKemPublicKey || undefined, purpose: ORACLE_SHARE_PURPOSE }, binding.condition));
      }
      const backupShares = [];
      for (const bk of backupCharityKeys) {
        backupShares.push(await encryptShare(shares[1], {
          role: 'charity_backup',
          recipient: 'charity',
          publicKeyJwk: bk.publicKeyJwk,
          mlKemPublicKey: bk.mlKemPublicKey || undefined,
          purpose: ORACLE_SHARE_PURPOSE,
        }, binding.condition));
      }
      for (const bk of backupVendorKeys) {
        backupShares.push(await encryptShare(shares[0], {
          role: 'vendor_backup',
          recipient: 'vendor',
          publicKeyJwk: bk.publicKeyJwk,
          mlKemPublicKey: bk.mlKemPublicKey || undefined,
          purpose: ORACLE_SHARE_PURPOSE,
        }, binding.condition));
      }
      return {
        version: KIT_VERSION,
        condition: binding.condition,
        sealedEnvelope: sealed.envelope,
        oracleShares,
        ...(backupShares.length ? { backupShares } : {}),
      };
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
  const HYBRID_SHARE_KEYS = ['alg', 'ciphertext', 'condition', 'epk', 'iv', 'kemCt', 'keyId', 'purpose', 'recipient', 'role', 'salt', 'tag', 'v'];

  /** Public shape of one encrypted share. @returns {Promise<boolean>} */
  async function shareShapeOk(sh, { condition, role, recipient, purpose, keyId, hybrid = false }) {
    // No downgrade: a hybrid (ML-KEM) key only accepts hybrid shares, a classical key only classical ones.
    if (hybrid) {
      if (!sameKeys(sh, HYBRID_SHARE_KEYS) || sh.alg !== HYBRID_SHARE_ALG || sh.purpose !== purpose || sh.v !== HYBRID_SHARE_VERSION) return 'invalid';
      if (!HEXN(MLKEM_CT_BYTES * 2).test(sh.kemCt)) return 'invalid';
    } else if (!sameKeys(sh, SHARE_KEYS) || sh.alg !== ORACLE_SHARE_ALG || sh.purpose !== purpose || sh.v !== ORACLE_SHARE_VERSION) return 'invalid';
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
  async function checkReleaseKitShape(kit, expectedBinding, keys, { requirePostQuantum = false } = {}) {
    if (!kit || typeof kit !== 'object') return 'release_kit_missing';
    try { checkPartyKeys(keys, { requirePostQuantum }); } catch (e) {
      if (/release_key_not_post_quantum/.test(e.message)) return 'release_kit_not_post_quantum';
      throw e;
    }
    const binding = donorGiftBinding(expectedBinding);
    const env = kit.sealedEnvelope;
    if (!sameKeys(env, ENVELOPE_KEYS) || env.alg !== ENVELOPE_ALG) return 'release_kit_envelope_invalid';
    for (const k of Object.keys(binding)) if (env[k] !== binding[k]) return 'release_kit_wrong_gift';
    if (!HEXN(IV_BYTES * 2).test(env.iv) || !HEXN(TAG_BYTES * 2).test(env.tag) || !HEXN(FULFILLMENT_BYTES * 2).test(env.ciphertext)) return 'release_kit_envelope_invalid';
    const shares = kit.oracleShares;
    if (!Array.isArray(shares) || shares.length !== 2) return 'release_kit_shares_invalid';
    for (let i = 0; i < 2; i += 1) {
      const role = ROLES[i];
      const r = await shareShapeOk(shares[i], { condition: binding.condition, role, recipient: role, purpose: ORACLE_SHARE_PURPOSE, keyId: await keyIdOfKey(keys[role]), hybrid: isHybridKey(keys[role]) });
      if (r === 'wrong_gift') return 'release_kit_wrong_gift';
      if (r === 'wrong_key') return 'release_kit_wrong_key';
      if (r !== 'ok') return 'release_kit_shares_invalid';
    }
    if (shares[0].epk.x === shares[1].epk.x) return 'release_kit_shares_invalid';
    if (shares[0].kemCt !== undefined && shares[0].kemCt === shares[1].kemCt) return 'release_kit_shares_invalid';
    const backupCharityKeys = (arguments[3] && arguments[3].backupCharityKeys) || [];
    const backupVendorKeys = (arguments[3] && arguments[3].backupVendorKeys) || [];
    const expectedBackup = [
      ...backupCharityKeys.map((k) => ({ role: 'charity_backup', recipient: 'charity', key: k })),
      ...backupVendorKeys.map((k) => ({ role: 'vendor_backup', recipient: 'vendor', key: k })),
    ];
    if (kit.backupShares !== undefined || expectedBackup.length > 0) {
      if (!Array.isArray(kit.backupShares) || kit.backupShares.length !== expectedBackup.length) return 'release_kit_shares_invalid';
      const seenEpk = new Set([shares[0].epk.x, shares[1].epk.x]);
      for (let i = 0; i < expectedBackup.length; i += 1) {
        const exp = expectedBackup[i];
        const bsh = kit.backupShares[i];
        const br = await shareShapeOk(bsh, {
          condition: binding.condition,
          role: exp.role,
          recipient: exp.recipient,
          purpose: ORACLE_SHARE_PURPOSE,
          keyId: await keyIdOfKey(exp.key),
          hybrid: isHybridKey(exp.key),
        });
        if (br === 'wrong_gift') return 'release_kit_wrong_gift';
        if (br === 'wrong_key') return 'release_kit_wrong_key';
        if (br !== 'ok') return 'release_kit_shares_invalid';
        if (seenEpk.has(bsh.epk.x)) return 'release_kit_shares_invalid';
        seenEpk.add(bsh.epk.x);
      }
    }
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
    const r = await shareShapeOk(half, { condition: c, role: 'charity', recipient: 'vendor', purpose: RELOCKED_PURPOSE, keyId: await keyIdOfKey(vendorKey), hybrid: isHybridKey(vendorKey) });
    if (r === 'ok') return null;
    return r === 'wrong_gift' ? 'charity_half_wrong_gift' : r === 'wrong_key' ? 'charity_half_wrong_key' : 'charity_half_invalid';
  }

  // ---------- party side (run on the vendor's or the charity's own machine) ----------
  /** New release key pair. The private JWK is secret: keep it on that party's machine only. */
  async function generatePartyKeyPair({ hybrid = false } = {}) {
    const subtle = webCrypto().subtle;
    const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const pub = publicJwk(await subtle.exportKey('jwk', pair.publicKey));
    const priv = await subtle.exportKey('jwk', pair.privateKey);
    const privateKeyJwk = { crv: priv.crv, d: priv.d, kty: priv.kty, x: priv.x, y: priv.y };
    if (!hybrid) return { publicKeyJwk: pub, privateKeyJwk, keyId: await keyIdOf(pub) };
    const seed = randomBytes(MLKEM_SEED_BYTES);
    try {
      const kem = pq().ml_kem768.keygen(seed);
      const mlKemPublicKey = toB64u(kem.publicKey);
      wipe(kem.secretKey);
      // The private JWK carries the 64-byte ML-KEM seed (d || z, FIPS 203 key generation
      // input) and the ML-KEM public key, so one secret file opens hybrid shares.
      privateKeyJwk.mlkem768 = mlKemPublicKey;
      privateKeyJwk.mlkem768Seed = toB64u(seed);
      return { publicKeyJwk: pub, mlKemPublicKey, privateKeyJwk, keyId: await keyIdOf(pub, mlKemPublicKey) };
    } finally {
      wipe(seed);
    }
  }
  /** New HYBRID release key pair: P-256 + ML-KEM-768 (the default for new keys from December 2026). */
  const generateHybridPartyKeyPair = () => generatePartyKeyPair({ hybrid: true });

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
      const mlKemPublicKey = key.mlKemPublicKey || undefined;
      return { priv: key.privateKey, keyId: await keyIdOf(key.publicKeyJwk, mlKemPublicKey), mlKemSeed: key.mlKemSeed || null };
    }
    if (!key || typeof key.d !== 'string') throw new Error('not a release private key');
    const priv = await subtle.importKey('jwk', { crv: 'P-256', kty: 'EC', x: key.x, y: key.y, d: key.d, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    if (key.mlkem768 !== undefined || key.mlkem768Seed !== undefined) {
      if (typeof key.mlkem768Seed !== 'string' || !MLKEM_SEED_RE.test(key.mlkem768Seed)) throw new Error('hybrid release key is missing its ML-KEM-768 seed');
      return { priv, keyId: await keyIdOf(key, key.mlkem768), mlKemSeed: key.mlkem768Seed };
    }
    return { priv, keyId: await keyIdOf(key), mlKemSeed: null };
  }

  /**
   * Open an encrypted share addressed to me (recipient) with my private key (a private JWK,
   * or a device key { privateKey: CryptoKey, publicKeyJwk }). Returns the plain share
   * ({ v, threshold, x, y }) in fulfillmentCustody's format. Secret: never send it.
   */
  async function openShare(encrypted, privateKeyJwk, { recipient, condition } = {}) {
    const subtle = webCrypto().subtle;
    const hybrid = Boolean(encrypted && encrypted.v === HYBRID_SHARE_VERSION);
    if (hybrid) {
      if (!sameKeys(encrypted, HYBRID_SHARE_KEYS) || encrypted.alg !== HYBRID_SHARE_ALG || !HEXN(MLKEM_CT_BYTES * 2).test(encrypted.kemCt)) throw new Error('not a release share');
    } else if (!sameKeys(encrypted, SHARE_KEYS) || encrypted.alg !== ORACLE_SHARE_ALG || encrypted.v !== ORACLE_SHARE_VERSION) throw new Error('not a release share');
    if (![ORACLE_SHARE_PURPOSE, RELOCKED_PURPOSE].includes(encrypted.purpose)) throw new Error('not a release share');
    if (encrypted.recipient !== recipient) throw new Error('this share is locked to the other party');
    if (encrypted.condition !== String(condition).toUpperCase()) throw new Error('this share is for a different gift');
    const { priv, keyId: myKeyId, mlKemSeed } = await privateKeyOf(privateKeyJwk);
    if (encrypted.keyId !== myKeyId) throw new Error('this share was locked to a different key');
    const epk = await subtle.importKey('jwk', Object.assign(publicJwk(encrypted.epk), { ext: true }), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    let shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: epk }, priv, 256));
    let aad = shareAad({ condition: encrypted.condition, epk: publicJwk(encrypted.epk), keyId: encrypted.keyId, purpose: encrypted.purpose, recipient: encrypted.recipient, role: encrypted.role });
    if (hybrid) {
      if (!mlKemSeed) { wipe(shared); throw new Error('this share needs the ML-KEM-768 part of the release key'); }
      const seed = mlKemSeed instanceof Uint8Array ? mlKemSeed : fromB64u(mlKemSeed);
      const kemCt = fromHex(encrypted.kemCt);
      try {
        const kp = pq().ml_kem768.keygen(seed);
        const ssKem = new Uint8Array(pq().ml_kem768.decapsulate(kemCt, kp.secretKey));
        const ikm = hybridIkm(ssKem, shared);
        wipe(kp.secretKey, ssKem, shared, mlKemSeed instanceof Uint8Array ? null : seed);
        shared = ikm;
        aad = hybridAad({ condition: encrypted.condition, epk: publicJwk(encrypted.epk), kemCtHash: toHex(await sha256(kemCt)).toLowerCase(), keyId: encrypted.keyId, purpose: encrypted.purpose, recipient: encrypted.recipient, role: encrypted.role });
      } finally {
        wipe(kemCt);
      }
    }
    let plain;
    const salt = fromHex(encrypted.salt);
    const iv = fromHex(encrypted.iv);
    const ct = fromHex(encrypted.ciphertext);
    const tag = fromHex(encrypted.tag);
    const sealed = new Uint8Array(ct.length + tag.length);
    sealed.set(ct, 0);
    sealed.set(tag, ct.length);
    try {
      const key = await shareKey(shared, salt, aad, 'decrypt');
      plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8(canonicalize(aad)), tagLength: TAG_BYTES * 8 }, key, sealed));
    } catch (e) {
      throw new Error('share authentication failed (wrong key, wrong gift, or tampered)');
    } finally {
      wipe(shared, salt, iv, ct, tag, sealed);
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
  async function deriveLookupKeyId(key) {
    if (!key || typeof key !== 'object') return null;
    if (typeof key.keyId === 'string' && key.keyId) return key.keyId;
    const pub = key.publicKeyJwk || (key.kty === 'EC' ? key : null);
    if (!pub) return null;
    try {
      return await keyIdOf(pub, key.mlKemPublicKey || key.mlkem768 || undefined);
    } catch {
      return null;
    }
  }

  async function findEncryptedShareForParty(kit, { role = 'charity', key = null, keyId = null } = {}) {
    if (!kit || !Array.isArray(kit.oracleShares) || kit.oracleShares.length < 2) throw new Error('not a release kit');
    const primary = role === 'vendor' ? kit.oracleShares[0] : kit.oracleShares[1];
    const backupRole = role === 'vendor' ? 'vendor_backup' : 'charity_backup';
    const backups = Array.isArray(kit.backupShares)
      ? kit.backupShares.filter((s) => s && s.role === backupRole && s.recipient === role)
      : [];
    const targetKeyId = keyId || (await deriveLookupKeyId(key));
    if (targetKeyId) {
      if (primary && primary.keyId === targetKeyId) return primary;
      const matched = backups.find((s) => s.keyId === targetKeyId);
      if (matched) return matched;
    }
    return primary;
  }

  /** Unlock a party's primary or backup-officer encrypted share from a release kit. */
  async function unlockShare({ kit, privateKeyJwk, deviceKey, role = 'charity', keyId = null } = {}) {
    const key = deviceKey || privateKeyJwk;
    const encrypted = await findEncryptedShareForParty(kit, { role, key, keyId });
    return openShare(encrypted, key, { recipient: role, condition: kit.condition });
  }

  async function relockCharityHalf({ kit, charityDeviceKey, charityPrivateKeyJwk, vendorKey, keyId = null }) {
    if (!kit || !Array.isArray(kit.oracleShares) || !kit.oracleShares[1]) throw new Error('not a release kit');
    const key = charityDeviceKey || charityPrivateKeyJwk;
    const encrypted = await findEncryptedShareForParty(kit, { role: 'charity', key, keyId });
    const plain = await openShare(encrypted, key, { recipient: 'charity', condition: kit.condition });
    const y = fromHex(plain.y);
    try {
      return await encryptShare({ threshold: plain.threshold, x: plain.x, y }, { role: 'charity', recipient: 'vendor', publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey || undefined, purpose: RELOCKED_PURPOSE }, String(kit.condition).toUpperCase());
    } finally {
      wipe(y);
      plain.y = '';
    }
  }

  const relockCharityShareForVendor = relockCharityHalf;

  async function openFulfillment(envelope, key) {
    const subtle = webCrypto().subtle;
    const binding = {};
    for (const k of ['amountDrops', 'condition', 'destination', 'destinationTag', 'needId', 'purpose', 'v']) binding[k] = envelope[k];
    const aesKey = await subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt']);
    const iv = fromHex(envelope.iv);
    const ct = fromHex(envelope.ciphertext);
    const tag = fromHex(envelope.tag);
    const sealed = new Uint8Array(ct.length + tag.length);
    sealed.set(ct, 0);
    sealed.set(tag, ct.length);
    try {
      return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8(canonicalize(binding)), tagLength: TAG_BYTES * 8 }, aesKey, sealed));
    } catch (e) {
      throw new Error('envelope authentication failed (wrong shares, wrong gift, or tampered)');
    } finally {
      wipe(iv, ct, tag, sealed);
    }
  }

  /**
   * The vendor's own machine: open the vendor share and the re-locked charity half with the
   * vendor private key, rebuild the sealing key, open the envelope, and check that the
   * fulfillment derives exactly the expected condition (oracle-rules R36).
   * @param {{ kit: object, charityHalf: object, vendorPrivateKeyJwk: object, expectedBinding: object }} input
   * @returns {Promise<string>} fulfillment hex (uppercase). Secret until it is on the ledger.
   */
  async function recoverFulfillmentAsVendor({ kit, charityHalf, vendorPrivateKeyJwk, expectedBinding, keyId = null }) {
    const binding = donorGiftBinding(expectedBinding);
    if (!kit || !kit.sealedEnvelope || !Array.isArray(kit.oracleShares)) throw new Error('not a release kit');
    for (const k of Object.keys(binding)) if (kit.sealedEnvelope[k] !== binding[k]) throw new Error('the release kit does not match this gift (' + k + ')');
    const vendorEncrypted = await findEncryptedShareForParty(kit, { role: 'vendor', key: vendorPrivateKeyJwk, keyId });
    const vendorShare = await openShare(vendorEncrypted, vendorPrivateKeyJwk, { recipient: 'vendor', condition: binding.condition });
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


  // ---------- client-side release-key verification (H2): XRPL account signatures ----------
  /*
   * The donor's browser re-checks every release key before it encrypts a share to it, from
   * public data only, so it never has to trust the VeriChar API:
   *   - the key id is recomputed from the served public key(s) (P-256 and, for hybrid keys,
   *     ML-KEM-768), so a swapped key cannot keep an old id;
   *   - the key statement { address, keyId, kind, needId, network, role, v } (exactly
   *     partyKeys.keyStatement) must be signed by the expected XRPL account: either a plain
   *     wallet signature (ripple-keypairs format: secp256k1 over SHA-512Half, or Ed25519) or
   *     the Xaman-signed SignIn memo blob (TxnSignature over "STX\0" + the blob's signing
   *     fields; the only memo must be the canonical statement);
   *   - the signing public key must derive to that account (master key; same honest limit as
   *     walletProof.js: regular keys and signer lists cannot make these statements);
   *   - the vendor's account must be the need's vendor (the escrow Destination the donor's own
   *     wallet pays) and the charity's account must be a different account.
   * Unsigned keys (legacy 'charity_wallet_session' registrations) are refused.
   */
  const XRPL_ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
  async function base58check(payload) {
    const check = (await sha256(await sha256(payload))).slice(0, 4);
    const bytes = new Uint8Array(payload.length + 4);
    bytes.set(payload, 0);
    bytes.set(check, payload.length);
    let zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;
    const digits = [];
    for (let i = zeros; i < bytes.length; i += 1) {
      let carry = bytes[i];
      for (let j = 0; j < digits.length; j += 1) { carry += digits[j] << 8; digits[j] = carry % 58; carry = Math.floor(carry / 58); }
      while (carry > 0) { digits.push(carry % 58); carry = Math.floor(carry / 58); }
    }
    let out = XRPL_ALPHABET[0].repeat(zeros);
    for (let i = digits.length - 1; i >= 0; i -= 1) out += XRPL_ALPHABET[digits[i]];
    return out;
  }
  const XRPL_PUBLIC_KEY_RE = /^(02|03|ED)[0-9A-F]{64}$/;
  /** XRPL account id bytes (RIPEMD160(SHA-256(public key))) of a 33-byte public key (hex). */
  async function accountIdOf(publicKeyHex) {
    const pk = String(publicKeyHex || '').toUpperCase();
    if (!XRPL_PUBLIC_KEY_RE.test(pk)) throw new Error('malformed_public_key');
    return new Uint8Array(pq().ripemd160(await sha256(fromHex(pk))));
  }
  /** Classic XRPL address of a public key (same as xrpl.js deriveAddress). */
  async function deriveXrplAddress(publicKeyHex) {
    const id = await accountIdOf(publicKeyHex);
    const payload = new Uint8Array(21);
    payload.set(id, 1);
    return base58check(payload);
  }
  /** ripple-keypairs verify(): Ed25519 over the message, or secp256k1 (DER) over SHA-512Half(message). */
  function verifyXrplSignature(messageBytes, signatureHex, publicKeyHex) {
    const lib = pq();
    const pk = String(publicKeyHex || '').toUpperCase();
    const sig = String(signatureHex || '').toUpperCase();
    if (!XRPL_PUBLIC_KEY_RE.test(pk) || !/^([0-9A-F]{2}){8,72}$/.test(sig)) return false;
    try {
      if (pk.startsWith('ED')) return lib.ed25519.verify(fromHex(sig), messageBytes, fromHex(pk.slice(2)), { zip215: false }) === true;
      const half = lib.sha512(messageBytes).slice(0, 32);
      return lib.secp256k1.verify(lib.secp256k1.Signature.fromDER(sig), half, fromHex(pk)) === true;
    } catch (e) {
      return false;
    }
  }

  /*
   * Minimal XRPL binary reader for the SignIn pseudo transaction Xaman signs (never a ledger
   * transaction). It walks the canonical field encoding (xrpl.org "Binary Format"), collects
   * Account, SigningPubKey, TxnSignature, TransactionType and the memos, and rebuilds the
   * signing bytes: "STX\0" followed by the blob with the TxnSignature field removed (the
   * only non-signing field a single-signed SignIn carries; Signers is refused). Unknown field
   * types fail closed. The tests check the result byte-for-byte against xrpl.encodeForSigning.
   */
  const FIXED_TYPE_BYTES = { 1: 2, 2: 4, 3: 8, 4: 16, 5: 32, 16: 1, 17: 20, 20: 12, 21: 24 };
  function parseSignInBlob(blobHex) {
    if (typeof blobHex !== 'string' || !/^([0-9A-Fa-f]{2}){40,4096}$/.test(blobHex)) throw new Error('missing_signature');
    const b = fromHex(blobHex);
    let pos = 0;
    const need = (n) => { if (pos + n > b.length) throw new Error('undecodable_signature'); };
    function header() {
      need(1);
      const first = b[pos]; pos += 1;
      let type = first >> 4;
      let field = first & 15;
      if (type === 0) { need(1); type = b[pos]; pos += 1; }
      if (field === 0) { need(1); field = b[pos]; pos += 1; }
      return { type, field };
    }
    function vlLength() {
      need(1);
      const b1 = b[pos]; pos += 1;
      if (b1 <= 192) return b1;
      if (b1 <= 240) { need(1); const b2 = b[pos]; pos += 1; return 193 + ((b1 - 193) << 8) + b2; }
      if (b1 <= 254) { need(2); const b2 = b[pos]; const b3 = b[pos + 1]; pos += 2; return 12481 + ((b1 - 241) << 16) + (b2 << 8) + b3; }
      throw new Error('undecodable_signature');
    }
    const out = { memos: [], hasSigners: false, transactionType: null, account: null, signingPubKey: null, txnSignature: null, cut: null };
    function readValue(type, depth, inMemo) {
      if (FIXED_TYPE_BYTES[type]) { need(FIXED_TYPE_BYTES[type]); const v = b.slice(pos, pos + FIXED_TYPE_BYTES[type]); pos += FIXED_TYPE_BYTES[type]; return v; }
      if (type === 6) { need(1); const n = (b[pos] & 0x80) ? 48 : ((b[pos] & 0x20) ? 33 : 8); need(n); pos += n; return null; }
      if (type === 7 || type === 8 || type === 19) { const n = vlLength(); need(n); const v = b.slice(pos, pos + n); pos += n; return v; }
      if (type === 14) { readFields(depth + 1, 0xE1, inMemo); return null; }
      if (type === 15) { readFields(depth + 1, 0xF1, inMemo); return null; }
      throw new Error('undecodable_signature');
    }
    function readFields(depth, endMarker, inMemo) {
      if (depth > 6) throw new Error('undecodable_signature');
      while (pos < b.length) {
        if (endMarker !== null && b[pos] === endMarker) { pos += 1; return; }
        const start = pos;
        const { type, field } = header();
        if (type === 15 && field === 3) out.hasSigners = true;
        const memoObject = depth >= 1 && type === 14 && field === 10;
        if (memoObject) out.memos.push({});
        const value = readValue(type, depth, inMemo || memoObject);
        if (depth === 0) {
          if (type === 1 && field === 2) out.transactionType = (value[0] << 8) | value[1];
          if (type === 8 && field === 1) out.account = value;
          if (type === 7 && field === 3) out.signingPubKey = toHex(value);
          if (type === 7 && field === 4) { out.txnSignature = toHex(value); out.cut = [start, pos]; }
        } else if (inMemo && type === 7 && field === 12 && out.memos.length) {
          out.memos[out.memos.length - 1].memoType = toHex(value);
        } else if (inMemo && type === 7 && field === 13 && out.memos.length) {
          out.memos[out.memos.length - 1].memoData = toHex(value);
        } else if (inMemo && type === 7 && field === 14 && out.memos.length) {
          out.memos[out.memos.length - 1].memoFormat = toHex(value);
        }
      }
      if (endMarker !== null) throw new Error('undecodable_signature');
    }
    readFields(0, null, false);
    if (!out.cut) throw new Error('missing_signature');
    const signing = new Uint8Array(4 + b.length - (out.cut[1] - out.cut[0]));
    signing.set([0x53, 0x54, 0x58, 0x00], 0);
    signing.set(b.slice(0, out.cut[0]), 4);
    signing.set(b.slice(out.cut[1]), 4 + out.cut[0]);
    out.signingBytes = signing;
    return out;
  }

  /**
   * Check a Xaman-signed SignIn blob in the browser (same checks as
   * xamanSignIn.verifySignedMemoBlob on the server). @returns {Promise<{ valid, reason, address?, publicKey? }>}
   */
  const XAMAN_SIGNIN_MEMO_TYPE = toHex(utf8('xaman-signin'));
  function isXamanSignInMemo(memo, payloadUuid) {
    if (!memo || typeof payloadUuid !== 'string' || !UUID_RE.test(payloadUuid.toLowerCase())) return false;
    if (String(memo.memoType || '').toUpperCase() !== XAMAN_SIGNIN_MEMO_TYPE) return false;
    const raw = String(memo.memoData || '');
    if (!/^[0-9A-Fa-f]+$/.test(raw) || raw.length % 2 !== 0) return false;
    const decoded = new TextDecoder().decode(fromHex(raw)).toLowerCase();
    if (!UUID_RE.test(decoded)) return false;
    return decoded === payloadUuid.toLowerCase();
  }

  async function verifySignInMemoBlob(blobHex, { message, address, payloadUuid } = {}) {
    const invalid = (reason) => ({ valid: false, reason });
    if (typeof message !== 'string' || !message) return invalid('missing_message');
    let tx;
    try { tx = parseSignInBlob(blobHex); } catch (e) { return invalid(e.message === 'missing_signature' ? 'missing_signature' : 'undecodable_signature'); }
    // TransactionType is absent in a SignIn pseudo transaction; any real type is refused.
    if (tx.transactionType !== null) return invalid('not_signin');
    if (!tx.signingPubKey || !XRPL_PUBLIC_KEY_RE.test(tx.signingPubKey) || !tx.txnSignature) return invalid('missing_signature');
    if (tx.hasSigners) return invalid('multisign_not_supported');
    if (!verifyXrplSignature(tx.signingBytes, tx.txnSignature, tx.signingPubKey)) return invalid('bad_signature');
    const derived = await deriveXrplAddress(tx.signingPubKey);
    const id = await accountIdOf(tx.signingPubKey);
    if (!tx.account || toHex(tx.account) !== toHex(id)) return invalid('not_master_key');
    if (address !== undefined && address !== derived) return invalid('signer_mismatch');
    if (tx.memos.length < 1 || tx.memos.length > 2) return invalid('challenge_mismatch');
    const expectedData = toHex(utf8(message));
    const isChallenge = (memo) => String(memo.memoType || '').toUpperCase() !== XAMAN_SIGNIN_MEMO_TYPE
      && String(memo.memoData || '') === expectedData;
    const isXaman = (memo) => memo.memoFormat === undefined && isXamanSignInMemo(memo, payloadUuid);
    // One legacy challenge memo, or exactly one challenge memo and one bound xaman-signin memo in either order.
    if (tx.memos.length === 1) {
      if (!isChallenge(tx.memos[0])) return invalid('challenge_mismatch');
    } else {
      const [a, b] = tx.memos;
      if (!((isChallenge(a) && isXaman(b)) || (isXaman(a) && isChallenge(b)))) return invalid('challenge_mismatch');
    }
    return { valid: true, reason: null, address: derived, publicKey: tx.signingPubKey, signature: tx.txnSignature };
  }

  /** The release-key statement a party's XRPL account signs (byte-identical to partyKeys.keyStatement). */
  function releaseKeyStatement({ needId, role, address, keyId, network }) {
    const n = typeof needId === 'string' ? needId.toLowerCase() : '';
    if (!UUID_RE.test(n)) throw new Error('needId must be a UUID');
    if (!ROLES.includes(role)) throw new Error('role must be vendor or charity');
    if (typeof address !== 'string' || !CLASSIC_RE.test(address)) throw new Error('address must be a classic XRPL address');
    if (typeof keyId !== 'string' || !/^[0-9a-f]{64}$/.test(keyId)) throw new Error('keyId must be SHA-256 hex');
    if (network !== 'testnet' && network !== 'mainnet') throw new Error('network must be testnet or mainnet');
    return { address, keyId, kind: KEY_STATEMENT_KIND, needId: n, network, role, v: 1 };
  }

  /**
   * Verify one registered release key record (as GET /v1/custody/needs/:id/release-keys
   * serves it) against the expected need, role, network and (optionally) account.
   * @returns {Promise<{ keyId: string, address: string, hybrid: boolean, attestation: string }>} or throws
   */
  async function verifyReleaseKeyRecord(rec, { needId, role, network, expectedAddress } = {}) {
    const fail = (code) => { const e = new Error('release_key_unverified: ' + role + ' ' + code); e.code = code; e.role = role; throw e; };
    if (!rec || typeof rec !== 'object') fail('missing');
    if (rec.role !== undefined && rec.role !== role) fail('wrong_role');
    let keyId;
    try { keyId = await keyIdOf(rec.publicKeyJwk, rec.mlKemPublicKey === undefined ? undefined : rec.mlKemPublicKey); } catch (e) { fail('malformed_key'); }
    if (rec.keyId !== keyId) fail('key_id_mismatch');
    if (typeof rec.signerAddress !== 'string' || !CLASSIC_RE.test(rec.signerAddress)) fail('malformed_address');
    if (expectedAddress !== undefined && rec.signerAddress !== expectedAddress) fail('wrong_account');
    const statement = releaseKeyStatement({ needId, role, address: rec.signerAddress, keyId, network });
    const message = canonicalize(statement);
    if (rec.attestation === 'wallet_signature' || rec.attestation === undefined) {
      if (!XRPL_PUBLIC_KEY_RE.test(String(rec.signerPublicKey || '').toUpperCase())) fail('unsigned');
      if (await deriveXrplAddress(rec.signerPublicKey) !== rec.signerAddress) fail('address_mismatch');
      if (!verifyXrplSignature(utf8(message), rec.signature, rec.signerPublicKey)) fail('bad_signature');
    } else if (rec.attestation === 'xaman_signin_memo') {
      const checked = await verifySignInMemoBlob(rec.signedBlob, { message, address: rec.signerAddress, payloadUuid: rec.payloadUuid });
      if (!checked.valid) fail(checked.reason);
    } else {
      fail('unsigned'); // e.g. legacy 'charity_wallet_session': no wallet signature to check
    }
    return { keyId, address: rec.signerAddress, hybrid: isHybridKey(rec), attestation: rec.attestation || 'wallet_signature' };
  }

  /**
   * H2: verify BOTH release keys of a need in the donor's browser. keys = { vendor, charity }
   * records; need = { id, vendorAddress }. Throws release_key_unverified on any problem.
   */
  async function verifyPartyKeys(keys, { need, network } = {}) {
    if (!need || !keys) throw new Error('release_key_unverified: missing need or keys');
    const vendor = await verifyReleaseKeyRecord(keys.vendor, { needId: need.id, role: 'vendor', network, expectedAddress: need.vendorAddress });
    const charity = await verifyReleaseKeyRecord(keys.charity, { needId: need.id, role: 'charity', network });
    if (charity.address === vendor.address) throw new Error('release_key_unverified: the vendor and the charity must be different accounts');
    return { vendor, charity, postQuantum: vendor.hybrid && charity.hybrid };
  }

  /** Verify both keys client-side, then make the release lock (what donate.html calls). */
  async function createVerifiedReleaseKit({ need, keys, network, requirePostQuantum = false } = {}) {
    const verified = await verifyPartyKeys(keys, { need: { id: need && need.id, vendorAddress: need && need.vendorAddress }, network });
    const kit = await createReleaseKit({ need, keys, requirePostQuantum });
    return Object.assign(kit, { verifiedKeys: verified });
  }

  // ---------- charity device vault (browser only: IndexedDB + WebAuthn) ----------
  /*
   * LEGACY, read-only. New release keys are never made here: they are created and kept
   * encrypted in the account's zero-knowledge key vault (keyVault.js, Settings & Privacy), and the
   * server accepts only keyProtection 'zk_vault' for new registrations. This remains only so a
   * gift locked EARLIER to a device key (a non-extractable CryptoKey in IndexedDB, opened after
   * WebAuthn user verification) can still be released from that browser. If that browser's data
   * is cleared, such a gift can only be refunded after CancelAfter.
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

  // ---------- ciphertext-only release kit backup & embedded WebView guard ----------
  const BACKUP_FORMAT = 'verichar/release-kit-backup/v1';
  const FORBIDDEN_BACKUP_KEYS = new Set([
    'preimage', 'fulfillment', 'sealingKey', 'sealing_key',
    'privateKey', 'privateKeyJwk', 'private_key', 'seed', 'secret',
    'mlKemSeed', 'ml_kem_seed', 'plainShare', 'plain_share', 'd',
  ]);

  function assertNoPlaintextSecrets(value, path = 'backup') {
    if (!value || typeof value !== 'object') return;
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) assertNoPlaintextSecrets(value[i], path + '[' + i + ']');
      return;
    }
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_BACKUP_KEYS.has(k)) throw new Error('release_kit_backup_contains_secret: ' + path + '.' + k);
      assertNoPlaintextSecrets(v, path + '.' + k);
    }
  }

  function backupFilenameForCondition(condition) {
    const c = String(condition || '').toUpperCase();
    if (!CONDITION_RE.test(c)) throw new Error('condition must be a PREIMAGE-SHA-256 condition');
    return 'verichar-release-kit-backup-' + c.slice(0, 16).toLowerCase() + '.json';
  }

  /**
   * Build a deterministic, ciphertext-only local backup bundle for a sealed release kit so an
   * API or database outage cannot strand an in-flight delivery before CancelAfter.
   * Refuses any object containing plaintext secret fields.
   */
  function buildReleaseKitBackup(kit, meta = {}) {
    if (!kit || typeof kit !== 'object') throw new Error('release_kit_missing');
    assertNoPlaintextSecrets(kit, 'kit');
    const c = String(kit.condition || (kit.sealedEnvelope && kit.sealedEnvelope.condition) || '').toUpperCase();
    if (!CONDITION_RE.test(c)) throw new Error('condition must be a PREIMAGE-SHA-256 condition');
    const envelope = kit.sealedEnvelope;
    if (!envelope || typeof envelope !== 'object' || !Array.isArray(kit.oracleShares) || kit.oracleShares.length !== 2) {
      throw new Error('release_kit_incomplete');
    }
    const gift = kit.gift && typeof kit.gift === 'object' ? kit.gift : {};
    const needId = String(meta.needId || gift.needId || envelope.needId || '').toLowerCase();
    if (!UUID_RE.test(needId)) throw new Error('needId must be a UUID');
    const destination = String(meta.destination || gift.destination || envelope.destination || '');
    if (!CLASSIC_RE.test(destination)) throw new Error('destination must be a classic XRPL address');
    const destinationTag = meta.destinationTag ?? gift.destinationTag ?? envelope.destinationTag;
    const amountDrops = String(meta.amountDrops ?? gift.amountDrops ?? envelope.amountDrops ?? '');
    const backup = {
      format: BACKUP_FORMAT,
      version: 1,
      exportedAt: typeof meta.exportedAt === 'string' && meta.exportedAt ? meta.exportedAt : null,
      condition: c,
      needId,
      destination,
      destinationTag,
      amountDrops,
      sealedEnvelope: JSON.parse(canonicalize(envelope)),
      oracleShares: JSON.parse(canonicalize(kit.oracleShares)),
      ...(Array.isArray(kit.backupShares) && kit.backupShares.length ? { backupShares: JSON.parse(canonicalize(kit.backupShares)) } : {}),
      charityHalf: kit.charityHalf ? JSON.parse(canonicalize(kit.charityHalf)) : null,
      metadata: {
        network: typeof (meta.network || kit.network) === 'string' ? (meta.network || kit.network) : null,
        note: 'Ciphertext-only release kit backup. Contains no plaintext preimage, fulfillment, sealing key, or private key.',
      },
    };
    assertNoPlaintextSecrets(backup, 'backup');
    return backup;
  }

  const IN_APP_WEBVIEW_RE = /(?:FBAN|FBAV|FB_IAB|Instagram|Twitter|Line\/|MicroMessenger|TikTok|BytedanceWebview|Snapchat|LinkedInApp|;\s*wv\))/i;

  /**
   * True when the user-agent string looks like an embedded in-app WebView (Facebook, Instagram,
   * X/Twitter, Line, Android WebView, etc.) where Web Crypto / WebAuthn / downloads can be
   * restricted. Standard Safari, Chrome, Firefox, and Edge return false.
   */
  function isEmbeddedInAppWebView(userAgent) {
    if (typeof userAgent !== 'string' || !userAgent.trim()) return false;
    return IN_APP_WEBVIEW_RE.test(userAgent);
  }

  return {
    KIT_VERSION,
    ENVELOPE_VERSION,
    ENVELOPE_PURPOSE,
    ORACLE_SHARE_ALG,
    HYBRID_SHARE_ALG,
    HYBRID_SHARE_VERSION,
    MLKEM_ALG,
    ORACLE_SHARE_PURPOSE,
    RELOCKED_PURPOSE,
    ROLES,
    CONDITION_RE,
    canonicalize,
    toHex,
    fromHex,
    splitSecret,
    reconstructSecret,
    combineShares,
    gfMul,
    gfDiv,
    conditionFromPreimage,
    fulfillmentMatchesCondition,
    donorGiftBinding,
    keyIdOf,
    keyIdOfKey,
    isHybridKey,
    mlKemPublicKeyOf,
    toB64u,
    fromB64u,
    publicJwk,
    checkPartyKeys,
    createReleaseKit,
    checkReleaseKitShape,
    checkCharityHalfShape,
    generatePartyKeyPair,
    generateHybridPartyKeyPair,
    generateDeviceKeyPair,
    releaseKeyStatement,
    deriveXrplAddress,
    verifyXrplSignature,
    parseSignInBlob,
    verifySignInMemoBlob,
    verifyReleaseKeyRecord,
    verifyPartyKeys,
    createVerifiedReleaseKit,
    charityDevice,
    vendorDevice,
    openShare,
    unlockShare,
    relockCharityHalf,
    relockCharityShareForVendor,
    recoverFulfillmentAsVendor,
    BACKUP_FORMAT,
    assertNoPlaintextSecrets,
    backupFilenameForCondition,
    buildReleaseKitBackup,
    isEmbeddedInAppWebView,
  };
}));
