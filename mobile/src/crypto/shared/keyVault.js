/*
 * VeriChar account-bound ZERO-KNOWLEDGE encrypted key vault (client side).
 * One file, two homes like releaseKit.js: browsers load it as
 * /assets/verichar-key-vault.js (scripts/publish-static-site.sh copies it, pages pin it with
 * SRI) and Node loads it with require() for the tests. Native Web Crypto + vendored @noble
 * Argon2id (verichar-pq.js, pinned with SRI).
 *
 * What it protects: each user's release key (P-256 + ML-KEM-768, releaseKit hybrid key) and
 * any later rotated keys. The vault plaintext never leaves the device unencrypted:
 *
 *   passcode --Argon2id (RFC 9106, m=19456 KiB, t=2, p=1, 16-byte CSPRNG salt)--> 32-byte master
 *     (backward compatible with legacy PBKDF2-SHA-256 >= 600,000 iterations vaults)
 *   master --HKDF-SHA-256 info "verichar/vault-key/v1"-->     vaultKey      (AES-256-GCM, non-extractable; NEVER leaves the device)
 *   master --HKDF-SHA-256 info "verichar/auth-verifier/v1"--> authVerifier  (32 bytes; sent to VeriChar, which stores only peppered scrypt(authVerifier))
 *   random 32-byte DEK --AES-256-GCM--> vault ciphertext (AAD binds account id, purpose, versions)
 *   DEK wrapped once per unlock "slot":
 *     passcode slot:      AES-256-GCM under vaultKey
 *     webauthn_prf slot:  AES-256-GCM under HKDF(PRF output, salt = prfSalt, info "verichar/vault-prf-kek/v1")
 *     recovery slot:      AES-256-GCM under HKDF(256-bit offline Recovery Key, salt = recoverySalt, info "verichar/vault-recovery-kek/v1")
 *
 * WebAuthn PRF (H1 + M5): a synced passkey (Face ID / fingerprint / device PIN) evaluates the
 * PRF extension (extensions.prf.eval.first = 32-byte salt) inside the authenticator, with
 * userVerification 'required' and attestation 'none'. The 32-byte PRF output only exists in
 * this page's memory after a fresh, user-verified ceremony, so the key is protected
 * CRYPTOGRAPHICALLY (not by a UI check), syncs with the passkey across the user's devices and
 * survives browser wipes; the passcode slot and optional offline Recovery Kit are fallbacks.
 * VeriChar never receives the PRF output, the passcode, the Recovery Key, the DEK, the vault
 * key, a private key, or any biometric data (Illinois BIPA: biometric matching happens only
 * inside the user's own device).
 *
 * Honest limits: JavaScript cannot guarantee memory wiping (typed arrays are overwritten best
 * effort inside try/finally blocks, and createMemoryVaultSession auto-locks on idle/pagehide).
 * A script running on the page while the vault is unlocked could use the key; the per-page CSP
 * with script hashes (render.yaml, H3) and HttpOnly session cookies are the defense for that.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.VeriCharKeyVault = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const VAULT_VERSION = 1;
  const PBKDF2_ITERATIONS = 600000;
  const ARGON2ID_VERSION = 19;
  const ARGON2ID_MEMORY_KIB = 19456;
  const ARGON2ID_MIN_MEMORY_KIB = 19456;
  const ARGON2ID_MAX_MEMORY_KIB = 262144;
  const ARGON2ID_ITERATIONS = 2;
  const ARGON2ID_MIN_ITERATIONS = 2;
  const ARGON2ID_MAX_ITERATIONS = 10;
  const ARGON2ID_PARALLELISM = 1;
  const ARGON2ID_MAX_PARALLELISM = 4;
  const SALT_BYTES = 16;
  const DEK_BYTES = 32;
  const IV_BYTES = 12;
  const TAG_BYTES = 16;
  const PRF_SALT_BYTES = 32;
  const RECOVERY_KEY_BYTES = 32;
  const RECOVERY_SALT_BYTES = 16;
  const INFO_VAULT_KEY = 'verichar/vault-key/v1';
  const INFO_AUTH_VERIFIER = 'verichar/auth-verifier/v1';
  const INFO_PRF_KEK = 'verichar/vault-prf-kek/v1';
  const INFO_RECOVERY_KEK = 'verichar/vault-recovery-kek/v1';
  const MIN_PASSCODE_LENGTH = 12;
  const LEGACY_MIN_PASSCODE_LENGTH = 8;
  const DEFAULT_IDLE_LOCK_MS = 5 * 60 * 1000;

  function webCrypto() {
    const c = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
    if (!c || !c.subtle || typeof c.getRandomValues !== 'function') throw new Error('Web Crypto is not available on this device.');
    return c;
  }
  function kit() {
    const g = typeof globalThis !== 'undefined' ? globalThis : {};
    if (g.VeriCharReleaseKit) return g.VeriCharReleaseKit;
    if (typeof require === 'function') return require('./releaseKit.js');
    throw new Error('The VeriChar release kit is not loaded on this page.');
  }
  const utf8 = (t) => new TextEncoder().encode(t);
  const fromUtf8 = (b) => new TextDecoder().decode(b);
  const rand = (n) => { const out = new Uint8Array(n); webCrypto().getRandomValues(out); return out; };
  const wipe = (...arrays) => { for (const a of arrays) if (a && typeof a.fill === 'function') a.fill(0); };
  const b64u = (bytes) => kit().toB64u(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
  const unb64u = (text) => kit().fromB64u(text);
  const canonical = (v) => kit().canonicalize(v);
  const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

  const WEAK_PASSCODES = new Set([
    'password1234', 'password12345', 'qwertyuiopas', 'letmein12345', 'welcome12345',
    'verichar1234', '123456789012', '000000000000',
  ]);

  /**
   * Passcode policy: at least 12 characters for new passcodes (8 for legacy unlock),
   * not one repeated character, not a simple run, and not a common weak passphrase.
   */
  function checkPasscode(passcode, { legacy = false } = {}) {
    if (typeof passcode !== 'string') throw new Error('passcode_required');
    const p = passcode.normalize('NFKC');
    const minLen = legacy ? LEGACY_MIN_PASSCODE_LENGTH : MIN_PASSCODE_LENGTH;
    if (p.length < minLen) throw new Error('passcode_too_short');
    const lower = p.toLowerCase();
    if (/^(.)\1+$/.test(p)
      || '0123456789abcdefghijklmnopqrstuvwxyz'.includes(lower)
      || 'zyxwvutsrqponmlkjihgfedcba9876543210'.includes(lower)
      || WEAK_PASSCODES.has(lower)) {
      throw new Error('passcode_too_simple');
    }
    return p;
  }

  function pqLib() {
    const g = typeof globalThis !== 'undefined' ? globalThis : {};
    if (g.VeriCharPQ && g.VeriCharPQ.ml_kem768) return g.VeriCharPQ;
    if (typeof require === 'function') return require('./vendor/verichar-pq.js');
    throw new Error('The VeriChar post-quantum module (verichar-pq.js) is not loaded on this page.');
  }

  /**
   * Argon2id (default, RFC 9106) or legacy PBKDF2-SHA-256 -> HKDF-SHA-256:
   * returns { vaultKey (non-extractable AES-GCM), authVerifier (base64url, 32 bytes) }.
   */
  async function deriveSecrets(passcode, kdf = {}, { legacyPasscode = false } = {}) {
    const subtle = webCrypto().subtle;
    const alg = kdf.alg || 'PBKDF2';
    const saltBytes = typeof kdf.salt === 'string' ? unb64u(kdf.salt) : kdf.salt;
    if (!(saltBytes instanceof Uint8Array) || saltBytes.length !== SALT_BYTES) throw new Error('salt must be 16 bytes');
    const pw = utf8(checkPasscode(passcode, { legacy: legacyPasscode }));
    let master = null;
    try {
      if (alg === 'Argon2id') {
        const m = kdf.m; const t = kdf.t; const p = kdf.p;
        const okMem = Number.isInteger(m) && m >= ARGON2ID_MIN_MEMORY_KIB && m <= ARGON2ID_MAX_MEMORY_KIB;
        const okTime = Number.isInteger(t) && ((t >= ARGON2ID_MIN_ITERATIONS && t <= ARGON2ID_MAX_ITERATIONS) || (m >= 47104 && t >= 1 && t <= ARGON2ID_MAX_ITERATIONS));
        const okPar = Number.isInteger(p) && p >= 1 && p <= ARGON2ID_MAX_PARALLELISM;
        if (!okMem || !okTime || !okPar) throw new Error('kdf_too_weak');
        const pq = pqLib();
        if (typeof pq.argon2idAsync === 'function') {
          master = await pq.argon2idAsync(pw, saltBytes, { m, t, p, dkLen: 32, asyncTick: 10 });
        } else if (typeof pq.argon2id === 'function') {
          master = pq.argon2id(pw, saltBytes, { m, t, p, dkLen: 32 });
        } else {
          throw new Error('Argon2id is not available in verichar-pq.js.');
        }
      } else if (alg === 'PBKDF2') {
        const iterations = kdf.iterations === undefined ? PBKDF2_ITERATIONS : kdf.iterations;
        if (!Number.isInteger(iterations) || iterations < PBKDF2_ITERATIONS) throw new Error('kdf_too_weak');
        const base = await subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
        master = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' }, base, 256));
      } else {
        throw new Error('kdf_too_weak');
      }
      const hk = await subtle.importKey('raw', master, 'HKDF', false, ['deriveKey', 'deriveBits']);
      const vaultKey = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: utf8(INFO_VAULT_KEY) }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      const verifier = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: utf8(INFO_AUTH_VERIFIER) }, hk, 256));
      let authVerifier;
      try { authVerifier = b64u(verifier); } finally { wipe(verifier); }
      return { vaultKey, authVerifier };
    } finally {
      wipe(master, pw);
    }
  }

  /** New KDF parameters: Argon2id by default; pass { alg: 'PBKDF2', iterations } for legacy PBKDF2. */
  function newKdf(opts) {
    if (typeof opts === 'number') {
      return { alg: 'PBKDF2', hash: 'SHA-256', hkdf: 'HKDF-SHA-256', iterations: opts, salt: b64u(rand(SALT_BYTES)) };
    }
    if (opts && opts.alg === 'PBKDF2') {
      return { alg: 'PBKDF2', hash: 'SHA-256', hkdf: 'HKDF-SHA-256', iterations: opts.iterations || PBKDF2_ITERATIONS, salt: b64u(rand(SALT_BYTES)) };
    }
    const m = (opts && opts.m) || ARGON2ID_MEMORY_KIB;
    const t = (opts && opts.t) || ARGON2ID_ITERATIONS;
    const p = (opts && opts.p) || ARGON2ID_PARALLELISM;
    return { alg: 'Argon2id', v: ARGON2ID_VERSION, m, t, p, hkdf: 'HKDF-SHA-256', salt: b64u(rand(SALT_BYTES)) };
  }
  function newLegacyPbkdf2Kdf(iterations = PBKDF2_ITERATIONS) {
    return newKdf({ alg: 'PBKDF2', iterations });
  }

  function cloneKdf(kdf) {
    if (kdf.alg === 'Argon2id') {
      return { alg: 'Argon2id', v: kdf.v || ARGON2ID_VERSION, m: kdf.m, t: kdf.t, p: kdf.p, hkdf: kdf.hkdf || 'HKDF-SHA-256', salt: kdf.salt };
    }
    return { alg: kdf.alg, hash: kdf.hash, hkdf: kdf.hkdf, iterations: kdf.iterations, salt: kdf.salt };
  }

  async function prfKek(prfOutput, prfSalt) {
    const subtle = webCrypto().subtle;
    const owned = !(prfOutput instanceof Uint8Array);
    const out = owned ? new Uint8Array(prfOutput) : prfOutput;
    if (out.length !== 32) { if (owned) wipe(out); throw new Error('prf_output_invalid'); }
    let saltBytes;
    try { saltBytes = typeof prfSalt === 'string' ? unb64u(prfSalt) : prfSalt; } catch { if (owned) wipe(out); throw new Error('prf_salt_invalid'); }
    if (!(saltBytes instanceof Uint8Array) || saltBytes.length !== PRF_SALT_BYTES) {
      if (owned) wipe(out);
      throw new Error('prf_salt_invalid');
    }
    try {
      const hk = await subtle.importKey('raw', out, 'HKDF', false, ['deriveKey']);
      return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: utf8(INFO_PRF_KEK) }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    } finally {
      if (owned) wipe(out);
    }
  }

  async function recoveryKek(recoveryBytes, recoverySalt) {
    const subtle = webCrypto().subtle;
    const raw = recoveryBytes instanceof Uint8Array ? recoveryBytes : new Uint8Array(recoveryBytes);
    if (raw.length !== RECOVERY_KEY_BYTES) throw new Error('invalid_recovery_key');
    const saltBytes = typeof recoverySalt === 'string' ? unb64u(recoverySalt) : recoverySalt;
    if (!(saltBytes instanceof Uint8Array) || saltBytes.length !== RECOVERY_SALT_BYTES) throw new Error('invalid_recovery_salt');
    const hk = await subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: utf8(INFO_RECOVERY_KEK) }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function seal(key, plaintext, aadObject) {
    const iv = rand(IV_BYTES);
    const out = new Uint8Array(await webCrypto().subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(canonical(aadObject)), tagLength: TAG_BYTES * 8 }, key, plaintext));
    try {
      return { iv: b64u(iv), ct: b64u(out.subarray(0, out.length - TAG_BYTES)), tag: b64u(out.subarray(out.length - TAG_BYTES)) };
    } finally {
      wipe(iv, out);
    }
  }
  async function open(key, { iv, ct, tag }, aadObject) {
    const ctBytes = unb64u(ct);
    const tagBytes = unb64u(tag);
    const ivBytes = unb64u(iv);
    const joined = new Uint8Array(ctBytes.length + tagBytes.length);
    joined.set(ctBytes, 0);
    joined.set(tagBytes, ctBytes.length);
    try {
      return new Uint8Array(await webCrypto().subtle.decrypt({ name: 'AES-GCM', iv: ivBytes, additionalData: utf8(canonical(aadObject)), tagLength: TAG_BYTES * 8 }, key, joined));
    } catch (e) {
      throw new Error('vault_unlock_failed');
    } finally {
      wipe(ctBytes, tagBytes, ivBytes, joined);
    }
  }
  const slotAad = (accountId, kind, credentialId) => ({ accountId, credentialId: credentialId || null, kind, purpose: 'verichar/vault-dek', v: VAULT_VERSION });
  const dataAad = (accountId, record) => ({ accountId, keyVersion: record.keyVersion, purpose: 'verichar/key-vault', v: VAULT_VERSION, vaultVersion: record.vaultVersion });
  async function aesKey(raw) { return webCrypto().subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']); }

  /** The newest key in a payload as { privateKeyJwk, publicKeyJwk, mlKemPublicKey, keyId, keyVersion }. */
  function currentKey(payload) {
    if (!payload || !Array.isArray(payload.keys) || !payload.keys.length) throw new Error('vault_has_no_key');
    return payload.keys.reduce((a, b) => (b.keyVersion > a.keyVersion ? b : a));
  }
  function publicKeysOf(entry) {
    const full = expandEntry(entry);
    return { keyId: full.keyId, p256: full.publicKeyJwk, mlKem768: full.mlKemPublicKey };
  }
  // Compact vault entries: only the secrets (P-256 x/y/d and the 64-byte ML-KEM-768 seed);
  // the ML-KEM public key is re-derived from the seed (FIPS 203 KeyGen is deterministic).
  // Keeps many rotated keys well under the API's 16 KiB request limit.
  async function newKeyEntry(keyVersion) {
    const k = await kit().generateHybridPartyKeyPair();
    const j = k.privateKeyJwk;
    return { keyVersion, createdAt: new Date().toISOString(), keyId: k.keyId, p256: { x: j.x, y: j.y, d: j.d }, mlKemSeed: j.mlkem768Seed };
  }
  function expandEntry(entry) {
    const seed = unb64u(entry.mlKemSeed);
    let kem;
    try {
      kem = pqLib().ml_kem768.keygen(seed);
      const mlKemPublicKey = b64u(kem.publicKey);
      const publicKeyJwk = { crv: 'P-256', kty: 'EC', x: entry.p256.x, y: entry.p256.y };
      return {
        keyVersion: entry.keyVersion, keyId: entry.keyId, publicKeyJwk, mlKemPublicKey,
        privateKeyJwk: { crv: 'P-256', d: entry.p256.d, kty: 'EC', x: entry.p256.x, y: entry.p256.y, mlkem768: mlKemPublicKey, mlkem768Seed: entry.mlKemSeed },
      };
    } finally {
      if (kem && kem.secretKey) wipe(kem.secretKey);
      wipe(seed);
    }
  }

  async function encryptPayload(record, dek, payload, accountId) {
    const pt = utf8(canonical(payload));
    try {
      const sealed = await seal(await aesKey(dek), pt, dataAad(accountId, record));
      return Object.assign(record, { iv: sealed.iv, ciphertext: sealed.ct, tag: sealed.tag });
    } finally { wipe(pt); }
  }

  /**
   * Create a vault with a fresh hybrid release key. Returns { record (server-safe), authVerifier,
   * kdf, dek, payload }. Keep dek in memory only to add a passkey or recovery slot right away, then wipe it.
   */
  async function createVault({ passcode, accountId, payload, iterations, kdf: givenKdf } = {}) {
    if (typeof accountId !== 'string' || !accountId) throw new Error('accountId required');
    // kdf: the account's registered passcode parameters (GET /v1/account/passcode/kdf), so one
    // passcode both unlocks the account (authVerifier) and opens the vault (vaultKey).
    const kdf = givenKdf ? cloneKdf(givenKdf) : (iterations !== undefined ? newKdf({ alg: 'PBKDF2', iterations }) : newKdf());
    const { vaultKey, authVerifier } = await deriveSecrets(passcode, kdf);
    const body = payload || { v: VAULT_VERSION, keys: [await newKeyEntry(1)] };
    const key = currentKey(body);
    const dek = rand(DEK_BYTES);
    const now = new Date().toISOString();
    const wrapped = await seal(vaultKey, dek, slotAad(accountId, 'passcode'));
    const record = {
      v: VAULT_VERSION, alg: 'AES-256-GCM', vaultVersion: 1, keyVersion: key.keyVersion, iv: '', ciphertext: '', tag: '', kdf,
      slots: [{ kind: 'passcode', iv: wrapped.iv, wrappedDek: wrapped.ct, tag: wrapped.tag }],
      publicKeys: publicKeysOf(key), createdAt: now, updatedAt: now,
    };
    await encryptPayload(record, dek, body, accountId);
    assertServerSafe(record);
    return { record, authVerifier, kdf, dek, payload: body };
  }

  /**
   * New vaults (Brianne's rule, Dec 28 2026): the vault opens ONLY with a passkey (WebAuthn PRF) or the
   * Vault Recovery Kit. The typed passcode stays a sign-in factor and never wraps the vault key.
   * Builds the release key and a random DEK on this device, with NO slot yet. The record is not
   * uploadable until addPrfSlot and addRecoverySlot have both run (the server requires at least one
   * PRF slot plus a recovery slot, and refuses any passcode slot). kdf is the account's public
   * passcode parameters, kept only as record metadata.
   */
  async function createVaultForPasskey({ accountId, kdf: givenKdf, payload } = {}) {
    if (typeof accountId !== 'string' || !accountId) throw new Error('accountId required');
    const kdf = givenKdf ? cloneKdf(givenKdf) : newKdf();
    const body = payload || { v: VAULT_VERSION, keys: [await newKeyEntry(1)] };
    const key = currentKey(body);
    const dek = rand(DEK_BYTES);
    const now = new Date().toISOString();
    const record = {
      v: VAULT_VERSION, alg: 'AES-256-GCM', vaultVersion: 1, keyVersion: key.keyVersion, iv: '', ciphertext: '', tag: '', kdf,
      slots: [], publicKeys: publicKeysOf(key), createdAt: now, updatedAt: now,
    };
    await encryptPayload(record, dek, body, accountId);
    return { record, dek, payload: body };
  }
  /**
   * Before the FIRST upload of a new vault, set vaultVersion back to 1 (the server requires a new
   * vault to start at 1) and re-seal the ciphertext, since vaultVersion is part of its AAD.
   */
  async function sealAsNewVault(record, { dek, payload, accountId } = {}) {
    if (!(dek instanceof Uint8Array) || !payload || typeof accountId !== 'string' || !accountId) throw new Error('reseal_params_required');
    const next = copy(record);
    next.vaultVersion = 1;
    await encryptPayload(next, dek, payload, accountId);
    assertServerSafe(next);
    return next;
  }
  const hasPasscodeSlot = (record) => Boolean(record && Array.isArray(record.slots) && record.slots.some((s) => s && s.kind === 'passcode'));
  /**
   * Legacy migration: drop the passcode slot so the passcode can never decrypt this vault again.
   * Call only after the vault has at least one PRF slot and a recovery slot. The ciphertext is
   * re-sealed for the new vaultVersion (vaultVersion is part of its AAD).
   */
  async function removePasscodeSlot(record, { dek, payload, accountId, targetVersion } = {}) {
    if (!(dek instanceof Uint8Array) || !payload || typeof accountId !== 'string' || !accountId) throw new Error('reseal_params_required');
    const prf = record.slots.filter((s) => s.kind === 'webauthn_prf').length;
    const recovery = record.slots.filter((s) => s.kind === 'recovery').length;
    if (!prf || !recovery) throw new Error('migration_needs_passkey_and_recovery');
    const next = copy(record);
    next.vaultVersion = Number.isInteger(targetVersion) && targetVersion >= 1 ? targetVersion : next.vaultVersion + 1;
    next.updatedAt = new Date().toISOString();
    next.slots = next.slots.filter((s) => s.kind !== 'passcode');
    await encryptPayload(next, dek, payload, accountId);
    assertServerSafe(next);
    return next;
  }
  async function decryptPayload(record, dek, accountId) {
    const pt = await open(await aesKey(dek), { iv: record.iv, ct: record.ciphertext, tag: record.tag }, dataAad(accountId, record));
    try { return JSON.parse(fromUtf8(pt)); } finally { wipe(pt); }
  }
  /** Unlock with the passcode (supports both Argon2id and legacy PBKDF2 vaults). Returns { payload, dek, authVerifier, needsKdfUpgrade }. */
  async function unlockWithPasscode(record, passcode, { accountId } = {}) {
    const { vaultKey, authVerifier } = await deriveSecrets(passcode, record.kdf, { legacyPasscode: true });
    const slot = record.slots.find((s) => s.kind === 'passcode');
    if (!slot) throw new Error('vault_unlock_failed');
    const dek = await open(vaultKey, { iv: slot.iv, ct: slot.wrappedDek, tag: slot.tag }, slotAad(accountId, 'passcode'));
    try {
      const payload = await decryptPayload(record, dek, accountId);
      return { payload, dek, authVerifier, needsKdfUpgrade: Boolean(record.kdf && record.kdf.alg !== 'Argon2id') };
    } catch (e) {
      wipe(dek);
      throw e;
    }
  }
  /** Unlock with a WebAuthn PRF output for one credential. Returns { payload, dek }. */
  async function unlockWithPrf(record, { prfOutput, credentialId, accountId }) {
    const slot = record.slots.find((s) => s.kind === 'webauthn_prf' && s.credentialId === credentialId);
    if (!slot) throw new Error('passkey_not_in_vault');
    const kek = await prfKek(prfOutput, slot.prfSalt);
    const dek = await open(kek, { iv: slot.iv, ct: slot.wrappedDek, tag: slot.tag }, slotAad(accountId, 'webauthn_prf', credentialId));
    try {
      return { payload: await decryptPayload(record, dek, accountId), dek };
    } catch (e) {
      wipe(dek);
      throw e;
    }
  }
  const bump = (record) => Object.assign(record, { vaultVersion: record.vaultVersion + 1, updatedAt: new Date().toISOString() });
  const copy = (r) => JSON.parse(JSON.stringify(r));

  /** Add a passkey (PRF) slot wrapping the same DEK. The ciphertext is re-sealed for the new version. */
  async function addPrfSlot(record, { dek, payload, prfOutput, credentialId, prfSalt, rpId, label, accountId }) {
    const next = bump(copy(record));
    next.slots = next.slots.filter((s) => s.credentialId !== credentialId);
    const kek = await prfKek(prfOutput, prfSalt);
    const wrapped = await seal(kek, dek, slotAad(accountId, 'webauthn_prf', credentialId));
    const slot = { kind: 'webauthn_prf', iv: wrapped.iv, wrappedDek: wrapped.ct, tag: wrapped.tag, credentialId, prfSalt: typeof prfSalt === 'string' ? prfSalt : b64u(prfSalt), rpId, createdAt: new Date().toISOString() };
    if (label) slot.label = String(label).slice(0, 64).replace(/[<>]/g, '');
    next.slots.push(slot);
    await encryptPayload(next, dek, payload, accountId);
    assertServerSafe(next);
    return next;
  }
  async function removePrfSlot(record, credentialId, { dek, payload, accountId } = {}) {
    if (!(dek instanceof Uint8Array) || !payload || typeof accountId !== 'string' || !accountId) {
      throw new Error('reseal_params_required');
    }
    const next = bump(copy(record));
    next.slots = next.slots.filter((s) => !(s.kind === 'webauthn_prf' && s.credentialId === credentialId));
    await encryptPayload(next, dek, payload, accountId);
    assertServerSafe(next);
    return next;
  }
  async function resealVault(record, { dek, payload, accountId }) {
    const next = copy(record);
    await encryptPayload(next, dek, payload, accountId);
    assertServerSafe(next);
    return next;
  }

  // ---------- Client-side Vault Recovery Kit (strict zero custody) ----------
  const RK_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 unambiguous chars (no 0/O/1/I)
  const RK_PREFIX = 'VC-RK1-';

  function encodeRecoveryBase32(bytes) {
    let bits = 0; let val = 0; let out = '';
    for (let i = 0; i < bytes.length; i += 1) {
      val = (val << 8) | bytes[i];
      bits += 8;
      while (bits >= 5) {
        out += RK_ALPHABET[(val >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) out += RK_ALPHABET[(val << (5 - bits)) & 31];
    return out;
  }
  function decodeRecoveryBase32(clean) {
    let bits = 0; let val = 0; const out = [];
    for (let i = 0; i < clean.length; i += 1) {
      const idx = RK_ALPHABET.indexOf(clean[i]);
      if (idx < 0) throw new Error('invalid_recovery_key');
      val = (val << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        out.push((val >>> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    return new Uint8Array(out);
  }
  const RK_CHECKSUM_BYTES = 3; // 24-bit SHA-512 checksum catches typos immediately before decryption
  const RK_CHECKSUM_DOMAIN = utf8('verichar/recovery-key-checksum/v1\u0000');
  function recoveryChecksum(keyBytes) {
    const input = new Uint8Array(RK_CHECKSUM_DOMAIN.length + keyBytes.length);
    input.set(RK_CHECKSUM_DOMAIN, 0);
    input.set(keyBytes, RK_CHECKSUM_DOMAIN.length);
    try {
      const digest = pqLib().sha512(input);
      const out = new Uint8Array(digest.subarray(0, RK_CHECKSUM_BYTES));
      wipe(digest);
      return out;
    } finally {
      wipe(input);
    }
  }
  /** Generate a 256-bit offline Recovery Key with 24-bit checksum (client-side only; never uploaded). */
  function generateRecoveryKey() {
    const bytes = rand(RECOVERY_KEY_BYTES);
    const csum = recoveryChecksum(bytes);
    const packed = new Uint8Array(RECOVERY_KEY_BYTES + RK_CHECKSUM_BYTES); // 35 bytes = 56 Base32 chars (14x4 groups)
    packed.set(bytes, 0);
    packed.set(csum, RECOVERY_KEY_BYTES);
    try {
      const raw = encodeRecoveryBase32(packed);
      const groups = raw.match(/.{1,4}/g).join('-');
      return { recoveryKey: RK_PREFIX + groups, bytes };
    } finally {
      wipe(csum, packed);
    }
  }
  /** Parse a printable Recovery Key string, verify its 24-bit checksum, and return its 32 raw bytes. */
  function parseRecoveryKey(text) {
    if (typeof text !== 'string') throw new Error('invalid_recovery_key');
    const norm = text.trim().toUpperCase().replace(/\s+/g, '');
    if (!norm.startsWith(RK_PREFIX)) throw new Error('invalid_recovery_key');
    const body = norm.slice(RK_PREFIX.length).replace(/-/g, '');
    if (body.length !== 56) throw new Error('invalid_recovery_key');
    const packed = decodeRecoveryBase32(body);
    if (packed.length !== RECOVERY_KEY_BYTES + RK_CHECKSUM_BYTES) { wipe(packed); throw new Error('invalid_recovery_key'); }
    const bytes = new Uint8Array(packed.subarray(0, RECOVERY_KEY_BYTES));
    const gotCsum = packed.subarray(RECOVERY_KEY_BYTES);
    const expCsum = recoveryChecksum(bytes);
    let diff = 0;
    for (let i = 0; i < RK_CHECKSUM_BYTES; i += 1) diff |= gotCsum[i] ^ expCsum[i];
    wipe(packed, expCsum);
    if (diff !== 0) { wipe(bytes); throw new Error('invalid_recovery_key'); }
    return bytes;
  }
  /**
   * Add (or replace) a client-side Recovery Kit slot wrapping the same DEK.
   * Returns { record, recoveryKey, recoveryId }. The recoveryKey is returned once so the user
   * can print or download it; VeriChar only ever receives the AES-256-GCM wrapped slot.
   */
  async function addRecoverySlot(record, { dek, payload, accountId, recoveryKey: givenKey } = {}) {
    const generated = givenKey ? { recoveryKey: givenKey, bytes: parseRecoveryKey(givenKey) } : generateRecoveryKey();
    const recoverySalt = rand(RECOVERY_SALT_BYTES);
    const idBytes = rand(8);
    const recoveryId = toHex(idBytes);
    try {
      const next = bump(copy(record));
      next.slots = next.slots.filter((s) => s.kind !== 'recovery');
      const kek = await recoveryKek(generated.bytes, recoverySalt);
      const wrapped = await seal(kek, dek, slotAad(accountId, 'recovery', recoveryId));
      next.slots.push({
        kind: 'recovery',
        id: recoveryId,
        recoverySalt: b64u(recoverySalt),
        iv: wrapped.iv,
        wrappedDek: wrapped.ct,
        tag: wrapped.tag,
        createdAt: new Date().toISOString(),
      });
      await encryptPayload(next, dek, payload, accountId);
      assertServerSafe(next);
      return { record: next, recoveryKey: generated.recoveryKey, recoveryId };
    } finally {
      wipe(generated.bytes, recoverySalt, idBytes);
    }
  }
  /** Unlock a vault using its offline Recovery Key. Returns { payload, dek }. */
  async function unlockWithRecoveryKey(record, recoveryKey, { accountId } = {}) {
    const slot = record && Array.isArray(record.slots) ? record.slots.find((s) => s.kind === 'recovery') : null;
    if (!slot) throw new Error('no_recovery_slot');
    const raw = parseRecoveryKey(recoveryKey);
    let dek = null;
    try {
      const kek = await recoveryKek(raw, slot.recoverySalt);
      dek = await open(kek, { iv: slot.iv, ct: slot.wrappedDek, tag: slot.tag }, slotAad(accountId, 'recovery', slot.id));
      const payload = await decryptPayload(record, dek, accountId);
      return { payload, dek };
    } catch (e) {
      if (dek) wipe(dek);
      throw e;
    } finally {
      wipe(raw);
    }
  }
  async function removeRecoverySlot(record, { dek, payload, accountId } = {}) {
    if (!(dek instanceof Uint8Array) || !payload || typeof accountId !== 'string' || !accountId) {
      throw new Error('reseal_params_required');
    }
    const next = bump(copy(record));
    next.slots = next.slots.filter((s) => s.kind !== 'recovery');
    await encryptPayload(next, dek, payload, accountId);
    assertServerSafe(next);
    return next;
  }
  /** Build a printable/downloadable plain-text Recovery Kit (generated 100% on the user's device). */
  function formatRecoveryKitText({ accountId, role, recoveryId, recoveryKey, keyId, createdAt } = {}) {
    return [
      'VERICHAR ZERO-KNOWLEDGE VAULT RECOVERY KIT',
      '==========================================',
      'Generated on your device: ' + (createdAt || new Date().toISOString()),
      'Account ID:               ' + (accountId || 'unknown'),
      'Account Role:             ' + (role || 'unknown'),
      'Release Key ID:           ' + (keyId || 'unknown'),
      'Recovery Slot ID:         ' + (recoveryId || 'unknown'),
      '',
      'RECOVERY KEY (KEEP OFFLINE AND PRIVATE):',
      recoveryKey,
      '',
      'IMPORTANT:',
      '- VeriChar NEVER holds a copy of this Recovery Key or your release keys.',
      '- Store a printed copy in a locked safe or encrypted offline password manager.',
      '- Anyone with this Recovery Key and access to your account can unlock your vault.',
      '- If all keys are lost, active escrows remain protected by XRPL CancelAfter donor refunds.',
      '',
    ].join('\n');
  }

  /** Change the passcode: re-wrap the SAME DEK under Argon2id (passkey & recovery slots keep working). Refuses downgrading an Argon2id vault to PBKDF2. */
  async function changePasscode(record, { oldPasscode, newPasscode, accountId, kdf: givenKdf }) {
    const { payload, dek, authVerifier: currentAuthVerifier } = await unlockWithPasscode(record, oldPasscode, { accountId });
    try {
      if (givenKdf && givenKdf.alg !== 'Argon2id' && record && record.kdf && record.kdf.alg === 'Argon2id') {
        throw new Error('kdf_downgrade_refused');
      }
      const kdf = givenKdf ? cloneKdf(givenKdf) : newKdf();
      const { vaultKey, authVerifier } = await deriveSecrets(newPasscode, kdf);
      const next = bump(copy(record));
      next.kdf = kdf;
      const wrapped = await seal(vaultKey, dek, slotAad(accountId, 'passcode'));
      next.slots = next.slots.map((s) => (s.kind === 'passcode' ? { kind: 'passcode', iv: wrapped.iv, wrappedDek: wrapped.ct, tag: wrapped.tag } : s));
      await encryptPayload(next, dek, payload, accountId);
      assertServerSafe(next);
      return { record: next, authVerifier, currentAuthVerifier, kdf };
    } finally {
      wipe(dek);
    }
  }

  /** Rotate the release key: a new hybrid key becomes current; older keys stay to open older gifts. */
  async function rotateReleaseKey(record, { dek, payload, accountId }) {
    const keyVersion = currentKey(payload).keyVersion + 1;
    const nextPayload = { v: VAULT_VERSION, keys: payload.keys.concat([await newKeyEntry(keyVersion)]) };
    const next = bump(copy(record));
    next.keyVersion = keyVersion;
    next.publicKeys = publicKeysOf(currentKey(nextPayload));
    await encryptPayload(next, dek, nextPayload, accountId);
    assertServerSafe(next);
    return { record: next, payload: nextPayload };
  }

  /** The key to open a given gift: by keyId (any version), or the current one. */
  function releaseKeyFor(payload, keyId) {
    const entry = keyId ? payload.keys.find((k) => k.keyId === keyId) : currentKey(payload);
    if (!entry) throw new Error('vault_key_not_found');
    return expandEntry(entry);
  }

  /** Best-effort wipe of an in-memory unlocked vault payload object. */
  function wipePayload(payload) {
    if (!payload || !Array.isArray(payload.keys)) return;
    for (const k of payload.keys) {
      if (k && typeof k === 'object') {
        if (k.p256 && typeof k.p256 === 'object') { k.p256.d = ''; k.p256.x = ''; k.p256.y = ''; }
        k.mlKemSeed = '';
      }
    }
    payload.keys.length = 0;
  }

  /**
   * Short-idle in-memory vault session manager: holds unlocked DEK/payload only in closure memory,
   * wipes DEK and payload on idle timeout (default 5 min), tab hide, pagehide/beforeunload, or logout.
   */
  function createMemoryVaultSession({ idleMs = DEFAULT_IDLE_LOCK_MS, hiddenLockMs = 60 * 1000, onLock } = {}) {
    let state = null;
    let idleTimer = null;
    let hiddenTimer = null;
    let lastTouch = 0;

    function clearTimers() {
      if (idleTimer !== null) { clearTimeout(idleTimer); idleTimer = null; }
      if (hiddenTimer !== null) { clearTimeout(hiddenTimer); hiddenTimer = null; }
    }
    function lock(reason = 'manual') {
      clearTimers();
      if (!state) return false;
      const prev = state;
      state = null;
      if (prev.dek) wipe(prev.dek);
      if (prev.payload) wipePayload(prev.payload);
      if (typeof onLock === 'function') {
        try { onLock(reason); } catch (e) { /* never block wipe */ }
      }
      return true;
    }
    function scheduleIdle() {
      if (idleTimer !== null) clearTimeout(idleTimer);
      if (!state) return;
      idleTimer = setTimeout(() => lock('idle'), idleMs);
      if (idleTimer && typeof idleTimer.unref === 'function') idleTimer.unref();
    }
    function unlock(nextState) {
      if (state) lock('replaced');
      state = nextState;
      lastTouch = Date.now();
      scheduleIdle();
      return state;
    }
    function touch() {
      if (!state) return;
      const nowMs = Date.now();
      if (nowMs - lastTouch < 5000) return;
      lastTouch = nowMs;
      scheduleIdle();
    }
    function get() {
      if (!state) return null;
      touch();
      return state;
    }
    function isUnlocked() { return Boolean(state); }
    function attachWindowListeners(win, doc) {
      const onHide = () => {
        if (!state) return;
        if (doc && doc.hidden) {
          if (hiddenTimer !== null) clearTimeout(hiddenTimer);
          hiddenTimer = setTimeout(() => lock('hidden'), hiddenLockMs);
        } else if (hiddenTimer !== null) {
          clearTimeout(hiddenTimer); hiddenTimer = null; touch();
        }
      };
      const onLeave = () => lock('pagehide');
      const onActivity = () => touch();
      if (doc && typeof doc.addEventListener === 'function') {
        doc.addEventListener('visibilitychange', onHide);
        doc.addEventListener('pointerdown', onActivity, { passive: true });
        doc.addEventListener('keydown', onActivity, { passive: true });
      }
      if (win && typeof win.addEventListener === 'function') {
        win.addEventListener('pagehide', onLeave);
        win.addEventListener('beforeunload', onLeave);
      }
      return () => {
        if (doc && typeof doc.removeEventListener === 'function') {
          doc.removeEventListener('visibilitychange', onHide);
          doc.removeEventListener('pointerdown', onActivity);
          doc.removeEventListener('keydown', onActivity);
        }
        if (win && typeof win.removeEventListener === 'function') {
          win.removeEventListener('pagehide', onLeave);
          win.removeEventListener('beforeunload', onLeave);
        }
      };
    }
    return { unlock, get, isUnlocked, touch, lock, attachWindowListeners, idleMs, hiddenLockMs };
  }

  // Never upload anything secret: the same rule the server enforces (accountSecurity.FORBIDDEN_FIELD).
  const FORBIDDEN = /^(passcode|password|passphrase|pin|privatekey|private_key|privatekeyjwk|secretkey|seed|mnemonic|d|dek|vaultkey|kek|prfoutput|prfsecret|plaintext|mlkemseed|mlkem768seed|recoverykey|recovery_key|recoverysecret|recovery_secret|recovery-key|recoverykit|recovery_kit|recoveryphrase|recovery_phrase|.*biometric.*|template|attestationobject|attestation|clientdatajson|authenticatordata|userhandle)$/i;
  function assertServerSafe(value, path) {
    if (value === null || typeof value !== 'object') return true;
    for (const k of Object.keys(value)) {
      if (FORBIDDEN.test(k)) throw new Error('refusing to upload secret field ' + (path ? path + '.' : '') + k);
      assertServerSafe(value[k], (path ? path + '.' : '') + k);
    }
    return true;
  }
  // The passkey routes (/v1/account/security/webauthn/*) take the standard WebAuthn response at
  // credential.response.* and nowhere else (the server applies the same rule); no PRF output, ever.
  const WEBAUTHN_RESPONSE_KEYS = new Set(['clientDataJSON', 'attestationObject', 'authenticatorData', 'signature', 'userHandle', 'transports', 'publicKey', 'publicKeyAlgorithm']);
  function assertWebAuthnSafe(body) {
    const cred = body && body.credential;
    const rest = { ...body };
    delete rest.credential;
    assertServerSafe(rest);
    if (cred === undefined) return true;
    if (!cred || typeof cred !== 'object' || Array.isArray(cred)) throw new Error('refusing to upload credential');
    const { response, ...outer } = cred;
    assertServerSafe(outer, 'credential');
    if (response === undefined) return true;
    if (!response || typeof response !== 'object' || Array.isArray(response)) throw new Error('refusing to upload credential.response');
    for (const k of Object.keys(response)) {
      if (!WEBAUTHN_RESPONSE_KEYS.has(k)) throw new Error('refusing to upload credential.response.' + k);
      const v = response[k];
      const ok = v === null || typeof v === 'string' || typeof v === 'number' || (k === 'transports' && Array.isArray(v) && v.every((t) => typeof t === 'string'));
      if (!ok) throw new Error('refusing to upload credential.response.' + k);
    }
    return true;
  }

  // ---------- WebAuthn PRF (browser) ----------
  /** navigator.credentials.create() options for a synced passkey with PRF. */
  function prfCreationOptions({ rpId, rpName = 'VeriChar', userId, userName, challenge, prfSalt, excludeCredentials }) {
    const bytes = (v) => (typeof v === 'string' ? unb64u(v) : v);
    return { publicKey: {
      challenge: challenge ? bytes(challenge) : rand(32),
      rp: rpId ? { id: rpId, name: rpName } : { name: rpName },
      user: { id: userId ? bytes(userId) : rand(16), name: userName || 'VeriChar key vault', displayName: userName || 'VeriChar key vault' },
      ...(Array.isArray(excludeCredentials) && excludeCredentials.length ? { excludeCredentials: excludeCredentials.map((c) => ({ type: 'public-key', id: unb64u(c.id) })) } : {}),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { userVerification: 'required', residentKey: 'required', requireResidentKey: true },
      attestation: 'none',
      timeout: 120000,
      extensions: { prf: { eval: { first: typeof prfSalt === 'string' ? unb64u(prfSalt) : prfSalt } } },
    } };
  }
  /** navigator.credentials.get() options evaluating PRF for every passkey slot of a vault. */
  function prfAssertionOptions({ rpId, slots, challenge }) {
    const evalByCredential = {};
    for (const s of slots) evalByCredential[s.credentialId] = { first: unb64u(s.prfSalt) };
    return { publicKey: {
      challenge: challenge ? (typeof challenge === 'string' ? unb64u(challenge) : challenge) : rand(32), rpId, timeout: 120000, userVerification: 'required',
      allowCredentials: slots.map((s) => ({ type: 'public-key', id: unb64u(s.credentialId) })),
      extensions: { prf: { evalByCredential } },
    } };
  }
  /** The 32-byte PRF output of a WebAuthn result, after checking user verification (UV flag). */
  function prfOutputOf(credential) {
    const ext = credential && typeof credential.getClientExtensionResults === 'function' ? credential.getClientExtensionResults() : {};
    const first = ext && ext.prf && ext.prf.results && ext.prf.results.first;
    if (!first) throw new Error('prf_not_supported');
    const out = new Uint8Array(first instanceof ArrayBuffer ? first : first.buffer ? first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength) : first);
    if (out.length !== 32) throw new Error('prf_not_supported');
    return out;
  }
  // ---------- server-verified WebAuthn (one tap): what the API may receive ----------
  // Only the standard WebAuthn response fields, base64url. NEVER getClientExtensionResults() (the PRF output
  // lives there): the PRF output stays in this file, opens the vault, and is wiped.
  const bufB64u = (v) => (v ? b64u(new Uint8Array(v instanceof ArrayBuffer ? v : v.buffer ? v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength) : v)) : null);
  /** navigator.credentials.create() result -> the JSON the server verifies (attestationObject + clientDataJSON). */
  function registrationJSON(created) {
    const r = created.response;
    const id = b64u(new Uint8Array(created.rawId));
    let spki = null; let alg = null; let transports = [];
    try { spki = typeof r.getPublicKey === 'function' ? bufB64u(r.getPublicKey()) : null; } catch (e) { spki = null; }
    try { alg = typeof r.getPublicKeyAlgorithm === 'function' ? r.getPublicKeyAlgorithm() : null; } catch (e) { alg = null; }
    try { transports = typeof r.getTransports === 'function' ? r.getTransports() : []; } catch (e) { transports = []; }
    return { id, rawId: id, type: 'public-key', response: { clientDataJSON: bufB64u(r.clientDataJSON), attestationObject: bufB64u(r.attestationObject), transports, ...(spki ? { publicKey: spki } : {}), ...(alg !== null ? { publicKeyAlgorithm: alg } : {}) } };
  }
  /** navigator.credentials.get() result -> the JSON the server verifies (signature over authenticatorData || SHA-256(clientDataJSON)). */
  function assertionJSON(got) {
    const r = got.response;
    const id = b64u(new Uint8Array(got.rawId));
    return { id, rawId: id, type: 'public-key', response: { clientDataJSON: bufB64u(r.clientDataJSON), authenticatorData: bufB64u(r.authenticatorData), signature: bufB64u(r.signature), userHandle: bufB64u(r.userHandle) } };
  }

  const passkeySupported = () => typeof globalThis.PublicKeyCredential !== 'undefined' && !!(globalThis.navigator && globalThis.navigator.credentials);

  /**
   * Register a passkey and get its PRF output (two ceremonies: some authenticators only return PRF on get()).
   * server: the publicKey options from POST /v1/account/security/webauthn/register/options; then the same
   * create() also returns { registration } for /register/verify, so VeriChar can verify later taps itself.
   */
  async function registerPasskey({ rpId, userName, server = null } = {}) {
    if (!passkeySupported()) throw new Error('passkey_not_supported');
    const prfSalt = rand(PRF_SALT_BYTES);
    const created = await globalThis.navigator.credentials.create(prfCreationOptions({
      rpId, userName, prfSalt,
      ...(server ? { challenge: server.challenge, userId: server.user && server.user.id, rpName: server.rp && server.rp.name, excludeCredentials: server.excludeCredentials } : {}),
    }));
    const credentialId = b64u(new Uint8Array(created.rawId));
    const registration = server ? registrationJSON(created) : null;
    let output = null;
    try { output = prfOutputOf(created); } catch (e) { output = null; }
    if (!output) {
      const got = await globalThis.navigator.credentials.get(prfAssertionOptions({ rpId, slots: [{ credentialId, prfSalt: b64u(prfSalt) }] }));
      if (!(new Uint8Array(got.response.authenticatorData)[32] & 0x04)) throw new Error('user_not_verified');
      output = prfOutputOf(got);
    }
    return { credentialId, prfSalt: b64u(prfSalt), prfOutput: output, rpId, registration };
  }
  /** Unlock a vault with any of its passkeys (Face ID / fingerprint / device PIN). */
  async function unlockWithPasskey(record, { rpId, accountId }) {
    if (!passkeySupported()) throw new Error('passkey_not_supported');
    const slots = record.slots.filter((s) => s.kind === 'webauthn_prf' && (!rpId || s.rpId === rpId));
    if (!slots.length) throw new Error('no_passkey_in_vault');
    const got = await globalThis.navigator.credentials.get(prfAssertionOptions({ rpId, slots }));
    if (!(new Uint8Array(got.response.authenticatorData)[32] & 0x04)) throw new Error('user_not_verified');
    const prfOutput = prfOutputOf(got);
    try {
      return await unlockWithPrf(record, { prfOutput, credentialId: b64u(new Uint8Array(got.rawId)), accountId });
    } finally { wipe(prfOutput); }
  }

  /**
   * ONE tap for a step-up: a single navigator.credentials.get() carrying the SERVER's one-time challenge
   * (POST /v1/account/security/webauthn/step-up/options) AND the PRF extension. It opens the vault here and
   * returns { payload, dek, assertion } for /step-up/verify. The PRF output never leaves this function and is
   * wiped; the biometric check never leaves the authenticator. Only vault passkeys the server also knows are
   * offered; none -> Error('no_server_passkey') so the page falls back to passcode / 2-step.
   */
  async function passkeyStepUp(record, { rpId, accountId, server }) {
    if (!passkeySupported()) throw new Error('passkey_not_supported');
    const known = new Set(((server && server.allowCredentials) || []).map((c) => c.id));
    const slots = record.slots.filter((s) => s.kind === 'webauthn_prf' && (!rpId || s.rpId === rpId) && known.has(s.credentialId));
    if (!slots.length || !server || typeof server.challenge !== 'string') throw new Error('no_server_passkey');
    const got = await globalThis.navigator.credentials.get(prfAssertionOptions({ rpId: server.rpId || rpId, slots, challenge: server.challenge }));
    if (!(new Uint8Array(got.response.authenticatorData)[32] & 0x04)) throw new Error('user_not_verified');
    const prfOutput = prfOutputOf(got);
    let opened;
    try {
      opened = await unlockWithPrf(record, { prfOutput, credentialId: b64u(new Uint8Array(got.rawId)), accountId });
    } finally { wipe(prfOutput); }
    return { payload: opened.payload, dek: opened.dek, assertion: assertionJSON(got) };
  }

  /**
   * The server withheld the vault until a fresh step-up. One user-verified assertion both
   * records that step-up and, for a passkey unlock, opens the vault returned by the server.
   */
  async function fetchProtectedVault(initial, post, { rpId, accountId, decrypt = true, grant = { action: 'vault_open' } } = {}) {
    if (!initial || initial.status !== 403 || !initial.body || initial.body.error !== 'step_up_required' || !initial.body.vaultUnlock) return initial;
    const o = await post('/v1/account/security/webauthn/step-up/options', grant ? { grant } : {});
    if (!o.ok || !o.body || !o.body.publicKey || !o.body.challengeId) return o.ok ? { ok: false, status: 503, body: { error: 'webauthn_unavailable' } } : o;
    if (!passkeySupported()) throw new Error('passkey_not_supported');
    const server = o.body.publicKey;
    const known = new Set((server.allowCredentials || []).map((c) => c.id));
    const slots = initial.body.vaultUnlock.slots.filter((s) => s.kind === 'webauthn_prf' && (!rpId || s.rpId === rpId) && known.has(s.credentialId));
    const combined = decrypt && slots.length > 0;
    const options = combined
      ? prfAssertionOptions({ rpId: server.rpId || rpId, slots, challenge: server.challenge })
      : { publicKey: {
          challenge: unb64u(server.challenge), rpId: server.rpId || rpId, timeout: server.timeout || 120000,
          userVerification: 'required',
          allowCredentials: (server.allowCredentials || []).map((c) => ({ type: 'public-key', id: unb64u(c.id), transports: c.transports })),
        } };
    const got = await globalThis.navigator.credentials.get(options);
    if (!got) throw Object.assign(new Error('cancelled'), { name: 'NotAllowedError' });
    if (!(new Uint8Array(got.response.authenticatorData)[32] & 0x04)) throw new Error('user_not_verified');
    const prfOutput = combined ? prfOutputOf(got) : null;
    try {
      const verified = await post('/v1/account/security/webauthn/step-up/verify', { challengeId: o.body.challengeId, credential: assertionJSON(got), includeVault: true, grant });
      if (!verified.ok || !verified.body || verified.body.steppedUp !== true || !verified.body.vault) {
        return verified.ok ? { ok: false, status: 403, body: { error: 'step_up_required' } } : verified;
      }
      const opened = combined
        ? await unlockWithPrf(verified.body.vault, { prfOutput, credentialId: b64u(new Uint8Array(got.rawId)), accountId })
        : null;
      return { ok: true, status: 200, body: verified.body, opened };
    } finally { if (prfOutput) wipe(prfOutput); }
  }

  /** Server-only passkey confirmation for retrying an action after its previous check expired. */
  async function confirmWithPasskey(post, grant) {
    const o = await post('/v1/account/security/webauthn/step-up/options', grant ? { grant } : {});
    if (!o.ok || !o.body || !o.body.publicKey || !o.body.challengeId) return o;
    const pk = o.body.publicKey;
    const got = await globalThis.navigator.credentials.get({ publicKey: {
      challenge: unb64u(pk.challenge), rpId: pk.rpId, timeout: pk.timeout || 120000,
      userVerification: 'required',
      allowCredentials: (pk.allowCredentials || []).map((c) => ({ type: 'public-key', id: unb64u(c.id), transports: c.transports })),
    } });
    if (!got) throw Object.assign(new Error('cancelled'), { name: 'NotAllowedError' });
    if (!(new Uint8Array(got.response.authenticatorData)[32] & 0x04)) throw new Error('user_not_verified');
    return post('/v1/account/security/webauthn/step-up/verify', { challengeId: o.body.challengeId, credential: assertionJSON(got), ...(grant ? { grant } : {}) });
  }

  return {
    VAULT_VERSION, PBKDF2_ITERATIONS, ARGON2ID_VERSION, ARGON2ID_MEMORY_KIB, ARGON2ID_ITERATIONS, ARGON2ID_PARALLELISM,
    MIN_PASSCODE_LENGTH, LEGACY_MIN_PASSCODE_LENGTH, DEFAULT_IDLE_LOCK_MS,
    INFO_VAULT_KEY, INFO_AUTH_VERIFIER, INFO_PRF_KEK, INFO_RECOVERY_KEK,
    checkPasscode, deriveSecrets, newKdf, newLegacyPbkdf2Kdf, createVault, createVaultForPasskey, sealAsNewVault, hasPasscodeSlot, removePasscodeSlot, unlockWithPasscode, unlockWithPrf,
    addPrfSlot, removePrfSlot, resealVault, changePasscode, rotateReleaseKey, releaseKeyFor, currentKey,
    generateRecoveryKey, parseRecoveryKey, addRecoverySlot, unlockWithRecoveryKey, removeRecoverySlot, formatRecoveryKitText,
    wipePayload, createMemoryVaultSession,
    assertServerSafe, prfCreationOptions, prfAssertionOptions, prfOutputOf, passkeySupported, registerPasskey,
    unlockWithPasskey, fetchProtectedVault, confirmWithPasskey, wipe, registrationJSON, assertionJSON, passkeyStepUp, assertWebAuthnSafe,
  };
}));
