/*
 * VeriChar account-bound ZERO-KNOWLEDGE encrypted key vault (client side), December 2026
 * hardening pass. One file, two homes like releaseKit.js: browsers load it as
 * /assets/verichar-key-vault.js (scripts/publish-static-site.sh copies it, pages pin it with
 * SRI) and Node loads it with require() for the tests. Native Web Crypto only.
 *
 * What it protects: each user's release key (P-256 + ML-KEM-768, releaseKit hybrid key) and
 * any later rotated keys. The vault plaintext never leaves the device unencrypted:
 *
 *   passcode --PBKDF2-SHA-256 (600,000 iterations, 16-byte CSPRNG salt)--> 32-byte master
 *   master --HKDF-SHA-256 info "verichar/vault-key/v1"-->     vaultKey      (AES-256-GCM, non-extractable; NEVER leaves the device)
 *   master --HKDF-SHA-256 info "verichar/auth-verifier/v1"--> authVerifier  (32 bytes; sent to VeriChar, which stores only scrypt(authVerifier))
 *   random 32-byte DEK --AES-256-GCM--> vault ciphertext (AAD binds account id, purpose, versions)
 *   DEK wrapped once per unlock "slot":
 *     passcode slot:      AES-256-GCM under vaultKey
 *     webauthn_prf slot:  AES-256-GCM under HKDF(PRF output, salt = prfSalt, info "verichar/vault-prf-kek/v1")
 *
 * WebAuthn PRF (H1 + M5): a synced passkey (Face ID / fingerprint / device PIN) evaluates the
 * PRF extension (extensions.prf.eval.first = 32-byte salt) inside the authenticator, with
 * userVerification 'required' and attestation 'none'. The 32-byte PRF output only exists in
 * this page's memory after a fresh, user-verified ceremony, so the key is protected
 * CRYPTOGRAPHICALLY (not by a UI check), syncs with the passkey across the user's devices and
 * survives browser wipes; the passcode slot is the fallback. VeriChar never receives the PRF
 * output, the passcode, the DEK, the vault key, a private key, or any biometric data
 * (Illinois BIPA: biometric matching happens only inside the user's own device).
 *
 * Honest limits: JavaScript cannot guarantee memory wiping (typed arrays are overwritten best
 * effort). A script running on the page while the vault is unlocked could use the key; the
 * per-page CSP with script hashes (render.yaml, H3) is the defense for that.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.VeriCharKeyVault = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const VAULT_VERSION = 1;
  const PBKDF2_ITERATIONS = 600000;
  const SALT_BYTES = 16;
  const DEK_BYTES = 32;
  const IV_BYTES = 12;
  const TAG_BYTES = 16;
  const PRF_SALT_BYTES = 32;
  const INFO_VAULT_KEY = 'verichar/vault-key/v1';
  const INFO_AUTH_VERIFIER = 'verichar/auth-verifier/v1';
  const INFO_PRF_KEK = 'verichar/vault-prf-kek/v1';
  const MIN_PASSCODE_LENGTH = 8;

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

  /** Passcode policy: at least 8 characters, not one repeated character, not a simple run. */
  function checkPasscode(passcode) {
    if (typeof passcode !== 'string') throw new Error('passcode_required');
    const p = passcode.normalize('NFKC');
    if (p.length < MIN_PASSCODE_LENGTH) throw new Error('passcode_too_short');
    if (/^(.)\1+$/.test(p) || '0123456789abcdefghijklmnopqrstuvwxyz'.includes(p.toLowerCase()) || '9876543210'.includes(p)) throw new Error('passcode_too_simple');
    return p;
  }

  /** PBKDF2 -> HKDF: { vaultKey (non-extractable AES-GCM), authVerifier (base64url, 32 bytes) }. */
  async function deriveSecrets(passcode, { salt, iterations = PBKDF2_ITERATIONS }) {
    const subtle = webCrypto().subtle;
    const saltBytes = typeof salt === 'string' ? unb64u(salt) : salt;
    if (!(saltBytes instanceof Uint8Array) || saltBytes.length !== SALT_BYTES) throw new Error('salt must be 16 bytes');
    if (!Number.isInteger(iterations) || iterations < PBKDF2_ITERATIONS) throw new Error('kdf_too_weak');
    const pw = utf8(checkPasscode(passcode));
    const base = await subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
    const master = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' }, base, 256));
    try {
      const hk = await subtle.importKey('raw', master, 'HKDF', false, ['deriveKey', 'deriveBits']);
      const vaultKey = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: utf8(INFO_VAULT_KEY) }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      const verifier = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: utf8(INFO_AUTH_VERIFIER) }, hk, 256));
      const authVerifier = b64u(verifier);
      wipe(verifier);
      return { vaultKey, authVerifier };
    } finally {
      wipe(master, pw);
    }
  }
  function newKdf(iterations = PBKDF2_ITERATIONS) {
    return { alg: 'PBKDF2', hash: 'SHA-256', hkdf: 'HKDF-SHA-256', iterations, salt: b64u(rand(SALT_BYTES)) };
  }

  async function prfKek(prfOutput, prfSalt) {
    const subtle = webCrypto().subtle;
    const out = prfOutput instanceof Uint8Array ? prfOutput : new Uint8Array(prfOutput);
    if (out.length !== 32) throw new Error('prf_output_invalid');
    const hk = await subtle.importKey('raw', out, 'HKDF', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: typeof prfSalt === 'string' ? unb64u(prfSalt) : prfSalt, info: utf8(INFO_PRF_KEK) }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function seal(key, plaintext, aadObject) {
    const iv = rand(IV_BYTES);
    const out = new Uint8Array(await webCrypto().subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(canonical(aadObject)), tagLength: TAG_BYTES * 8 }, key, plaintext));
    return { iv: b64u(iv), ct: b64u(out.slice(0, out.length - TAG_BYTES)), tag: b64u(out.slice(out.length - TAG_BYTES)) };
  }
  async function open(key, { iv, ct, tag }, aadObject) {
    const joined = new Uint8Array([...unb64u(ct), ...unb64u(tag)]);
    try {
      return new Uint8Array(await webCrypto().subtle.decrypt({ name: 'AES-GCM', iv: unb64u(iv), additionalData: utf8(canonical(aadObject)), tagLength: TAG_BYTES * 8 }, key, joined));
    } catch (e) {
      throw new Error('vault_unlock_failed');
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
  function pqLib() {
    const g = typeof globalThis !== 'undefined' ? globalThis : {};
    if (g.VeriCharPQ && g.VeriCharPQ.ml_kem768) return g.VeriCharPQ;
    if (typeof require === 'function') return require('./vendor/verichar-pq.js');
    throw new Error('The VeriChar post-quantum module (verichar-pq.js) is not loaded on this page.');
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
    const kem = pqLib().ml_kem768.keygen(seed);
    const mlKemPublicKey = b64u(kem.publicKey);
    wipe(kem.secretKey, seed);
    const publicKeyJwk = { crv: 'P-256', kty: 'EC', x: entry.p256.x, y: entry.p256.y };
    return {
      keyVersion: entry.keyVersion, keyId: entry.keyId, publicKeyJwk, mlKemPublicKey,
      privateKeyJwk: { crv: 'P-256', d: entry.p256.d, kty: 'EC', x: entry.p256.x, y: entry.p256.y, mlkem768: mlKemPublicKey, mlkem768Seed: entry.mlKemSeed },
    };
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
   * kdf, dek, payload }. Keep dek in memory only to add a passkey slot right away, then wipe it.
   */
  async function createVault({ passcode, accountId, payload, iterations = PBKDF2_ITERATIONS, kdf: givenKdf } = {}) {
    if (typeof accountId !== 'string' || !accountId) throw new Error('accountId required');
    // kdf: the account's registered passcode parameters (GET /v1/account/passcode/kdf), so one
    // passcode both unlocks the account (authVerifier) and opens the vault (vaultKey).
    const kdf = givenKdf ? { alg: givenKdf.alg, hash: givenKdf.hash, hkdf: givenKdf.hkdf, iterations: givenKdf.iterations, salt: givenKdf.salt } : newKdf(iterations);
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

  async function decryptPayload(record, dek, accountId) {
    const pt = await open(await aesKey(dek), { iv: record.iv, ct: record.ciphertext, tag: record.tag }, dataAad(accountId, record));
    try { return JSON.parse(fromUtf8(pt)); } finally { wipe(pt); }
  }
  /** Unlock with the passcode. Returns { payload, dek, authVerifier }. */
  async function unlockWithPasscode(record, passcode, { accountId } = {}) {
    const { vaultKey, authVerifier } = await deriveSecrets(passcode, record.kdf);
    const slot = record.slots.find((s) => s.kind === 'passcode');
    const dek = await open(vaultKey, { iv: slot.iv, ct: slot.wrappedDek, tag: slot.tag }, slotAad(accountId, 'passcode'));
    return { payload: await decryptPayload(record, dek, accountId), dek, authVerifier };
  }
  /** Unlock with a WebAuthn PRF output for one credential. Returns { payload, dek }. */
  async function unlockWithPrf(record, { prfOutput, credentialId, accountId }) {
    const slot = record.slots.find((s) => s.kind === 'webauthn_prf' && s.credentialId === credentialId);
    if (!slot) throw new Error('passkey_not_in_vault');
    const kek = await prfKek(prfOutput, slot.prfSalt);
    const dek = await open(kek, { iv: slot.iv, ct: slot.wrappedDek, tag: slot.tag }, slotAad(accountId, 'webauthn_prf', credentialId));
    return { payload: await decryptPayload(record, dek, accountId), dek };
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
  function removePrfSlot(record, credentialId) {
    const next = bump(copy(record));
    next.slots = next.slots.filter((s) => !(s.kind === 'webauthn_prf' && s.credentialId === credentialId));
    return next; // caller re-seals with resealVault (vaultVersion is in the AAD)
  }
  async function resealVault(record, { dek, payload, accountId }) {
    const next = copy(record);
    await encryptPayload(next, dek, payload, accountId);
    assertServerSafe(next);
    return next;
  }

  /** Change the passcode: re-wrap the SAME DEK (passkey slots keep working). */
  async function changePasscode(record, { oldPasscode, newPasscode, accountId, iterations = PBKDF2_ITERATIONS }) {
    const { payload, dek, authVerifier: currentAuthVerifier } = await unlockWithPasscode(record, oldPasscode, { accountId });
    const kdf = newKdf(iterations);
    const { vaultKey, authVerifier } = await deriveSecrets(newPasscode, kdf);
    const next = bump(copy(record));
    next.kdf = kdf;
    const wrapped = await seal(vaultKey, dek, slotAad(accountId, 'passcode'));
    next.slots = next.slots.map((s) => (s.kind === 'passcode' ? { kind: 'passcode', iv: wrapped.iv, wrappedDek: wrapped.ct, tag: wrapped.tag } : s));
    await encryptPayload(next, dek, payload, accountId);
    wipe(dek);
    assertServerSafe(next);
    return { record: next, authVerifier, currentAuthVerifier, kdf };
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

  // Never upload anything secret: the same rule the server enforces (accountSecurity.FORBIDDEN_FIELD).
  const FORBIDDEN = /^(passcode|password|passphrase|pin|privatekey|private_key|privatekeyjwk|secretkey|seed|mnemonic|d|dek|vaultkey|kek|prfoutput|prfsecret|plaintext|mlkemseed|mlkem768seed|.*biometric.*|template|attestationobject|attestation|clientdatajson|authenticatordata|userhandle)$/i;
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
      authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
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

  return {
    VAULT_VERSION, PBKDF2_ITERATIONS, MIN_PASSCODE_LENGTH, INFO_VAULT_KEY, INFO_AUTH_VERIFIER, INFO_PRF_KEK,
    checkPasscode, deriveSecrets, newKdf, createVault, unlockWithPasscode, unlockWithPrf, addPrfSlot, removePrfSlot,
    resealVault, changePasscode, rotateReleaseKey, releaseKeyFor, currentKey, assertServerSafe,
    prfCreationOptions, prfAssertionOptions, prfOutputOf, passkeySupported, registerPasskey, unlockWithPasskey, wipe,
    registrationJSON, assertionJSON, passkeyStepUp, assertWebAuthnSafe,
  };
}));
