'use strict';

// TEST-ONLY software WebAuthn authenticator: real ephemeral P-256 (ES256) and RSA-2048 (RS256) keys from
// node:crypto, real CBOR attestationObjects, authenticatorData, clientDataJSON and signatures. No biometric
// anything: the UV flag is just a bit here, exactly as the server sees it from a real authenticator.

const { createHash, generateKeyPairSync, randomBytes, sign } = require('node:crypto');

const sha256 = (b) => createHash('sha256').update(b).digest();
const b64u = (b) => Buffer.from(b).toString('base64url');

/** Minimal CBOR encoder (definite lengths only) for the shapes WebAuthn uses. */
function cbor(v) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    if (n < 65536) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
    const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b;
  };
  if (v === null) return Buffer.from([0xf6]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === false) return Buffer.from([0xf4]);
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); return Buffer.concat([head(3, b.length), b]); }
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cbor)]);
  const entries = v instanceof Map ? [...v.entries()] : Object.entries(v);
  return Buffer.concat([head(5, entries.length), ...entries.flatMap(([k, x]) => [cbor(k), cbor(x)])]);
}

const FLAGS = { UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40, ED: 0x80 };

function createSoftAuthenticator({ alg = -7, rpId = 'verichar.net', origin = 'https://verichar.net', synced = false } = {}) {
  const keys = alg === -7 ? generateKeyPairSync('ec', { namedCurve: 'P-256' }) : generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = keys.publicKey.export({ format: 'jwk' });
  const credentialId = randomBytes(32);
  let counter = 0;
  const cose = () => (alg === -7
    ? new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]])
    : new Map([[1, 3], [3, -257], [-1, Buffer.from(jwk.n, 'base64url')], [-2, Buffer.from(jwk.e, 'base64url')]]));
  const signData = (data) => (alg === -7 ? sign('sha256', data, { key: keys.privateKey, dsaEncoding: 'der' }) : sign('sha256', data, keys.privateKey));
  const baseFlags = FLAGS.UP | FLAGS.UV | (synced ? FLAGS.BE | FLAGS.BS : 0);
  function authData({ rp = rpId, flags = baseFlags, signCount, attested = false, trailing = null }) {
    const count = Buffer.alloc(4); count.writeUInt32BE(signCount >>> 0, 0);
    const parts = [sha256(Buffer.from(rp)), Buffer.from([flags | (attested ? FLAGS.AT : 0)]), count];
    if (attested) {
      const len = Buffer.alloc(2); len.writeUInt16BE(credentialId.length, 0);
      parts.push(Buffer.alloc(16, 0), len, credentialId, cbor(cose()));
    }
    if (trailing) parts.push(trailing);
    return Buffer.concat(parts);
  }
  const clientData = ({ type, challenge, origin: o = origin, crossOrigin, extra = {} }) => Buffer.from(JSON.stringify({ type, challenge, origin: o, ...(crossOrigin !== undefined ? { crossOrigin } : {}), ...extra }));
  return {
    alg, credentialId: b64u(credentialId), publicKeySpki: b64u(keys.publicKey.export({ type: 'spki', format: 'der' })),
    get counter() { return counter; },
    /** navigator.credentials.create() result, as the browser page serializes it. */
    register({ challenge, origin: o, rp, flags, type = 'webauthn.create', crossOrigin, fmt = 'none', attStmt, publicKey, publicKeyAlgorithm, id, trailing, extraClientData } = {}) {
      const cd = clientData({ type, challenge, origin: o, crossOrigin, extra: extraClientData });
      const ad = authData({ rp, flags, signCount: synced ? 0 : counter, attested: true, trailing });
      let stmt = attStmt;
      if (!stmt) stmt = fmt === 'packed' ? new Map([['alg', alg], ['sig', signData(Buffer.concat([ad, sha256(cd)]))]]) : new Map();
      return { id: id || b64u(credentialId), rawId: id || b64u(credentialId), type: 'public-key', response: {
        clientDataJSON: b64u(cd), attestationObject: b64u(cbor(new Map([['fmt', fmt], ['attStmt', stmt], ['authData', ad]]))),
        transports: ['internal', 'hybrid', 'bogus'],
        ...(publicKey !== undefined ? { publicKey } : {}), ...(publicKeyAlgorithm !== undefined ? { publicKeyAlgorithm } : {}),
      } };
    },
    /** navigator.credentials.get() result. signCount defaults to counter + 1 (0 forever when synced). */
    assert({ challenge, origin: o, rp, flags, type = 'webauthn.get', crossOrigin, signCount, tamper = false, id } = {}) {
      const next = signCount !== undefined ? signCount : (synced ? 0 : counter + 1);
      if (signCount === undefined && !synced) counter = next;
      const cd = clientData({ type, challenge, origin: o, crossOrigin });
      const ad = authData({ rp, flags, signCount: next });
      const sig = signData(Buffer.concat([ad, sha256(cd)]));
      if (tamper) sig[sig.length - 1] ^= 0x01;
      return { id: id || b64u(credentialId), rawId: id || b64u(credentialId), type: 'public-key', response: {
        clientDataJSON: b64u(cd), authenticatorData: b64u(ad), signature: b64u(sig), userHandle: null,
      } };
    },
  };
}

module.exports = { createSoftAuthenticator, cbor, FLAGS, sha256, b64u };
