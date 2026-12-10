'use strict';

/**
 * The two independent oracles a donor's device encrypts the release-key shares to.
 *
 * ORACLE_PUBLIC_KEYS_JSON (Render environment, not secret): exactly two entries, e.g.
 *   [{"id":"oracle-a","name":"Delivery oracle A","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"...","y":"..."}},
 *    {"id":"oracle-b","name":"Delivery oracle B","publicKeyJwk":{...}}]
 * Each oracle makes its own key pair on its own machine (npm run oracle:keys -- keygen) and
 * hands VeriChar only the public key. VeriChar never has an oracle's private key.
 * Unset or [] means no oracles are connected, and giving stays paused: a gift made without
 * two independent oracles would have nobody but the donor able to release it.
 *
 * Whitepaper v0.9: two independent oracles, neither operated by VeriChar, both required.
 * This file cannot check who runs a key; that is a governance check (see
 * ORACLE_PARTNER_SELECTION_RUBRIC.md). It does refuse duplicates and malformed keys.
 */

const { createHash } = require('node:crypto');
const { canonicalize, publicJwk } = require('./releaseKit');

const ID_RE = /^[a-z0-9][a-z0-9._-]{0,47}$/;

function keyIdFor(jwk) {
  return createHash('sha256').update(canonicalize(publicJwk(jwk)), 'utf8').digest('hex');
}

/** @returns {{ id: string, name: string, keyId: string, publicKeyJwk: object }[]} [] or exactly two */
function parseOracleConfig(raw) {
  const text = typeof raw === 'string' ? raw.trim() : '';
  if (!text) return [];
  let list;
  try {
    list = JSON.parse(text);
  } catch {
    throw new Error('ORACLE_PUBLIC_KEYS_JSON is not valid JSON');
  }
  if (!Array.isArray(list)) throw new Error('ORACLE_PUBLIC_KEYS_JSON must be a JSON array');
  if (list.length === 0) return [];
  if (list.length !== 2) throw new Error('ORACLE_PUBLIC_KEYS_JSON must list exactly two oracles');
  const out = list.map((o, i) => {
    if (!o || typeof o !== 'object' || Array.isArray(o)) throw new Error(`oracle ${i + 1} must be an object`);
    if (Object.keys(o).some((k) => !['id', 'name', 'publicKeyJwk'].includes(k))) throw new Error(`oracle ${i + 1}: unknown field (public keys only)`);
    if (typeof o.id !== 'string' || !ID_RE.test(o.id)) throw new Error(`oracle ${i + 1}: id must be lowercase letters, digits, . _ -`);
    const name = typeof o.name === 'string' && o.name.trim() ? o.name.trim().slice(0, 80) : o.id;
    let jwk;
    try {
      jwk = publicJwk(o.publicKeyJwk);
    } catch {
      throw new Error(`oracle ${i + 1}: publicKeyJwk must be a P-256 public JWK`);
    }
    if (o.publicKeyJwk.d !== undefined) throw new Error(`oracle ${i + 1}: that is a private key; give VeriChar the public key only`);
    return { id: o.id, name, keyId: keyIdFor(jwk), publicKeyJwk: jwk };
  });
  if (out[0].id === out[1].id) throw new Error('the two oracles need different ids');
  if (out[0].keyId === out[1].keyId) throw new Error('the two oracles need different keys');
  return out;
}

module.exports = { parseOracleConfig, keyIdFor };
