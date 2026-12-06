'use strict';

/**
 * Wallet from a family seed, using the key type the seed itself encodes.
 *
 * xrpl.js 4.x Wallet.fromSeed(seed) without { algorithm } derives an Ed25519 key pair
 * even for a secp256k1 seed ("s..." without the "sEd" prefix), which yields a different
 * account than the one the seed belongs to (most wallets, Xaman included, create
 * secp256k1 accounts). ripple-address-codec decodeSeed reports the encoded type
 * (xrpl.org, Cryptographic Keys: Ed25519 seeds encode with the 0x01E14B prefix, "sEd").
 */

const xrpl = require('xrpl');

const codec = require(require.resolve('ripple-address-codec', { paths: [require.resolve('xrpl')] }));

function walletFromSeed(seed) {
  if (typeof seed !== 'string' || !seed.trim()) throw new Error('a family seed is required');
  const trimmed = seed.trim();
  const { type } = codec.decodeSeed(trimmed);
  return xrpl.Wallet.fromSeed(trimmed, { algorithm: type === 'ed25519' ? xrpl.ECDSA.ed25519 : xrpl.ECDSA.secp256k1 });
}

module.exports = { walletFromSeed };
