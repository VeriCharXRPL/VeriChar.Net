'use strict';

/**
 * Sign a VeriChar care message locally (Phase 2 care vouchers; Testnet). Zero custody.
 *
 *   WALLET_SEED=sEd... npm run care:sign -- '<signMessageHex, or the JSON the attestation call returned>'
 *   (or pipe the message on stdin; with no WALLET_SEED on a terminal the seed is asked for, hidden)
 *
 * It signs ONE of two fixed VeriChar messages and refuses everything else:
 *   - the clinician's proof bundle (header "VeriChar vendor proof-of-delivery v1"): the hex
 *     `signMessageHex` returned by POST /v1/clinician/blocks/:id/attestation (or GET on the same path);
 *   - the charity's countersignature (header "... countersignature v1"): the `countersignMessage`
 *     of a care block the charity is confirming.
 * The key must derive to the address named in the message (vendor_address / receiver_address).
 *
 * Prints exactly { "public_key": "...", "signature": "..." }, the body of
 * { "signature": { ... } } for POST /v1/clinician/attestations/:id/finish. The seed is read from your
 * own machine, used in memory, never printed, logged or saved, and this script makes no network
 * request. Signing sends nothing to the XRP Ledger and costs nothing. Use a Testnet wallet only.
 */

const readline = require('node:readline');
const vv = require('./vendorVerification');
const { walletFromSeed } = require('./seedWallet');

const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));

const MAX_MESSAGE_CHARS = 4096;
const HEX_RE = /^(?:[0-9a-fA-F]{2})+$/;
const toHex = (text) => Buffer.from(text, 'utf8').toString('hex').toUpperCase();

class CareSignError extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'CareSignError';
    this.reason = reason;
  }
}
const fail = (reason) => { throw new CareSignError(reason); };

/** The message text from: signMessageHex (hex), the API's JSON, or the message text itself. */
function messageText(raw) {
  const input = String(raw === undefined || raw === null ? '' : raw).replace(/\r\n/g, '\n').trim();
  if (!input || input.length > MAX_MESSAGE_CHARS * 2 + 2) fail('message_missing_or_too_long');
  let candidate = input;
  if (input.startsWith('{')) {
    let parsed;
    try { parsed = JSON.parse(input); } catch { fail('message_not_json'); }
    const completion = (parsed && parsed.block && parsed.block.completion) || (parsed && parsed.completion) || {};
    candidate = (parsed && (parsed.signMessageHex || parsed.signMessage || parsed.countersignMessage)) || completion.countersignMessage;
    if (typeof candidate !== 'string' || !candidate) fail('message_not_found_in_json');
  }
  if (HEX_RE.test(candidate)) {
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(candidate, 'hex')); } catch { fail('message_hex_not_text'); }
    return text;
  }
  return candidate.replace(/\r\n/g, '\n');
}

/** Which of the two VeriChar messages this is, and the address that must sign it. */
function classify(text) {
  if (typeof text !== 'string' || text.length > MAX_MESSAGE_CHARS) fail('message_too_long');
  const lines = text.split('\n');
  const field = (name) => {
    const hit = lines.find((l) => l.startsWith(name + ': '));
    return hit ? hit.slice(name.length + 2).trim() : null;
  };
  if (lines[0] === vv.POD_HEADER) return { kind: 'attestation', signer: field('vendor_address') };
  if (lines[0] === vv.POD_COUNTERSIGN_HEADER) return { kind: 'countersignature', signer: field('receiver_address') };
  return fail('not_a_verichar_care_message');
}

/** Sign. Returns { public_key, signature, address, kind }; never returns or keeps the seed. */
function signCareMessage(raw, seed) {
  if (typeof seed !== 'string' || !seed.trim()) fail('seed_missing');
  const text = messageText(raw);
  const { kind, signer } = classify(text);
  let wallet;
  try { wallet = walletFromSeed(seed); } catch { fail('invalid_seed'); }
  if (!signer || wallet.classicAddress !== signer) fail('key_does_not_match_message_address');
  const signature = keypairs.sign(toHex(text), wallet.privateKey).toUpperCase();
  return { public_key: wallet.publicKey.toUpperCase(), signature, address: wallet.classicAddress, kind };
}

const REASONS = {
  seed_missing: 'Set WALLET_SEED to your Testnet wallet seed (or run on a terminal to be asked for it).',
  invalid_seed: 'That is not a valid XRP Ledger family seed.',
  message_missing_or_too_long: 'Pass the signMessageHex (or the JSON) from the attestation call as the argument, or pipe it on stdin.',
  message_not_json: 'The JSON could not be read. Pass the signMessageHex value, or the whole attestation response.',
  message_not_found_in_json: 'No signMessageHex, signMessage or countersignMessage found in that JSON.',
  message_hex_not_text: 'That hex is not a text message.',
  message_too_long: 'That message is too long to be a VeriChar care message.',
  not_a_verichar_care_message: 'Refusing to sign: this is not a VeriChar proof-of-delivery bundle or countersignature message.',
  key_does_not_match_message_address: 'Refusing to sign: this seed does not belong to the wallet address named in the message.',
};

function promptHidden(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr, terminal: true });
    rl._writeToOutput = (s) => { if (s.includes(question)) process.stderr.write(s); };
    rl.question(question, (answer) => { rl.close(); process.stderr.write('\n'); resolve(answer); });
  });
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

async function main(argv, env) {
  let raw = argv[2];
  if (!raw && !process.stdin.isTTY) raw = await readStdin();
  let seed = env.WALLET_SEED;
  if (!seed && process.stdin.isTTY) seed = await promptHidden('Testnet wallet seed (hidden): ');
  const out = signCareMessage(raw, seed);
  process.stderr.write('Signed the ' + out.kind + ' as ' + out.address + '. Nothing was sent anywhere.\n');
  process.stdout.write(JSON.stringify({ public_key: out.public_key, signature: out.signature }, null, 2) + '\n');
}

if (require.main === module) {
  main(process.argv, process.env).catch((error) => {
    console.error('Could not sign: ' + (REASONS[error.reason] || 'unexpected error'));
    process.exitCode = 1;
  });
}

module.exports = { signCareMessage, messageText, classify, CareSignError };
