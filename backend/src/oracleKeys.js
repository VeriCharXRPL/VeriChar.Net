'use strict';

/**
 * Own-oracle party tool (Testnet): run on the VENDOR's or the CHARITY's OWN machine, never
 * on VeriChar's. In VeriChar's own oracle, each need has two release keys: one vendor key and one charity key (Q1).
 *
 *   npm run oracle:keys -- keygen --out ./my-release-key
 *   PARTY_SEED=sEd... npm run oracle:keys -- register --role vendor|charity --need <needId> \
 *     --public-key ./my-release-key/public-key.json [--api https://api.verichar.net]
 * Charities do not use this tool: the Charity Portal keeps the charity key on the charity's
 * device (non-extractable, unlocked with passcode / fingerprint / Face ID) and re-locks the
 * half in the browser. relock below is only a fallback for a software charity key.
 *   PARTY_SEED=sEd... npm run oracle:keys -- relock --key ./my-release-key/private-key.jwk.json \
 *     --condition <condition> [--api https://api.verichar.net]          (charity only)
 *
 * keygen: makes a P-256 release key pair. private-key.jwk.json (mode 600) never leaves this
 * machine. public-key.json is the only part that is registered.
 *
 * register: signs the key statement (partyKeys.js) with the party's XRPL account (the
 * need's vendor address, or the charity's linked wallet) and POSTs it to
 * /v1/custody/needs/<needId>/release-keys. Without --api it prints the request body.
 *
 * relock (charity, after it confirmed delivery): fetches the gift's public release kit and
 * the need's vendor key, opens the charity share with the charity private key, re-locks it
 * to the vendor key (releaseKit.relockCharityHalf, oracle-rules R35), signs the half
 * statement with the charity wallet and POSTs it to
 * /v1/custody/release-kits/<condition>/charity-half. The plain share exists only inside
 * this process. That post is the trigger for the vendor's auto-release engine
 * (releaseEngine.js), which submits EscrowFinish on the vendor's machine.
 *
 * Seeds and private keys stay in this process. Nothing secret is printed or sent.
 */

const fs = require('node:fs');
const path = require('node:path');
const kitLib = require('./releaseKit');
const partyKeys = require('./partyKeys');

const RETIRED = 'Retired: release keys are kept only in your account key vault (Account, then Settings & Privacy), unlocked with a passkey or your vault passcode. No release key is kept in a file on a machine. Create and register your key there, and release from the vendor page with "Release now".';

const writeSecretJson = (file, value) => fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' });

async function keygen({ out }) {
  if (require.main === module) throw new Error(RETIRED);

  if (!out) throw new Error('pass --out <new directory>');
  if (fs.existsSync(out)) throw new Error('the output directory already exists; choose a new one');
  fs.mkdirSync(out, { recursive: true, mode: 0o700 });
  // M1: hybrid by default: P-256 + ML-KEM-768 (the private JWK also holds the ML-KEM seed).
  const pair = await kitLib.generateHybridPartyKeyPair();
  writeSecretJson(path.join(out, 'private-key.jwk.json'), pair.privateKeyJwk);
  fs.writeFileSync(path.join(out, 'public-key.json'), `${JSON.stringify({ publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey, keyId: pair.keyId }, null, 2)}\n`, { mode: 0o644, flag: 'wx' });
  return { publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey, keyId: pair.keyId, out };
}

/** The signed registration body for one need and role. */
function registrationBody({ needId, role, publicKeyJwk, mlKemPublicKey, wallet }) {
  const statement = partyKeys.keyStatement({ needId, role, address: wallet.address, publicKeyJwk, mlKemPublicKey });
  const signed = partyKeys.signStatement(statement, wallet);
  return { statement, body: { role, publicKeyJwk: kitLib.publicJwk(publicKeyJwk), ...(mlKemPublicKey ? { mlKemPublicKey } : {}), publicKey: signed.publicKey, signature: signed.signature } };
}

/** The charity's re-locked half and its signed statement, made from public data and the charity's own secrets. */
async function charityHalfBody({ kit, vendorKey, charityPrivateKeyJwk, wallet }) {
  const half = await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk, vendorKey });
  const statement = partyKeys.charityHalfStatement({ condition: kit.condition, address: wallet.address, half });
  const signed = partyKeys.signStatement(statement, wallet);
  return { statement, body: { half, publicKey: signed.publicKey, signature: signed.signature } };
}

async function api(base, method, route, body) {
  const res = await fetch(new URL(route, base), {
    method,
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      // Charity / vendor accounts: a full Account & Privacy Settings session (passcode + 2-step),
      // required when the API runs with ACCOUNT_SECURITY_ENFORCED=true (always on Mainnet).
      ...(/^vcas_[0-9a-f]{64}$/.test(process.env.VERICHAR_ACCOUNT_SESSION || '') ? { 'x-verichar-account-session': process.env.VERICHAR_ACCOUNT_SESSION } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${method} ${route} answered ${res.status} ${json.error || ''}`.trim());
  return json;
}

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const opts = { command };
  const names = { '--out': 'out', '--key': 'key', '--role': 'role', '--need': 'need', '--public-key': 'publicKey', '--condition': 'condition', '--api': 'api' };
  for (let i = 0; i < rest.length; i += 1) {
    if (!names[rest[i]]) throw new Error(`unknown option ${rest[i]}`);
    opts[names[rest[i]]] = rest[++i];
  }
  return opts;
}

if (require.main === module) {
  (async () => {
    const opts = parseArgs(process.argv.slice(2));
    if (opts.command === 'register') throw new Error(RETIRED);
    if (opts.command === 'keygen') {
      const r = await keygen({ out: opts.out });
      process.stdout.write([
        `Made a release key pair in ${r.out}.`,
        'private-key.jwk.json stays on this machine. Never send it to anyone, VeriChar included.',
        `Fingerprint (keyId): ${r.keyId}`,
        'Register public-key.json for each need with: npm run oracle:keys -- register ...',
        '',
      ].join('\n'));
      return;
    }
    const { walletFromSeed } = require('./seedWallet');
    if (!process.env.PARTY_SEED) throw new Error('Set PARTY_SEED to the vendor address or charity wallet seed (it stays in this process).');
    const wallet = walletFromSeed(process.env.PARTY_SEED);
    if (opts.command === 'register') {
      for (const k of ['role', 'need', 'publicKey']) if (!opts[k]) throw new Error(`missing --${k === 'publicKey' ? 'public-key' : k}`);
      const { publicKeyJwk, mlKemPublicKey } = JSON.parse(fs.readFileSync(opts.publicKey, 'utf8'));
      const { statement, body } = registrationBody({ needId: opts.need, role: opts.role, publicKeyJwk, mlKemPublicKey, wallet });
      if (!opts.api) return process.stdout.write(`${JSON.stringify(body, null, 2)}\n`);
      await api(opts.api, 'POST', `/v1/custody/needs/${statement.needId}/release-keys`, body);
      process.stdout.write(`Registered the ${opts.role} release key ${statement.keyId.slice(0, 16)}… for need ${statement.needId}.\n`);
    } else if (opts.command === 'relock') {
      for (const k of ['key', 'condition', 'api']) if (!opts[k]) throw new Error(`missing --${k}`);
      const kit = await api(opts.api, 'GET', `/v1/custody/release-kits/${opts.condition.toUpperCase()}`);
      const keys = await api(opts.api, 'GET', `/v1/custody/needs/${kit.gift.needId}/release-keys`);
      if (!keys.vendor) throw new Error('the need has no registered vendor key');
      const charityPrivateKeyJwk = JSON.parse(fs.readFileSync(opts.key, 'utf8'));
      const { body } = await charityHalfBody({ kit, vendorKey: keys.vendor, charityPrivateKeyJwk, wallet });
      const out = await api(opts.api, 'POST', `/v1/custody/release-kits/${kit.condition}/charity-half`, body);
      process.stdout.write(`Re-locked the charity half to the vendor key. Release state: ${out.release.state}.\n`);
    } else {
      throw new Error('usage: oracle:keys -- keygen --out DIR | register --role R --need ID --public-key FILE [--api URL] | relock --key FILE --condition C --api URL');
    }
  })().catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exit(1);
  });
}

module.exports = { keygen, registrationBody, charityHalfBody, parseArgs };
module.exports.RETIRED = RETIRED;
