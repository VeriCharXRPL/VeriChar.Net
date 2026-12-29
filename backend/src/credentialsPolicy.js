'use strict';

/**
 * Mainnet policy switch for the XLS-70 / XLS-80 Credentials modules
 * (organizationCredential.js, credentialLifecycle.js, depositGating.js).
 *
 * Testnet is unchanged. On Mainnet the credential features stay off until counsel signs off
 * and CREDENTIALS_MAINNET_ENABLED=true is set. Any other non-empty value refuses to start.
 */

const { NETWORK } = require('./config');

function resolveCredentialsMainnetEnabled(env = process.env) {
  const raw = env.CREDENTIALS_MAINNET_ENABLED === undefined ? '' : String(env.CREDENTIALS_MAINNET_ENABLED).trim();
  if (raw !== '' && raw !== 'true' && raw !== 'false') {
    throw new Error(`SECURITY: CREDENTIALS_MAINNET_ENABLED must be "true" or "false" (got ${JSON.stringify(raw)}). Refusing to start.`);
  }
  return raw === 'true';
}

resolveCredentialsMainnetEnabled();

/** Are the Credentials modules allowed on this network? Always on Testnet. */
function credentialsAllowed(network = NETWORK, env = process.env) {
  if (network !== 'mainnet') return true;
  return resolveCredentialsMainnetEnabled(env);
}

/** Throws before a credential transaction is built, signed or submitted on a closed Mainnet. */
function assertCredentialsAllowed(network = NETWORK, env = process.env) {
  if (!credentialsAllowed(network, env)) {
    throw new Error('SECURITY: Credentials are closed on Mainnet until CREDENTIALS_MAINNET_ENABLED=true after counsel sign-off.');
  }
}

module.exports = { resolveCredentialsMainnetEnabled, credentialsAllowed, assertCredentialsAllowed };
