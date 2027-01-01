'use strict';

const DEPLOYED = ['RENDER', 'RENDER_SERVICE_ID', 'RENDER_EXTERNAL_URL', 'VERCEL', 'VERCEL_ENV', 'NETLIFY', 'FLY_APP_NAME', 'K_SERVICE', 'DYNO'];

function mayDisableAccountSecurity(env = process.env) {
  if (env.NETWORK === 'mainnet' || DEPLOYED.some((key) => Boolean(env[key]))) return false;
  return env.NODE_ENV === undefined || env.NODE_ENV === '' || ['test', 'development', 'local'].includes(env.NODE_ENV);
}

function accountSecurityEnforcedFromEnv(env = process.env) {
  return !(env.ACCOUNT_SECURITY_ENFORCED === 'false' && mayDisableAccountSecurity(env));
}

function accountGateBypassed(gate) {
  // A missing gate is a direct route-module configuration; it never bypasses a deployed service.
  if (!gate) return process.env.ACCOUNT_SECURITY_ENFORCED === 'false' && mayDisableAccountSecurity();
  return gate.enforced === false && mayDisableAccountSecurity();
}

function gateUnavailable(sendJson, response) {
  sendJson(response, 503, { error: 'account_security_unavailable' });
  return null;
}

module.exports = { mayDisableAccountSecurity, accountSecurityEnforcedFromEnv, accountGateBypassed, gateUnavailable };
