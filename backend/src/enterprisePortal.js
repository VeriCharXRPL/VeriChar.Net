'use strict';

/**
 * Corporate & Enterprise Portal (server side). Thin, read-only wrapper over
 * enterpriseCore.js, the same dependency-free logic that runs inline in enterprise.html.
 *
 *   GET  /v1/enterprise/portal-config      → getPortalConfig()
 *   POST /v1/enterprise/policy/validate    → validatePolicy(body)
 *   POST /v1/enterprise/charity-matcher    → matchCharities(body)
 *
 * Server additions: requests are also checked with auditMemo's assertNoSecretKeys (so the
 * API refuses exactly what every other VeriChar route refuses), and server-generated audit
 * seeds come from node:crypto. Nothing is stored, signed, submitted, or moved.
 */

const { randomBytes } = require('node:crypto');
const { assertNoSecretKeys } = require('./auditMemo');
const core = require('./enterpriseCore');

const { PortalError } = core;

function refuseSecrets(body) {
  try {
    assertNoSecretKeys(body, 'body');
  } catch {
    throw new PortalError('secret_fields_not_accepted');
  }
}

function validatePolicy(body) {
  refuseSecrets(body);
  return core.validatePolicy(body);
}

function matchCharities(body, { nowMs = Date.now(), randomSeed = () => randomBytes(16).toString('hex') } = {}) {
  refuseSecrets(body);
  return core.matchCharities(body, { nowMs, randomSeed });
}

module.exports = {
  ...core,
  validatePolicy,
  matchCharities,
};
