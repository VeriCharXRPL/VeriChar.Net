'use strict';

/**
 * VeriChar backend entry — exports modules.
 * Testnet by default; Mainnet gated by config.js and mainnetReadiness.js.
 */

module.exports = {
  config: require('./config'),
  api: require('./api'),
  client: require('./client'),
  condition: require('./condition'),
  escrow: require('./escrow'),
  reserves: require('./reserves'),
  monitor: require('./monitor'),
  oracle: require('./oracle'),
  compliance: require('./compliance'),
  organizationCredential: require('./organizationCredential'),
  auditMemo: require('./auditMemo'),
  multisig: require('./multisig'),
  fulfillmentCustody: require('./fulfillmentCustody'),
  publicRegistryCheck: require('./publicRegistryCheck'),
  credentialLifecycle: require('./credentialLifecycle'),
  depositGating: require('./depositGating'),
  escrowAutoCancel: require('./escrowAutoCancel'),
  walletProof: require('./walletProof'),
  waitlistUpdates: require('./waitlistUpdates'),
  vendorVerification: require('./vendorVerification'),
  mainnetReadiness: require('./mainnetReadiness'),
  vendorRegistryCheck: require('./vendorRegistryCheck'),
  verificationStandards: require('./verificationStandards'),
  enterpriseAnalytics: require('./enterpriseAnalytics'),
  monitoring: require('./monitoring'),
  scheduledScreening: require('./scheduledScreening'),
  donationRails: require('./donationRails'),
};
