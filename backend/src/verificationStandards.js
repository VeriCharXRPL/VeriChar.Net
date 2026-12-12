'use strict';

/**
 * VeriChar verification standards. Public, read-only, machine-readable.
 *
 * One place that states exactly what VeriChar asks for and checks, for:
 *   - Charities: the Open model and the VeriChar Verified tier,
 *   - Vendors: the Open model, the VeriChar Verified tier, and the two fulfillment tiers,
 *   - Donors: conditional escrow, From Dust to Dreams, and Yield for Good,
 *   - Enterprise analytics (detail in enterpriseAnalytics.js).
 * The site renders it and auditors or integrators can read it at GET /v1/verification-standards.
 *
 * Every item carries a status, so nothing is overstated:
 *   implemented_testnet  code in this repo, unit-tested, exercised on XRPL Testnet where it touches the ledger
 *   reviewer_manual      a human reviewer checks it against the named public source; not automated yet
 *   design_rule          a rule of the design that code alone cannot enforce on XRPL today
 *   roadmap              planned; not built and not live
 * Every source is an official public publisher (.gov, xrpl.org) or a named public mirror.
 * No paid KYC vendor is required. Nothing here opens a product door in compliance.js.
 * Grounded in verichar-whitepaper-v0.9.md (founder: Brianne Salato).
 */

const { DEFAULT_EXPIRATION_SECONDS, MAX_EXPIRATION_SECONDS } = require('./credentialLifecycle');
const { CREDENTIAL_TYPE } = require('./organizationCredential');
const { escrowFinishFeeDrops } = require('./escrow');
const { STANDARD_FULFILLMENT_BYTES, ORACLE_ROLES, RECEIVER_ROLES, EVIDENCE_KINDS } = require('./vendorVerification');
const { POLICY: CHARITY_POLICY } = require('./publicRegistryCheck');
const { POLICY: VENDOR_POLICY, TOKEN_PREFIX, STATE_RECORD_MAX_AGE_MS } = require('./vendorRegistryCheck');
const { CLOSED } = require('./compliance');

const VERSION = 1;
const POLICY = 'verichar/verification-standards/v1';
const STATUSES = Object.freeze(['implemented_testnet', 'reviewer_manual', 'design_rule', 'roadmap']);
const DAY = 24 * 60 * 60;

const deepFreeze = (o) => {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o)) deepFreeze(v);
  }
  return o;
};

const src = (id, name, publisher, url) => ({ id, name, publisher, url });

const SOURCES = {
  irs_teos: src('irs_teos', 'Tax Exempt Organization Search (TEOS) and bulk data downloads', 'Internal Revenue Service',
    'https://www.irs.gov/charities-non-profits/tax-exempt-organization-search-bulk-data-downloads'),
  irs_eo_bmf: src('irs_eo_bmf', 'Exempt Organizations Business Master File Extract (EO BMF)', 'Internal Revenue Service',
    'https://www.irs.gov/charities-non-profits/exempt-organizations-business-master-file-extract-eo-bmf'),
  irs_pub78: src('irs_pub78', 'Publication 78 data (organizations eligible to receive deductible contributions)', 'Internal Revenue Service',
    'https://www.irs.gov/charities-non-profits/tax-exempt-organization-search-bulk-data-downloads'),
  irs_auto_revocation: src('irs_auto_revocation', 'Automatic Revocation of Exemption List (with reinstatement dates)', 'Internal Revenue Service',
    'https://www.irs.gov/charities-non-profits/tax-exempt-organization-search-bulk-data-downloads'),
  irs_990: src('irs_990', 'Form 990 / 990-EZ / 990-PF e-file data and 990-N (e-Postcard)', 'Internal Revenue Service',
    'https://www.irs.gov/charities-non-profits/form-990-series-downloads'),
  irs_990n: src('irs_990n', 'Form 990-N (e-Postcard) annual filing requirement', 'Internal Revenue Service',
    'https://www.irs.gov/charities-non-profits/annual-electronic-filing-requirement-for-small-exempt-organizations-form-990-n-e-postcard'),
  propublica_990: src('propublica_990', 'Nonprofit Explorer (public mirror of IRS Form 990 data)', 'ProPublica',
    'https://projects.propublica.org/nonprofits/'),
  ofac_sdn: src('ofac_sdn', 'Specially Designated Nationals and Blocked Persons List (SDN)', 'U.S. Department of the Treasury, OFAC',
    'https://ofac.treasury.gov/specially-designated-nationals-and-blocked-persons-list-sdn-human-readable-lists'),
  ofac_formats: src('ofac_formats', 'SDN legacy flat files: SDN.CSV, ALT.CSV, SDN_COMMENTS.CSV', 'U.S. Department of the Treasury, OFAC',
    'https://ofac.treasury.gov/sdn-list-data-formats-data-schemas/tutorial-on-the-use-of-list-related-legacy-flat-files'),
  state_ag: src('state_ag', 'State attorney general (charitable solicitation registration)', 'USA.gov directory of state attorneys general',
    'https://www.usa.gov/state-attorney-general'),
  sam_entity: src('sam_entity', 'SAM.gov entity registration and Unique Entity ID (UEI)', 'U.S. General Services Administration',
    'https://open.gsa.gov/api/entity-api/'),
  sam_exclusions: src('sam_exclusions', 'SAM.gov Exclusions public extract (debarred / suspended / excluded parties)', 'U.S. General Services Administration',
    'https://open.gsa.gov/api/sam-entity-extracts-api/'),
  sos_registration: src('sos_registration', 'Secretary of State business-entity record (registration and good standing)', 'State Secretary of State (guide: U.S. Small Business Administration)',
    'https://www.sba.gov/business-guide/launch-your-business/register-your-business'),
  irs_tin_matching: src('irs_tin_matching', 'TIN Matching (authorized payers only; not a public lookup)', 'Internal Revenue Service',
    'https://www.irs.gov/tax-professionals/taxpayer-identification-number-tin-matching'),
  bbb: src('bbb', 'Better Business Bureau business profile (optional, not government)', 'BBB',
    'https://www.bbb.org/'),
  xrpl_toml: src('xrpl_toml', 'xrp-ledger.toml (domain ↔ account linking)', 'xrpl.org', 'https://xrpl.org/docs/references/xrp-ledger-toml'),
  xrpl_keys: src('xrpl_keys', 'Cryptographic keys and address derivation', 'xrpl.org', 'https://xrpl.org/docs/concepts/accounts/cryptographic-keys'),
  xrpl_credentials: src('xrpl_credentials', 'Credentials (XLS-70)', 'xrpl.org', 'https://xrpl.org/docs/concepts/decentralized-storage/credentials'),
  xrpl_credential_create: src('xrpl_credential_create', 'CredentialCreate', 'xrpl.org', 'https://xrpl.org/docs/references/protocol/transactions/types/credentialcreate'),
  xrpl_credential_delete: src('xrpl_credential_delete', 'CredentialDelete', 'xrpl.org', 'https://xrpl.org/docs/references/protocol/transactions/types/credentialdelete'),
  xrpl_permissioned_domains: src('xrpl_permissioned_domains', 'Permissioned Domains', 'xrpl.org', 'https://xrpl.org/docs/concepts/tokens/decentralized-exchange/permissioned-domains'),
  xrpl_deposit_auth: src('xrpl_deposit_auth', 'Deposit Authorization', 'xrpl.org', 'https://xrpl.org/docs/concepts/accounts/depositauth'),
  xrpl_deposit_preauth: src('xrpl_deposit_preauth', 'DepositPreauth', 'xrpl.org', 'https://xrpl.org/docs/references/protocol/transactions/types/depositpreauth'),
  xrpl_multisig: src('xrpl_multisig', 'Multi-signing', 'xrpl.org', 'https://xrpl.org/docs/concepts/accounts/multi-signing'),
  xrpl_escrow: src('xrpl_escrow', 'Escrow', 'xrpl.org', 'https://xrpl.org/docs/concepts/payment-types/escrow'),
  xrpl_escrow_create: src('xrpl_escrow_create', 'EscrowCreate', 'xrpl.org', 'https://xrpl.org/docs/references/protocol/transactions/types/escrowcreate'),
  xrpl_escrow_finish: src('xrpl_escrow_finish', 'EscrowFinish', 'xrpl.org', 'https://xrpl.org/docs/references/protocol/transactions/types/escrowfinish'),
  xrpl_escrow_cancel: src('xrpl_escrow_cancel', 'EscrowCancel', 'xrpl.org', 'https://xrpl.org/docs/references/protocol/transactions/types/escrowcancel'),
  xrpl_reserves: src('xrpl_reserves', 'Reserves', 'xrpl.org', 'https://xrpl.org/docs/concepts/accounts/reserves'),
  xrpl_tx_cost: src('xrpl_tx_cost', 'Transaction cost', 'xrpl.org', 'https://xrpl.org/docs/concepts/transactions/transaction-cost'),
  xrpl_memos: src('xrpl_memos', 'Transaction common fields (Memos)', 'xrpl.org', 'https://xrpl.org/docs/references/protocol/transactions/common-fields'),
  xrpl_vaults: src('xrpl_vaults', 'Single Asset Vaults', 'xrpl.org', 'https://xrpl.org/docs/concepts/tokens/single-asset-vaults'),
  xrpl_lending: src('xrpl_lending', 'Lending Protocol', 'xrpl.org', 'https://xrpl.org/docs/concepts/tokens/lending-protocol'),
  xrpl_amendments: src('xrpl_amendments', 'Known amendments (activation status)', 'xrpl.org', 'https://xrpl.org/resources/known-amendments'),
};

const item = (id, title, status, detail, extra = {}) => ({ id, title, status, detail, ...extra });

const CHARITY_REASON_CODES = [
  'dataset_missing:<dataset>', 'dataset_invalid:<dataset>', 'invalid_ein', 'invalid_legal_name', 'invalid_xrpl_address',
  'eo_bmf_not_found', 'eo_bmf_not_501c3', 'pub78_not_listed', 'irs_auto_revoked',
  'ofac_sdn_name_match', 'ofac_sdn_xrpl_address_match',
];

const VENDOR_REASON_CODES = [
  'dataset_missing:<dataset>', 'dataset_invalid:<dataset>', 'invalid_ein', 'invalid_legal_name', 'invalid_dba_names',
  'invalid_officer_names', 'invalid_payout_address', 'invalid_vendor_tier',
  'ofac_sdn_name_match', 'ofac_sdn_xrpl_address_match',
  'sam_uei_invalid', 'sam_registration_inactive', 'sam_registration_expired',
  'sam_exclusion_name_match', 'sam_exclusion_uei_match',
  'state_registration_missing', 'state_jurisdiction_invalid', 'state_not_good_standing', 'state_source_not_government', 'state_record_stale',
  'domain_proof_missing', 'domain_invalid', 'domain_method_invalid', 'domain_token_invalid', 'domain_token_not_found',
  'wallet_proof_missing', 'wallet_proof_malformed_challenge', 'wallet_proof_malformed_public_key', 'wallet_proof_malformed_signature',
  'wallet_proof_not_yet_valid', 'wallet_proof_expired', 'wallet_proof_address_mismatch', 'wallet_proof_bad_signature',
  'wallet_proof_ein_mismatch', 'licenses_invalid', 'license_not_active',
];

const ESCROW_FINISH_FEE_DROPS = escrowFinishFeeDrops('00'.repeat(STANDARD_FULFILLMENT_BYTES));

const STANDARDS = deepFreeze({
  version: VERSION,
  policy: POLICY,
  founder: 'Brianne Salato',
  whitepaper: 'verichar-whitepaper-v0.9.md',
  network: 'testnet',
  giving_live: false,
  statuses: STATUSES,
  principles: [
    'Proof before payment: funds lock in the donor\'s own XRPL conditional escrow and release only to the vendor after verified delivery.',
    'Charities never receive, hold, or spend the funds. VeriChar never holds funds, keys, release keys, or fulfillments, and never co-signs.',
    'Unreleased escrows return 100% of the escrowed amount to the donor with EscrowCancel after CancelAfter; anyone may submit the cancel.',
    'Free for donors, charities, and vendors: 0% VeriChar fee. Only the XRPL network fee applies.',
    'Public data only, no paid KYC vendor. Personal data and documents stay off-chain and encrypted; only SHA-256 hashes, reason codes, and credential status go on the ledger.',
    'A VeriChar credential is VeriChar\'s attestation about a dated public snapshot. It is not an IRS determination, a legal sanctions clearance, or a tax receipt.',
  ],
  sources: SOURCES,

  charity: {
    open: {
      title: 'Open model',
      status: 'roadmap',
      summary: 'Anyone can start a VeriChar need page and ask for a specific, itemized need. Donors decide whether to give. Open pages carry no VeriChar Verified badge.',
      requests: [
        item('contact', 'Contact name and email', 'implemented_testnet', 'Collected by the early-access waitlist and encrypted at rest (applicationData.js). Never on-chain.'),
        item('itemized_need', 'Itemized need: what, quantity, price, and the named vendor that will supply it', 'roadmap', 'Open need pages are not live. Verified charities can list itemized needs in the Testnet Charity Portal (see VeriChar Verified).'),
        item('reason', 'The specific reason for the request, in the requester\'s own words', 'roadmap', 'Shown to donors as written. VeriChar does not vouch for it on the Open model.'),
        item('vendor_destination', 'A vendor XRPL address as the only escrow destination', 'design_rule', 'Funds can only ever go to the vendor, never to the requester.'),
      ],
      donor_protections: [
        'Every gift is the donor\'s own EscrowCreate payable to the vendor, with a PREIMAGE-SHA-256 condition and a mandatory CancelAfter.',
        'Release requires the vendor fulfillment tiers below (two independent confirmations); otherwise the escrow returns to the donor.',
        'Gifts to Open pages or to named individuals are generally not tax-deductible charitable contributions. VeriChar issues no tax receipts.',
      ],
    },
    verichar_verified: {
      title: 'VeriChar Verified',
      policy: CHARITY_POLICY,
      summary: 'A 501(c)(3) that passes every public-registry check below receives an on-chain XRPL Credential. Checks are re-run automatically; a failing check revokes the credential.',
      requests: [
        item('legal_name', 'Legal organization name exactly as registered with the IRS', 'implemented_testnet', 'Matched against IRS EO BMF and screened against OFAC SDN (publicRegistryCheck.js).'),
        item('ein', 'EIN (9 digits)', 'implemented_testnet', 'Encrypted off-chain. Only a SHA-256 subject hash appears in audit data. Never written to the ledger.'),
        item('xrpl_account', 'The charity\'s classic XRPL account', 'implemented_testnet', 'Screened against XRP addresses OFAC lists in SDN remarks; proven by a wallet-ownership signature.'),
        item('website', 'Official website domain', 'reviewer_manual', 'Domain control via DNS TXT or /.well-known/ token, and optionally an xrp-ledger.toml listing the account.'),
        item('state_registration', 'State charitable-solicitation registration (or exemption) and Secretary of State good standing', 'reviewer_manual', 'Checked against the state attorney general and Secretary of State public records for each state where the charity solicits.'),
        item('filings', 'Most recent Form 990, 990-EZ, 990-PF, or 990-N', 'reviewer_manual', 'Confirms the organization is filing; IRS e-file data or ProPublica Nonprofit Explorer.'),
        item('contact', 'Authorized officer contact', 'implemented_testnet', 'Encrypted at rest; never on-chain.'),
        item('itemized_need_listing', 'Itemized needs: item, quantity, unit price in XRP, the named vendor and its classic XRPL account, a description, a listing end date, and the escrow CancelAfter window', 'implemented_testnet', 'Charity Portal (charity.html; charityPortal.js, charityPortalApi.js). Sign-in is the wallet-ownership proof, and only a charity application in verified status can create, edit, or withdraw needs. The vendor must differ from the charity account. RLUSD stays unavailable until its issuer enables Allow Trust Line Locking. A listing is not a donation or a receipt.', { sources: ['xrpl_keys'] }),
      ],
      checks: [
        item('eo_bmf', 'Listed in IRS EO BMF with subsection 03 (501(c)(3))', 'implemented_testnet', 'Fails closed on a miss or any other subsection.', { sources: ['irs_teos', 'irs_eo_bmf'], reason_codes: ['eo_bmf_not_found', 'eo_bmf_not_501c3'] }),
        item('pub78', 'Listed in IRS Publication 78 data (deductibility eligibility)', 'implemented_testnet', 'Deductibility status code recorded.', { sources: ['irs_pub78'], reason_codes: ['pub78_not_listed'] }),
        item('auto_revocation', 'Not on the IRS Automatic Revocation of Exemption list, unless reinstated', 'implemented_testnet', 'A revocation with a reinstatement date does not block; an active revocation does.', { sources: ['irs_auto_revocation'], reason_codes: ['irs_auto_revoked'] }),
        item('form_990', 'Files Form 990 / 990-EZ / 990-PF / 990-N', 'reviewer_manual', 'Three consecutive missed years trigger IRS automatic revocation, which the check above catches.', { sources: ['irs_990', 'irs_990n', 'propublica_990'] }),
        item('ofac', 'OFAC SDN screen: legal name, aliases, and listed XRP wallet addresses', 'implemented_testnet', 'SDN.CSV, ALT.CSV, and SDN_COMMENTS.CSV all required (XRP addresses can overflow into the comments file). A hit needs human review.', { sources: ['ofac_sdn', 'ofac_formats'], reason_codes: ['ofac_sdn_name_match', 'ofac_sdn_xrpl_address_match'] }),
        item('state', 'State AG charity registration and Secretary of State good standing', 'reviewer_manual', 'Not automated: no single national registry exists.', { sources: ['state_ag', 'sos_registration'] }),
        item('domain', 'Domain ownership (DNS TXT or /.well-known/ token; xrp-ledger.toml)', 'reviewer_manual', `Token format: ${TOKEN_PREFIX}<token>. Automated for vendors in vendorRegistryCheck.js.`, { sources: ['xrpl_toml'] }),
        item('wallet', 'XRPL wallet-ownership proof bound to address, EIN, domain, and a one-time nonce', 'implemented_testnet', 'walletProof.js; POST /v1/wallet-proof/challenge and /verify. No secret leaves the wallet.', { sources: ['xrpl_keys'] }),
        item('snapshot_hashes', 'Every dataset snapshot is SHA-256 hashed so the decision can be reproduced', 'implemented_testnet', 'Only hashes and reason codes go into the verichar/verification audit memo.', { sources: ['xrpl_memos'] }),
      ],
      on_chain: [
        item('credential_create', `XRPL Credential (CredentialCreate), type ${CREDENTIAL_TYPE}`, 'implemented_testnet', `Default expiration ${DEFAULT_EXPIRATION_SECONDS / DAY} days, maximum ${MAX_EXPIRATION_SECONDS / DAY} days, so a credential cannot outlive its evidence for long. The charity accepts it with CredentialAccept.`, { sources: ['xrpl_credentials', 'xrpl_credential_create'] }),
        item('gating', 'Permissioned Domain membership and DepositAuth / DepositPreauth (AuthorizeCredentials)', 'implemented_testnet', 'Only credentialed accounts pass the gate (depositGating.js).', { sources: ['xrpl_permissioned_domains', 'xrpl_deposit_auth', 'xrpl_deposit_preauth'] }),
        item('auto_recheck_revoke', 'Automated re-check and auto-revoke (CredentialDelete) with a hash-only verichar/credential-delete memo', 'implemented_testnet', 'credentialLifecycle.js reconciles the on-ledger credential against a fresh public-registry report: issue, keep, or revoke.', { sources: ['xrpl_credential_delete', 'xrpl_memos'] }),
        item('revoke_only_checker', 'The scheduled checker can only revoke; it can never issue or move funds', 'design_rule', 'Honest limit: XRPL keys are not scoped by transaction type. Until a revoke-only path is deployed, short expirations do the work: an expired credential stops passing DepositPreauth and domain checks, and any account may delete it.', { sources: ['xrpl_credential_delete'] }),
        item('multisig_issue', 'Issuing a credential requires multi-signature on the issuer account', 'design_rule', 'SignerListSet and master-key disable are exercised on Testnet (multisig.js); the production issuer signer set is not yet configured.', { sources: ['xrpl_multisig'] }),
      ],
      reason_codes: CHARITY_REASON_CODES,
      honest_limits: [
        'The credential is VeriChar\'s attestation about a dated public snapshot, not an IRS determination and not a legal sanctions clearance.',
        'Marking a charity verified as a product action is a closed product door (403 compliance_closed) until counsel signs off.',
      ],
    },
  },

  vendor: {
    open: {
      title: 'Open model',
      status: 'roadmap',
      summary: 'Any vendor can be named on a need and receive escrow payments to its own XRPL address. Release still requires a fulfillment tier below.',
      requests: [
        item('contact', 'Business name, contact, and website', 'implemented_testnet', 'Collected by the early-access waitlist (kind = vendor); encrypted at rest.'),
        item('payout_address', 'XRPL payout address (the escrow Destination)', 'design_rule', 'The only place a gift can ever be paid.'),
        item('tier', 'Fulfillment tier: oracle_integrated or proof_of_delivery', 'implemented_testnet', 'Collected at intake (VENDOR_TIERS) and enforced by the release gate (vendorVerification.js).'),
      ],
    },
    verichar_verified: {
      title: 'VeriChar Verified vendor',
      policy: VENDOR_POLICY,
      summary: 'Public government records plus cryptographic proofs, evaluated by vendorRegistryCheck.js. Fail-closed; only hashes and reason codes leave the check.',
      requests: [
        item('legal_name', 'Legal business name and every DBA', 'implemented_testnet', 'Screened against OFAC SDN and SAM.gov Exclusions.'),
        item('officers', 'Principal officers / owners and known aliases', 'implemented_testnet', 'Screened, then only hashed. Never returned, never on-chain.'),
        item('ein', 'EIN / Tax ID', 'implemented_testnet', 'Kept strictly off-chain and encrypted; bound into the wallet-ownership proof; only a SHA-256 subject hash is recorded. IRS TIN Matching is open to authorized payers only, so a reviewer also checks the IRS EIN assignment letter off-chain.'),
        item('state_registration', 'Secretary of State entity record showing active / good standing', 'implemented_testnet', `From an https .gov or .us source, retrieved within ${STATE_RECORD_MAX_AGE_MS / (DAY * 1000)} days.`),
        item('sam', 'SAM.gov UEI (if registered)', 'implemented_testnet', 'Optional. If supplied it must be Active and unexpired, and the UEI is screened against SAM.gov Exclusions.'),
        item('domain', 'Website domain', 'implemented_testnet', `DNS TXT record or /.well-known/ file containing ${TOKEN_PREFIX}<one-time token>.`),
        item('wallet', 'XRPL payout wallet', 'implemented_testnet', 'walletProof.js signature from the payout address, bound to the same EIN.'),
        item('licenses', 'State contractor or merchant license; BBB profile (optional, where applicable)', 'implemented_testnet', 'If supplied, each must be active.'),
      ],
      checks: [
        item('ofac', 'OFAC SDN: business name, DBAs, officers / aliases, and XRPL payout wallet', 'implemented_testnet', 'Same OFAC parser as charities (publicRegistryCheck.js loadOfacSnapshots / screenOfac).', { sources: ['ofac_sdn', 'ofac_formats'], reason_codes: ['ofac_sdn_name_match', 'ofac_sdn_xrpl_address_match'] }),
        item('sam_exclusions', 'SAM.gov Exclusions: not debarred, suspended, or excluded', 'implemented_testnet', 'Read by header name; name, alias (Cross-Reference), and UEI matched. Automated daily dataset (npm run sam:sync); the vendor name is re-screened at every gift start and charity-half step (fail-closed).', { sources: ['sam_exclusions'], reason_codes: ['sam_exclusion_name_match', 'sam_exclusion_uei_match'] }),
        item('sam_registration', 'SAM.gov entity registration active (when supplied)', 'implemented_testnet', 'Optional for small vendors.', { sources: ['sam_entity'], reason_codes: ['sam_uei_invalid', 'sam_registration_inactive', 'sam_registration_expired'] }),
        item('state', 'Secretary of State good standing', 'implemented_testnet', 'Status, government source, and freshness all checked.', { sources: ['sos_registration'], reason_codes: ['state_registration_missing', 'state_jurisdiction_invalid', 'state_not_good_standing', 'state_source_not_government', 'state_record_stale'] }),
        item('domain', 'Domain control token', 'implemented_testnet', 'Exact token match; only the domain hash is recorded.', { sources: ['xrpl_toml'], reason_codes: ['domain_proof_missing', 'domain_invalid', 'domain_method_invalid', 'domain_token_invalid', 'domain_token_not_found'] }),
        item('wallet', 'Wallet-ownership proof for the payout address and EIN', 'implemented_testnet', 'Public key must derive to the payout address.', { sources: ['xrpl_keys'], reason_codes: ['wallet_proof_missing', 'wallet_proof_address_mismatch', 'wallet_proof_ein_mismatch', 'wallet_proof_bad_signature', 'wallet_proof_expired'] }),
        item('tin', 'EIN confirmation', 'reviewer_manual', 'IRS TIN Matching is not a public lookup.', { sources: ['irs_tin_matching'] }),
        item('bbb', 'BBB profile', 'reviewer_manual', 'Optional context only; not a government source and never required.', { sources: ['bbb'] }),
      ],
      reason_codes: VENDOR_REASON_CODES,
    },
    fulfillment_tiers: [
      {
        id: 'oracle_integrated',
        tier: 1,
        title: 'Tier 1 — Large vendors: oracle-integrated',
        status: 'implemented_testnet',
        summary: 'Direct integration with the vendor\'s fulfillment data plus an independent delivery / carrier feed. Both must sign an attestation bound to the escrow (2 of 2 independent oracles, neither run by VeriChar).',
        required_oracle_roles: ORACLE_ROLES,
        config: 'VENDOR_ORACLE_REGISTRY_JSON (fail-closed until populated)',
        module: 'backend/src/vendorVerification.js',
      },
      {
        id: 'proof_of_delivery',
        tier: 2,
        title: 'Tier 2 — Small and local vendors: verifiable proof of delivery',
        status: 'implemented_testnet',
        summary: 'A bundle of SHA-256 hashes of the invoice, receipt, and delivery confirmation (never raw PII on-chain), signed by the vendor\'s verified XRPL wallet and countersigned by the receiving charity\'s verified wallet (or an independent verifier) before EscrowFinish.',
        evidence_kinds: EVIDENCE_KINDS,
        countersigner_roles: RECEIVER_ROLES,
        config: 'VENDOR_POD_TRUSTED_RECEIVERS_JSON (fail-closed until populated)',
        module: 'backend/src/vendorVerification.js',
      },
    ],
    endpoint: 'POST /v1/networks/testnet/vendor-verification/verify (stateless; refuses seeds, secrets, preimages, and fulfillments)',
  },

  donor: {
    programs: [
      {
        id: 'conditional_escrow',
        title: 'Conditional escrow giving',
        status: 'implemented_testnet',
        summary: 'The donor\'s own wallet signs EscrowCreate payable to the verified vendor, with a PREIMAGE-SHA-256 condition and a mandatory CancelAfter. EscrowFinish pays the vendor only after both confirmations. EscrowCancel returns 100% of the escrowed amount to the donor if delivery is never verified.',
        sources: ['xrpl_escrow', 'xrpl_escrow_create', 'xrpl_escrow_finish', 'xrpl_escrow_cancel'],
        live: false,
      },
      {
        id: 'from_dust_to_dreams',
        title: 'From Dust to Dreams — crypto dust round-ups',
        status: 'roadmap',
        summary: 'Spare crypto "dust" and opt-in micro round-ups accumulate in the donor\'s own wallet, tracked transparently, until they reach the minimum gift size; then the donor signs one escrow toward a verified need. VeriChar never holds the dust.',
        honest_limits: [
          'XRPL reserves and EscrowFinish costs set a practical minimum gift size, so tiny amounts must accumulate first.',
          'Round-ups are opt-in and donor-signed. No automatic debit of any wallet exists.',
        ],
        sources: ['xrpl_reserves', 'xrpl_tx_cost'],
        live: false,
      },
      {
        id: 'yield_for_good',
        title: 'Yield for Good — endowment model (roadmap, Testnet-first)',
        status: 'roadmap',
        summary: 'A donor-funded endowment principal could sit in an XRPL Single Asset Vault in the donor\'s own name, with only the yield flowing into conditional escrows for verified needs. The principal stays with the donor (or flows to the cause if they choose).',
        honest_limits: [
          'Not built and not live. It activates only after the XRPL Lending Protocol has a proven safety track record and after independent audit and legal sign-off.',
          'Funds inside an escrow cannot earn yield at the same time; escrowed funds stay locked and untouched.',
          'XRPL Lending Protocol loans are uncollateralized and rely on off-chain underwriting; first-loss capital does not eliminate credit risk, so principal can be lost. No APY is promised.',
          'Any rate on verichar.net is a number the visitor typed into an illustrative calculator.',
        ],
        sources: ['xrpl_vaults', 'xrpl_lending', 'xrpl_amendments'],
        live: false,
      },
    ],
    fees: {
      verichar_fee_percent: 0,
      network_fee_note: 'Only XRPL network fees apply, paid in drops (1 XRP = 1,000,000 drops), and they are subject to validator fee voting.',
      escrow_create_fee_drops_reference: '10',
      escrow_finish_fee_drops_standard_fulfillment: ESCROW_FINISH_FEE_DROPS,
      owner_reserve_note: 'Each open escrow adds one object to the donor\'s owner reserve (about 0.2 XRP on Mainnet at last vote). The reserve is locked, not spent, and frees up when the escrow is finished or cancelled.',
      sources: ['xrpl_tx_cost', 'xrpl_reserves'],
    },
  },

  enterprise: {
    endpoint: 'GET /v1/enterprise/analytics-schema',
    status: 'roadmap',
    summary: 'Corporate & Enterprise Analytics is the paid, transparent revenue model. Giving stays free for donors, charities, and vendors.',
  },

  guardrails: {
    network: 'testnet only (config.js)',
    mainnet_api: '404 network_unavailable',
    product_doors: '403 compliance_closed',
    product_doors_closed: Object.keys(CLOSED).filter((k) => CLOSED[k] === false),
    signing_seed_endpoints: 'none (POST /v1/networks/testnet/credentials answers 405)',
    pii_on_chain: 'none (hashes and reason codes only)',
  },
});

function getVerificationStandards() {
  return STANDARDS;
}

module.exports = {
  VERSION,
  POLICY,
  STATUSES,
  SOURCES: STANDARDS.sources,
  CHARITY_REASON_CODES: STANDARDS.charity.verichar_verified.reason_codes,
  VENDOR_REASON_CODES: STANDARDS.vendor.verichar_verified.reason_codes,
  getVerificationStandards,
};
