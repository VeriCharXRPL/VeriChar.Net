'use strict';

/**
 * Honest, customized early-access waitlist milestone templates.
 * These are preview/draft only. This module does not send email.
 * Current public stage is XRPL Testnet verification; wallet-based
 * giving is not live, and product doors remain closed.
 */

const CURRENT_STAGE = 'testnet_verified';

const TRACKS = Object.freeze(['charity', 'vendor', 'enterprise', 'donor']);

const STAGES = Object.freeze([
  'testnet_verified',
  'oracle_pilot',
  'pre_launch',
  'mainnet_ready',
]);

const TRACK_LABELS = Object.freeze({
  charity: 'charity',
  vendor: 'vendor',
  enterprise: 'corporation',
  donor: 'donor',
});

const STAGE_TITLES = Object.freeze({
  testnet_verified: 'XRPL Testnet verification',
  oracle_pilot: 'Independent oracle pilot',
  pre_launch: 'Pre-launch review',
  mainnet_ready: 'Mainnet readiness',
});

const PUBLIC_ROADMAP_STAGES = Object.freeze([
  {
    id: 'testnet_verified',
    title: STAGE_TITLES.testnet_verified,
    status: 'current',
    summary:
      'Core XRPL architecture has been verified on the XRP Ledger Testnet, including on-chain audit memos, 2-of-2 double-oracle multisig, public-data credential checks, DepositAuth and Permissioned Domain gating, permissionless EscrowCancel, and wallet-ownership proof. Product donation doors remain closed. Wallet-based giving is not live. This is not an IRS determination or a legal sanctions clearance.',
  },
  {
    id: 'oracle_pilot',
    title: STAGE_TITLES.oracle_pilot,
    status: 'upcoming',
    summary:
      'A planned independent oracle pilot: large vendors may connect their own fulfillment or oracle feeds, and smaller vendors would submit verifiable proof of delivery before escrow can release. This stage is not current and is not a live payment product.',
  },
  {
    id: 'pre_launch',
    title: STAGE_TITLES.pre_launch,
    status: 'upcoming',
    summary:
      'Legal, security, and compliance review must be completed before any Mainnet product door can open. Joining the waitlist does not reserve access or imply a launch date.',
  },
  {
    id: 'mainnet_ready',
    title: STAGE_TITLES.mainnet_ready,
    status: 'upcoming',
    summary:
      'Mainnet product use, including wallet-based giving, would begin only after those reviews are signed off and the source-code product doors are deliberately opened. That has not happened. VeriChar remains Testnet-only.',
  },
]);

const TRACK_STAGE_SUMMARIES = Object.freeze({
  charity: {
    testnet_verified:
      'Charities can join the early-access waitlist. Public-data checks (IRS EO BMF, Pub 78, auto-revocation, and OFAC) and XLS-70 credentials have been exercised on Testnet only. A waitlist signup is not an IRS certification, a 501(c)(3) determination, or approval to receive live donations.',
    oracle_pilot:
      'When an independent oracle pilot actually opens, charities on this waitlist will be told what, if anything, they need to prepare. An oracle pilot is not Mainnet launch and not live public fundraising.',
    pre_launch:
      'Charity onboarding for any later launch would follow legal and compliance review. This stage is not current, and waitlist membership is not a listing or a certification.',
    mainnet_ready:
      'Live charity fundraising on Mainnet would start only after product doors are deliberately opened. That has not happened.',
  },
  vendor: {
    testnet_verified:
      'Vendors can join on an optional oracle-integrated track (using the vendor’s own fulfillment or oracle feed) or a proof-of-delivery track (escrow releases only after verifiable delivery evidence). No live payouts are occurring.',
    oracle_pilot:
      'A later oracle pilot would exercise those two vendor tracks. It is not current today and is not a guarantee of Mainnet timing or payment volume.',
    pre_launch:
      'Vendor participation in any later launch would follow legal and security review. This stage is not current.',
    mainnet_ready:
      'Live vendor payouts on Mainnet would start only after product doors are deliberately opened. That has not happened.',
  },
  enterprise: {
    testnet_verified:
      'Corporations can join the early-access waitlist for planned enterprise audit and reporting tooling. Sample portal figures on the public site are illustrative only. Paid enterprise services are not live.',
    oracle_pilot:
      'A later oracle pilot may inform how corporate reporting and audit trails are designed. This stage is not current, and it does not mean enterprise SaaS has launched.',
    pre_launch:
      'Enterprise access would follow legal, security, and commercial review. This stage is not current and does not reserve a seat.',
    mainnet_ready:
      'Paid enterprise services on Mainnet would start only after product doors are deliberately opened. That has not happened.',
  },
  donor: {
    testnet_verified:
      'Donors can join the early-access waitlist. The intended flow is donor-created XRPL conditional escrow payable to a vendor, with unfulfilled gifts returning to the donor after expiry. That flow has been exercised on Testnet only. No real donations are being accepted.',
    oracle_pilot:
      'A later oracle pilot would still not be a live donation product. Unfulfilled Testnet escrows already return to the donor after expiry.',
    pre_launch:
      'Wallet-based giving would open only after legal and compliance review. This stage is not current, and this waitlist is not a solicitation for funds.',
    mainnet_ready:
      'Live wallet-based giving on Mainnet would start only after product doors are deliberately opened. That has not happened.',
  },
});

function assertTrack(track) {
  if (!TRACKS.includes(track)) throw new Error('invalid_track');
  return track;
}

function assertStage(stage) {
  if (!STAGES.includes(stage)) throw new Error('invalid_stage');
  return stage;
}

function textOrEmpty(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function greeting(applicant) {
  const name = textOrEmpty(applicant && applicant.contactName);
  return name ? `Hello ${name},` : 'Hello,';
}

function orgClause(applicant) {
  const organizationName = textOrEmpty(applicant && applicant.organizationName);
  return organizationName ? ` for ${organizationName}` : '';
}

function vendorTrackSentence(applicant) {
  const tier = applicant && applicant.vendorTier;
  if (tier === 'oracle_integrated') {
    return ' You selected the oracle-integrated vendor track: a vendor-operated fulfillment or oracle feed can be used, and VeriChar does not operate that oracle.';
  }
  if (tier === 'proof_of_delivery') {
    return ' You selected the proof-of-delivery vendor track: payment stays locked in escrow until there is verifiable evidence that the stated goods or services were delivered. If that evidence is not provided before expiry, the XRP returns to the donor.';
  }
  return ' Vendors may choose an oracle-integrated track (using the vendor’s own fulfillment or oracle feed) or a proof-of-delivery track (release only after verifiable delivery evidence).';
}

function footer() {
  return [
    'This is a progress update on VeriChar’s early-access waitlist. It is not a solicitation for funds, an IRS determination, a tax receipt, or a notice that wallet-based giving is live. VeriChar remains Testnet-only until legal, security, and oracle gates are signed off and the product doors in source are deliberately opened.',
    '',
    '— VeriChar',
    'https://verichar.net',
  ].join('\n');
}

function buildMilestoneUpdate({ track, stage = CURRENT_STAGE, applicant = {} } = {}) {
  const kind = assertTrack(track);
  const selectedStage = assertStage(stage);
  const label = TRACK_LABELS[kind];
  const title = STAGE_TITLES[selectedStage];
  const summary = TRACK_STAGE_SUMMARIES[kind][selectedStage];
  const vendorNote = kind === 'vendor' ? vendorTrackSentence(applicant) : '';
  const subject = `VeriChar ${label} waitlist: ${title}`;
  const body = [
    greeting(applicant),
    '',
    `Thank you for joining VeriChar’s early-access waitlist${orgClause(applicant)} as a ${label}.`,
    '',
    `${summary}${vendorNote}`,
    '',
    `Current public stage: ${STAGE_TITLES[CURRENT_STAGE]}. The stage described in this note is “${title},” which is ${selectedStage === CURRENT_STAGE ? 'the current public stage' : 'not the current public stage'}.`,
    '',
    footer(),
  ].join('\n');

  return {
    track: kind,
    stage: selectedStage,
    subject,
    body,
    delivery: 'preview_only',
  };
}

function trackMilestones(track) {
  return STAGES.map((stage) => {
    const stageMeta = PUBLIC_ROADMAP_STAGES.find((item) => item.id === stage);
    return {
      id: stage,
      title: stageMeta.title,
      status: stageMeta.status,
      summary: TRACK_STAGE_SUMMARIES[track][stage],
    };
  });
}

function listMilestones() {
  return {
    currentStage: CURRENT_STAGE,
    network: 'testnet',
    givingLive: false,
    stages: PUBLIC_ROADMAP_STAGES.map((stage) => ({ ...stage })),
    tracks: {
      charity: { label: 'Charities', milestones: trackMilestones('charity') },
      vendor: { label: 'Vendors', milestones: trackMilestones('vendor') },
      enterprise: { label: 'Corporations', milestones: trackMilestones('enterprise') },
      donor: { label: 'Donors', milestones: trackMilestones('donor') },
    },
  };
}

module.exports = {
  CURRENT_STAGE,
  PUBLIC_ROADMAP_STAGES,
  STAGES,
  TRACKS,
  TRACK_LABELS,
  STAGE_TITLES,
  buildMilestoneUpdate,
  listMilestones,
};
