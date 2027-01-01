/**
 * VeriPro Job Connector: pure helpers shared by the VeriPro screens and tests.
 * Field names, enums, and limits match backend/src/veriproApi.js (PR #100) and validateNeedInput.
 * No network, no device APIs. Amounts are never converted between dollars and the settlement amount.
 */

export const MEMBER_ROLES = ['professional', 'tradesperson', 'supplier', 'client'] as const;
export const PRO_ACCEPT_ROLES = ['professional', 'tradesperson', 'supplier'] as const;
export type MemberRole = (typeof MEMBER_ROLES)[number];

export const TRADE_CATEGORIES = [
  'electrical', 'plumbing', 'hvac', 'roofing_structural', 'general_contracting',
  'medical_supplies', 'logistics_freight', 'emergency_equipment', 'civil_infrastructure', 'specialized_services',
] as const;
export type TradeCategory = (typeof TRADE_CATEGORIES)[number];

export const SOURCE_WINGS = ['veripro', 'verichar', 'verinow', 'vericare'] as const;
export type SourceWing = (typeof SOURCE_WINGS)[number];

export const PUBLIC_RECORD_SOURCES = [
  'state_contractor_license', 'state_business_registry', 'sam_gov', 'secretary_of_state', 'irs_eo_bmf', 'nppes_registry',
] as const;

export const SHIPPING_TIERS = [
  'same_day_local', 'domestic_express', 'freight_pallet', 'crew_dispatch', 'international_customs',
] as const;

export const CREW_DEFAULT_TRADES = [
  'electrical', 'plumbing', 'hvac', 'roofing_structural', 'general_contracting', 'civil_infrastructure',
] as const;

export const ROLE_LABEL: Record<MemberRole, string> = {
  professional: 'Professional',
  tradesperson: 'Tradesperson',
  supplier: 'Supplier',
  client: 'Client',
};

export const TRADE_LABEL: Record<string, string> = {
  electrical: 'Electrical',
  plumbing: 'Plumbing',
  hvac: 'HVAC',
  roofing_structural: 'Roofing & Structural',
  general_contracting: 'General Contracting',
  medical_supplies: 'Medical Supplies',
  logistics_freight: 'Logistics & Freight',
  emergency_equipment: 'Emergency Equipment',
  civil_infrastructure: 'Civil Infrastructure',
  specialized_services: 'Specialized Services',
};

export const RECORD_LABEL: Record<string, string> = {
  state_contractor_license: 'State contractor license',
  state_business_registry: 'State business registry',
  sam_gov: 'SAM.gov',
  secretary_of_state: 'Secretary of State',
  irs_eo_bmf: 'IRS exempt organization list',
  nppes_registry: 'NPPES registry',
};

export const TIER_LABEL: Record<string, string> = {
  same_day_local: 'Same-day local',
  domestic_express: 'Domestic express',
  freight_pallet: 'Freight / pallet',
  crew_dispatch: 'Crew dispatch',
  international_customs: 'International / customs',
};

export const WING_LABEL: Record<string, string> = {
  veripro: 'VeriPro',
  verichar: 'VeriChar',
  verinow: 'VeriNow',
  vericare: 'VeriCare',
};

export const JOB_STATUS_LABEL: Record<string, string> = {
  open: 'Open',
  accepted: 'Accepted',
  funded: 'Funded',
  completed: 'Completed',
  cancelled: 'Cancelled',
};

export function defaultTierForTrade(trade: string): string {
  return (CREW_DEFAULT_TRADES as readonly string[]).includes(trade) ? 'crew_dispatch' : 'domestic_express';
}

export function canAcceptJobs(role: string | null | undefined): boolean {
  return (PRO_ACCEPT_ROLES as readonly string[]).includes(role ?? '');
}

const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]{2,}$/;
const ADDRESS_RE = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isUuid(v: string): boolean { return UUID_RE.test(v); }

function textProblem(value: string, label: string, max: number): string | null {
  const t = value.trim();
  if (!t) return label + ' is required.';
  if (t.length > max || /[<>\u0000-\u001f]/.test(t)) return label + ' is too long or has characters that are not allowed.';
  return null;
}

export interface OnboardingForm {
  memberRole: string;
  organizationName: string;
  tradeCategory: string;
  jurisdiction: string;
  xrplAddress: string;
  walletProofToken?: string;
  recordSource: string;
  recordId: string;
  sourceUrl: string;
  contactEmail: string;
}

export interface RegisterBody {
  memberRole: string;
  organizationName: string;
  tradeCategory: string;
  jurisdiction: string;
  xrplAddress?: string;
  walletProofToken?: string;
  publicRecord: { source: string; recordId: string; sourceUrl?: string };
  contactEmail: string;
}

export function buildRegisterBody(f: OnboardingForm): { ok: true; body: RegisterBody } | { ok: false; problem: string } {
  if (!(MEMBER_ROLES as readonly string[]).includes(f.memberRole)) return { ok: false, problem: 'Choose how you are joining.' };
  if (!(TRADE_CATEGORIES as readonly string[]).includes(f.tradeCategory)) return { ok: false, problem: 'Choose a trade.' };
  for (const [v, label, max] of [[f.organizationName, 'Name', 160], [f.jurisdiction, 'State or area', 120], [f.recordId, 'Public record number', 120]] as const) {
    const p = textProblem(v, label, max);
    if (p) return { ok: false, problem: p };
  }
  const walletProofToken = f.walletProofToken?.trim() || undefined;
  const address = f.xrplAddress.trim();
  if (!walletProofToken && !ADDRESS_RE.test(address)) return { ok: false, problem: 'Enter your Xaman address. It starts with r.' };
  if (!(PUBLIC_RECORD_SOURCES as readonly string[]).includes(f.recordSource)) return { ok: false, problem: 'Choose the public record that lists you.' };
  const email = f.contactEmail.trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 200) return { ok: false, problem: 'Enter a full email address.' };
  const url = f.sourceUrl.trim();
  if (url) {
    if (url.length > 500 || !/^https:\/\//i.test(url)) return { ok: false, problem: 'The public record link must start with https://.' };
    try { new URL(url); } catch { return { ok: false, problem: 'The public record link is not a valid https link.' }; }
  }
  return {
    ok: true,
    body: {
      memberRole: f.memberRole,
      organizationName: f.organizationName.trim(),
      tradeCategory: f.tradeCategory,
      jurisdiction: f.jurisdiction.trim(),
      ...(walletProofToken ? { walletProofToken } : { xrplAddress: address }),
      publicRecord: { source: f.recordSource, recordId: f.recordId.trim(), ...(url ? { sourceUrl: url } : {}) },
      contactEmail: email,
    },
  };
}

export interface PostJobForm {
  posterMemberId: string;
  tradeCategory: string;
  jobTitle: string;
  jurisdiction: string;
  scopeSummary: string;
  amountUsd: string;
  unitPriceXrp: string;
  quantity: string;
  listingDays: string;
  cancelAfterDays: string;
  shippingTier: string;
  sourceWing: string;
}

export interface JobBody {
  postalCode?: string;
  posterMemberId: string;
  tradeCategory: string;
  jobTitle: string;
  jurisdiction: string;
  scopeSummary: string;
  amountUsd: number;
  unitPriceXrp: string;
  quantity: number;
  listingExpiresAt: string;
  cancelAfterDays: number;
  shippingTier?: string;
  sourceWing?: string;
}

/** Build POST /v1/veripro/jobs. Dollars and the settlement amount are both entered by the poster; neither is computed from the other. */
export function buildJobBody(f: PostJobForm, nowMs = Date.now()): { ok: true; body: JobBody } | { ok: false; problem: string } {
  if (!isUuid(f.posterMemberId)) return { ok: false, problem: 'Sign in with Xaman before posting a job.' };
  if (!(TRADE_CATEGORIES as readonly string[]).includes(f.tradeCategory)) return { ok: false, problem: 'Choose a trade.' };
  for (const [v, label, max] of [[f.jobTitle, 'Job title', 160], [f.jurisdiction, 'State or area', 120], [f.scopeSummary, 'What the job needs', 1000]] as const) {
    const p = textProblem(v, label, max);
    if (p) return { ok: false, problem: p };
  }
  const usd = f.amountUsd.trim();
  if (!/^\d+(\.\d{1,2})?$/.test(usd) || Number(usd) <= 0 || Number(usd) > 10_000_000) return { ok: false, problem: 'Enter the dollar amount, like 250 or 250.00.' };
  const xrp = f.unitPriceXrp.trim();
  if (!/^\d{1,12}(\.\d{1,6})?$/.test(xrp) || Number(xrp) <= 0) return { ok: false, problem: 'Enter the settlement amount per unit.' };
  const qty = Number(f.quantity.trim());
  if (!Number.isSafeInteger(qty) || qty < 1 || qty > 1_000_000) return { ok: false, problem: 'Quantity must be a whole number, 1 or more.' };
  const days = Number(f.listingDays.trim());
  if (!Number.isInteger(days) || days < 1 || days > 365) return { ok: false, problem: 'Listing days must be from 1 to 365.' };
  const cancel = Number(f.cancelAfterDays.trim());
  if (!Number.isInteger(cancel) || cancel < 1 || cancel > 365) return { ok: false, problem: 'Refund days must be from 1 to 365.' };
  if (f.shippingTier && !(SHIPPING_TIERS as readonly string[]).includes(f.shippingTier)) return { ok: false, problem: 'Choose a delivery tier.' };
  if (f.sourceWing && !(SOURCE_WINGS as readonly string[]).includes(f.sourceWing)) return { ok: false, problem: 'Choose where this job comes from.' };
  // Server requires listingExpiresAt more than 1 hour ahead and at most 365 days ahead.
  const expires = new Date(nowMs + days * 86_400_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return {
    ok: true,
    body: {
      posterMemberId: f.posterMemberId.toLowerCase(),
      tradeCategory: f.tradeCategory,
      jobTitle: f.jobTitle.trim(),
      jurisdiction: f.jurisdiction.trim(),
      scopeSummary: f.scopeSummary.trim(),
      amountUsd: Math.round(Number(usd) * 100) / 100,
      unitPriceXrp: xrp,
      quantity: qty,
      listingExpiresAt: expires,
      cancelAfterDays: cancel,
      ...(f.shippingTier ? { shippingTier: f.shippingTier } : {}),
      ...(f.sourceWing ? { sourceWing: f.sourceWing } : {}),
    },
  };
}

export type CharityArea = { kind: 'place' | 'county' | 'state'; name: string; state: string };

export const AREA_LABELS = {
  place: 'Within the {Town}, {ST} area',
  county: 'Within the {County} County, {ST} area',
  state: 'Within the {State} area',
} as const;

export function areaLabel(area: CharityArea | null | undefined): string {
  if (!area || !area.name) return '';
  if (area.kind === 'state') return AREA_LABELS.state.replace('{State}', () => area.name);
  const equivalent = area.kind === 'county' && (/ (Parish|Borough|Census Area|Municipality|Island)$/.test(area.name) || area.state === 'VI' || area.state === 'GU');
  const kind = equivalent ? 'place' : area.kind;
  const template = AREA_LABELS[kind];
  if (!template) return '';
  return template.replace(kind === 'county' ? '{County}' : '{Town}', () => area.name).replace('{ST}', () => area.state);
}

export interface VeriProJob {
  needId: string;
  item?: string;
  postalCode?: string | null;
  area?: CharityArea | null;
  preview?: boolean;
  confidentialityRequired?: boolean;
  posterMemberId: string;
  posterOrganization: string | null;
  acceptedProId: string | null;
  sourceWing: string;
  tradeCategory: string;
  jobTitle: string;
  jurisdiction: string;
  scopeSummary: string;
  amountUsd: number | string;
  unitPriceXrp: string | null;
  totalXrp: string | null;
  quantity: number;
  currency: string;
  status: string;
  destinationTag: number | null;
  cancelAfterDays: number | null;
  listingExpiresAt: string | null;
  shippingTier: string | null;
  escrowEligible: boolean;
  escrow: { id: string; status: string; destinationTag: number | null; cancelAfterIso: string | null } | null;
  latestProof: { id: string; status: string } | null;
  platformFeePercent: number;
}

export interface EscrowView {
  needId: string;
  jobStatus: string;
  escrowEligible: boolean;
  amountUsd: number | string;
  destinationTag: number | null;
  cancelAfterDays: number | null;
  shippingTier: string | null;
  escrow: { id: string; status: string; destinationTag: number | null; cancelAfterIso: string | null } | null;
  latestProof: { id: string; status: string; deliveredAt: string | null; decidedAt: string | null } | null;
  releaseKeysReady: boolean;
  platformFeePercent: number;
}

/** Plain status line for the live escrow check. Everyday words only. */
export function escrowStatusLine(v: EscrowView | null): string {
  if (!v) return 'No status yet.';
  if (!v.escrowEligible) return 'Waiting for a verified professional to accept this job. Funds lock only after Accept.';
  if (!v.escrow) return 'Accepted. Funds are not locked yet. The payer locks them directly to the professional.';
  if (v.escrow.status === 'released') return 'Completed. Payment was released to the professional.';
  if (v.escrow.status === 'cancelled' || v.escrow.status === 'refunded') return 'This lock ended and the funds went back to the payer.';
  if (v.latestProof?.status === 'confirmed') return 'Delivery confirmed. Payment releases to the professional.';
  if (v.latestProof?.status === 'pending') return 'Drop-off proof sent. Waiting for confirmation.';
  if (v.latestProof?.status === 'disputed') return 'A problem was reported with this delivery.';
  if (v.escrow.status === 'funded') return 'Funds are locked for this job. Send the drop-off proof when the work is done.';
  return 'Status: ' + v.escrow.status;
}

export function gateCopy(code: string): string | null {
  if (code === 'veripro_disabled') return 'VeriPro is in development. The Testnet pilot is closed right now.';
  if (code === 'mainnet_disabled' || code === 'compliance_closed') return 'VeriPro is in development and closed on Mainnet';
  return null;
}

export const VERIPRO_COPY: Record<string, string> = {
  veripro_disabled: 'VeriPro is in development. The Testnet pilot is closed right now.',
  mainnet_disabled: 'VeriPro is in development and closed on Mainnet',
  veripro_unavailable: 'VeriPro is not answering right now. Try again in a minute.',
  wallet_not_linked: 'That Xaman account is not registered with VeriPro yet. Register first, then sign in after review.',
  member_not_verified: 'This registration is still waiting for review. Sign in after it is verified.',
  pro_role_required: 'Only a verified professional, tradesperson, or supplier can accept a job.',
  cannot_accept_own_job: 'You cannot accept a job you posted.',
  job_already_accepted: 'Someone already accepted this job.',
  job_not_open: 'This job is no longer open.',
  job_not_found: 'We could not find that job.',
  vendor_bind_failed: 'This job could not be assigned. Nothing changed. Try again.',
  session_expired: 'Your sign-in ended. Sign in again.',
  unauthorized: 'Sign in with Xaman first.',
  xaman_rejected: 'Sign-in was cancelled. You can start again.',
  xaman_expired: 'That request expired. Start again.',
  xaman_busy: 'Xaman is busy. Try again in a minute.',
  xaman_unavailable: 'Xaman is not answering right now. Try again in a minute.',
  invalid_email_token: 'That email code is not right. Check it and try again.',
  email_challenge_expired: 'That email code expired. Register again to get a new one.',
  email_already_verified: 'This email is already confirmed.',
  member_address_taken: 'That Xaman address is already registered.',
  member_not_found: 'We could not find that registration.',
  account_session_required: 'Sending this proof needs the professional’s VeriChar sign-in on this phone. The photo was checked and deleted. Nothing was sent.',
  account_security_required: 'Sending this proof needs your VeriChar sign-in with passcode and 2-step on this phone. Nothing was sent. Sign in below, then send the proof again.',
  second_factor_required: 'Finish your passcode and 2-step check, then send the proof again. Nothing was sent.',
  passcode_verification_required: 'Enter your passcode, then send the proof again. Nothing was sent.',
  wallet_link_required: 'Link the Xaman account you signed in with to your VeriChar sign-in, then send the proof again. Nothing was sent.',
  account_mismatch: 'This VeriChar sign-in is not linked to the Xaman account you use for VeriPro. Nothing was sent.',
  step_up_required: 'Confirm it’s you, then send the proof again.',
  need_limit_reached: 'This account already has as many open jobs as it can list.',
  job_already_funded: 'Funds are already locked for this job, so it cannot be withdrawn.',
};
