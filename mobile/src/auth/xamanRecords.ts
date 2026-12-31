import type { DeferredRequest, PendingRequest, RecoveredSignature, XamanOwner } from './xamanSession.ts';

type Data = Record<string, unknown>;
const object = (v: unknown): Data => v && typeof v === 'object' && !Array.isArray(v) ? v as Data : {};

function safeString(v: unknown): string | undefined {
  if (typeof v !== 'string' || !v) return undefined;
  // Never copy credentials or contact details into a saved signing outcome.
  if (/vcs_|vcas_|@/.test(v)) return undefined;
  return v;
}
function firstString(...values: unknown[]): string | undefined {
  for (const v of values) {
    const s = safeString(v);
    if (s !== undefined) return s;
  }
  return undefined;
}
const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);

export function createdAtOf(item: DeferredRequest): number | undefined {
  if (finite(item.request.createdAt)) return item.request.createdAt;
  if (finite(item.request.savedAt)) return item.request.savedAt;
  if (finite(item.savedAt)) return item.savedAt;
  return undefined;
}

export function ownerOfRecord(item: DeferredRequest): XamanOwner {
  return {
    accountId: item.accountId !== undefined ? item.accountId : (item.request?.owner?.accountId ?? null),
    role: item.role !== undefined ? item.role : (item.request?.owner?.role ?? null),
  };
}
export const ownerKey = (owner: XamanOwner): string => JSON.stringify([owner.accountId ?? null, owner.role ?? null]);

function contextOf(ctx: PendingRequest['ctx'] | undefined): PendingRequest['ctx'] {
  const reverifying = ctx?.screen === 'xaman-reverify-settings' || ctx?.screen === 'xaman-reverify-signin';
  const panel = ctx?.panel;
  return {
    screen: ctx?.screen ?? '',
    ...(ctx?.id !== undefined ? { id: ctx.id } : {}),
    ...(ctx?.screen === 'xaman-reverify-settings' && !ctx.dismissed
        && (panel === 'home' || panel === 'passcode' || panel === 'twostep' || panel === 'link' || panel === 'vault') ? { panel } : {}),
    ...(reverifying && ctx?.dismissed === true ? { dismissed: true } : {}),
    ...(reverifying && ctx?.bound === true ? { bound: true } : {}),
    ...(reverifying && ctx?.restarted === true ? { restarted: true } : {}),
  };
}

/** An unresolved request needs its secret only until the server returns a terminal result. */
export function minimalActive(rec: PendingRequest): PendingRequest {
  const out: PendingRequest = {
    kind: rec.kind,
    requestId: rec.requestId,
    requestSecret: rec.requestSecret,
    expiresAt: rec.expiresAt,
    ctx: contextOf(rec.ctx),
  };
  if (rec.expiresAt === undefined) delete (out as Partial<PendingRequest>).expiresAt;
  if (rec.signUrl !== undefined) out.signUrl = rec.signUrl;
  if (rec.owner) out.owner = { accountId: rec.owner.accountId, role: rec.owner.role };
  if (finite(rec.savedAt)) out.savedAt = rec.savedAt;
  if (finite(rec.createdAt)) out.createdAt = rec.createdAt;
  return out;
}

export function withoutSecret(rec: PendingRequest): PendingRequest {
  const { requestSecret: _secret, signUrl: _url, ...rest } = rec;
  return rest as PendingRequest;
}

export function storedOutcome(event: Omit<RecoveredSignature, 'request'>): Omit<RecoveredSignature, 'request'> {
  const r = object(event.result);
  const account = object(r.account);
  const session = object(r.session);
  const member = object(r.member);
  const gift = object(r.gift);
  const proof = object(r.proof);
  const state = event.discarded ?? 'done';
  const out: Data = { state };
  const address = firstString(r.address, account.address, session.address, member.xrplAddress);
  const txid = firstString(r.txid, r.txHash, r.createTxHash, gift.createTxHash, proof.txid);
  const payloadUuid = firstString(r.payloadUuid, r.payload_uuid, proof.payloadUuid);
  if (address !== undefined) out.address = address;
  if (txid !== undefined) out.txid = txid;
  if (payloadUuid !== undefined) out.payloadUuid = payloadUuid;
  if (typeof r.alreadyUsed === 'boolean') out.alreadyUsed = r.alreadyUsed;
  const code = firstString(r.code);
  if (code !== undefined) out.code = code;
  const saved: Omit<RecoveredSignature, 'request'> = { result: out };
  if (event.gone) saved.gone = true;
  if (event.discarded) {
    saved.discarded = event.discarded;
    const reason = firstString(event.reason, code);
    if (reason !== undefined) saved.reason = reason;
  }
  return saved;
}

export function minimalDeferred(item: DeferredRequest): DeferredRequest {
  const r = item.request;
  const createdAt = createdAtOf(item);
  let request: PendingRequest;
  if (item.recovered) {
    request = {
      kind: r.kind,
      requestId: r.requestId,
      ctx: contextOf(r.ctx),
      ...(createdAt !== undefined ? { createdAt } : {}),
    } as PendingRequest;
  } else {
    request = minimalActive(r);
    delete request.signUrl;
    if (createdAt !== undefined) request.createdAt = createdAt;
  }
  const out: DeferredRequest = { request, attempts: 0 };
  if (item.recovered) {
    delete (out as Partial<DeferredRequest>).attempts;
  } else {
    out.attempts = typeof item.attempts === 'number' ? item.attempts : 0;
  }
  if (item.accountId !== undefined) out.accountId = item.accountId;
  if (item.role !== undefined) out.role = item.role;
  if (finite(item.savedAt)) out.savedAt = item.savedAt;
  else if (item.recovered && finite(r.savedAt)) out.savedAt = r.savedAt;
  if (item.recovered) out.recovered = storedOutcome(item.recovered);
  return out;
}
