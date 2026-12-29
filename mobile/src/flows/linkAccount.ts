/**
 * Deferred link (M2): the Xaman account is linked to the VeriChar account only when a delivery or release needs a
 * signature. One signed statement in the person's own Xaman (nothing is sent, no fee), bound to this account id
 * by the server; the server builds the pinned verichar:// return link (client: 'mobile', kind 'link').
 * The server needs a fresh "it's you" check (5 minutes): on step_up_required we ask once, then retry the start.
 */
import { ApiError, type ApiClient } from '../api/client.ts';
import type { PendingRequest } from '../auth/xamanSession.ts';
import type { StartInfo, useSigner } from './signer.tsx';

const CLASSIC = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
export type SignerLike = Pick<ReturnType<typeof useSigner>, 'sign' | 'confirmItsYou'>;
export type LinkResult = { state: 'linked'; address: string } | { state: 'cancelled' } | { state: 'deferred' } | { state: 'failed'; code: string };

export async function linkAccount(api: Pick<ApiClient, 'linkChallenge' | 'linkChallengeDiscover'>, signer: SignerLike, address: string | null, ctx: PendingRequest['ctx']): Promise<LinkResult> {
  if (address !== null && !CLASSIC.test(address)) return { state: 'failed', code: 'invalid_address' };
  const start = async (): Promise<StartInfo> => {
    let r: Awaited<ReturnType<ApiClient['linkChallenge']>>;
    try { r = address === null ? await api.linkChallengeDiscover() : await api.linkChallenge(address); } catch (e) {
      if (!(e instanceof ApiError) || !e.isStepUpRequired) throw e;
      if (!(await signer.confirmItsYou())) throw e;
      r = address === null ? await api.linkChallengeDiscover() : await api.linkChallenge(address);
    }
    return { requestId: r.challengeId, requestSecret: r.requestSecret, signUrl: r.xaman?.signUrl, expiresAt: r.expiresAt };
  };
  let t: Awaited<ReturnType<SignerLike['sign']>>;
  try {
    t = await signer.sign({ kind: 'link', purpose: 'Connect your payment details to VeriChar once. Nothing is sent and there is no fee.', ctx, start });
  } catch (e) { return { state: 'failed', code: e instanceof ApiError ? e.code : 'network' }; }
  if (t.state === 'cancelled') return { state: 'cancelled' };
  if (t.state === 'deferred') return { state: 'deferred' };
  if (t.state !== 'done') return { state: 'failed', code: (t as { code?: string }).code ?? 'network' };
  const out = t.result as { account?: { address?: string | null }; alreadyUsed?: boolean };
  if (out && out.account && typeof out.account.address === 'string' && (address === null || out.account.address === address)) return { state: 'linked', address: out.account.address };
  return { state: 'failed', code: out && out.alreadyUsed ? 'challenge_expired' : 'network' };
}
