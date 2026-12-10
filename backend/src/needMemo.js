'use strict';

/**
 * The need-reference memo a donor's EscrowCreate carries: MemoType `verichar/need`,
 * MemoFormat `application/json`, MemoData `{"needId":"<uuid>","v":1}`.
 *
 * It holds only the need's random public id (no names, amounts, or contact details).
 * Matching never depends on it: the DestinationTag is the required link and the memo is
 * an extra check (a memo naming a different need is refused). Some wallets drop memos,
 * so a missing memo is allowed.
 *
 * xrpl.org: Memos is an array of { Memo: { MemoType, MemoFormat, MemoData } } with hex
 * values; MemoType and MemoFormat use URL characters.
 * https://xrpl.org/docs/references/protocol/transactions/common-fields#memos-field
 */

const NEED_MEMO_TYPE = 'verichar/need';
const NEED_MEMO_FORMAT = 'application/json';
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const toHex = (text) => Buffer.from(text, 'utf8').toString('hex').toUpperCase();
const fromHex = (hex) => (typeof hex === 'string' && /^(?:[0-9A-Fa-f]{2})*$/.test(hex) ? Buffer.from(hex, 'hex').toString('utf8') : null);

function buildNeedMemo(needId) {
  if (typeof needId !== 'string' || !UUID_RE.test(needId)) throw new Error('needId must be a lowercase UUID');
  return {
    Memo: {
      MemoType: toHex(NEED_MEMO_TYPE),
      MemoFormat: toHex(NEED_MEMO_FORMAT),
      MemoData: toHex(JSON.stringify({ needId, v: 1 })),
    },
  };
}

/**
 * Read the need memo from a transaction's Memos.
 * @returns {null|{needId: string}|{invalid: true}} null when there is no verichar/need memo.
 */
function readNeedMemo(memos) {
  if (!Array.isArray(memos)) return null;
  const found = memos.filter((m) => m && m.Memo && fromHex(m.Memo.MemoType) === NEED_MEMO_TYPE);
  if (found.length === 0) return null;
  if (found.length > 1) return { invalid: true };
  try {
    const data = JSON.parse(fromHex(found[0].Memo.MemoData) || '');
    if (data && data.v === 1 && typeof data.needId === 'string' && UUID_RE.test(data.needId) && Object.keys(data).length === 2) {
      return { needId: data.needId };
    }
  } catch { /* fall through */ }
  return { invalid: true };
}

module.exports = { NEED_MEMO_TYPE, buildNeedMemo, readNeedMemo };
