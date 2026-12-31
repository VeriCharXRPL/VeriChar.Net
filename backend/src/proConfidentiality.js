'use strict';

const { createHash } = require('node:crypto');

const CONFIDENTIALITY_TEXT = "Keep protected charities safe\n\nSome charities on VeriChar protect people whose safety depends on staying hidden. When you accept a protected need, you'll see who the charity is and where to deliver.\n\nBy tapping I agree, you promise:\n• I will never share a protected charity's name, location, or address, or anything I learn about the people it serves. That covers posts, photos, reviews, maps, check-ins, and conversations.\n• I will use these details only to fulfill the need I accepted.\n• This promise never expires, even after I stop using VeriPro.\n\nIf you break this promise, VeriChar may remove you from VeriPro and revoke your verification.\n\nNothing here stops you from reporting a crime, or from answering a court order or law enforcement when the law requires it.\n\nConfidentiality acknowledgment v1 · December 31, 2026";

const sha256 = (text) => createHash('sha256').update(String(text), 'utf8').digest('hex');

const CURRENT_AGREEMENT = Object.freeze({
  version: '1',
  effectiveDate: '2026-12-31',
  text: CONFIDENTIALITY_TEXT,
  textSha256: sha256(CONFIDENTIALITY_TEXT),
});

function isCurrentAcceptance(record, memberId, agreement = CURRENT_AGREEMENT) {
  return Boolean(record && memberId
    && String(record.memberId) === String(memberId)
    && record.version === agreement.version
    && record.textSha256 === agreement.textSha256
    && typeof record.text === 'string'
    && sha256(record.text) === record.textSha256);
}

module.exports = { CURRENT_AGREEMENT, isCurrentAcceptance, sha256 };
