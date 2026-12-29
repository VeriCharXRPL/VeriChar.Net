'use strict';

// HttpOnly resume cookies so the charity and vendor pages can finish a Xaman request
// after returning from the Xaman app without keeping the request secret in browser storage.
// The cookie never carries the request secret. It carries "<requestId>.<proof>", where proof is
// an HMAC over the request id keyed by the stored hash of the request secret. Only the server,
// which holds that hash, can produce or check the proof, and the proof cannot be turned back
// into the secret.

const { createHmac, timingSafeEqual } = require('node:crypto');

const RESUME_RE = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([0-9a-f]{64})$/i;

const KINDS = Object.freeze({
  charitySignIn: 'vc_xaman_charity_signin',
  charityDecision: 'vc_xaman_charity_decision',
  releaseKey: 'vc_xaman_release_key',
  vendorProof: 'vc_xaman_proof',
  accountSignIn: 'vc_xaman_signin',
  accountReset: 'vc_xaman_reset',
  donorGift: 'vc_xaman_gift',
});

function isSecure(request) {
  if (process.env.NODE_ENV === 'production' || process.env.RENDER) return true;
  const proto = String((request && request.headers && request.headers['x-forwarded-proto']) || '').split(',')[0].trim().toLowerCase();
  if (proto === 'https') return true;
  return Boolean(request && request.socket && request.socket.encrypted);
}

function resumeProof(kind, requestId, secretHash) {
  const key = Buffer.isBuffer(secretHash) ? secretHash : Buffer.from(String(secretHash), 'hex');
  return createHmac('sha256', key).update(`verichar/xaman-resume/${kind}/${String(requestId).toLowerCase()}`).digest('hex');
}

function setXamanResumeCookie(request, response, kind, requestId, secretHash, expiresAt, { secure: forceSecure = false, nowMs = Date.now() } = {}) {
  const base = KINDS[kind];
  if (!base) throw new Error('unknown Xaman resume cookie kind');
  const secure = forceSecure || isSecure(request);
  const name = (secure ? '__Host-' : '') + base;
  const endMs = typeof expiresAt === 'number' ? expiresAt : Date.parse(expiresAt);
  const maxAge = Math.max(1, Math.ceil((endMs - nowMs) / 1000));
  const id = String(requestId).toLowerCase();
  const parts = [`${name}=${id}.${resumeProof(kind, id, secretHash)}`, 'HttpOnly', 'Path=/', 'SameSite=Lax', 'Max-Age=' + maxAge];
  if (secure) parts.push('Secure');
  // Reuse deliveryApi's existing Set-Cookie helper (loaded lazily to avoid a require cycle).
  require('./deliveryApi').appendSetCookie(response, parts.join('; '));
}

// The cookie is only honoured when the page sends its CSRF header, which a cross-site form cannot set.
function verifyXamanResumeCookie(request, kind, requestId, secretHash, { secure: forceSecure = false } = {}) {
  const base = KINDS[kind];
  if (!base || typeof requestId !== 'string' || !secretHash) return false;
  const headers = (request && request.headers) || {};
  if (String(headers['x-verichar-csrf'] || '').trim() !== '1') return false;
  const accepted = (forceSecure || isSecure(request)) ? ['__Host-' + base] : [base, '__Host-' + base];
  const expected = Buffer.from(resumeProof(kind, requestId, secretHash), 'hex');
  for (const part of String(headers.cookie || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0 || !accepted.includes(part.slice(0, idx).trim())) continue;
    const m = RESUME_RE.exec(part.slice(idx + 1).trim());
    if (!m || m[1].toLowerCase() !== requestId.toLowerCase()) continue;
    if (timingSafeEqual(Buffer.from(m[2].toLowerCase(), 'hex'), expected)) return true;
  }
  return false;
}

// Clear the cookie for a request that finished. A cookie for a newer request of the same
// kind in this browser is left alone.
function clearXamanResumeCookie(request, response, kind, requestId) {
  const base = KINDS[kind];
  if (!base || typeof requestId !== 'string') return;
  const raw = String((request && request.headers && request.headers.cookie) || '');
  const names = new Set();
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const name = part.slice(0, idx).trim();
    if (name !== base && name !== '__Host-' + base) continue;
    const value = part.slice(idx + 1).trim();
    if (value.split('.')[0].toLowerCase() === requestId.toLowerCase()) names.add(name);
  }
  for (const name of names) {
    const secure = name.startsWith('__Host-') || isSecure(request);
    const parts = [name + '=', 'HttpOnly', 'Path=/', 'SameSite=Lax', 'Max-Age=0'];
    if (secure) parts.push('Secure');
    require('./deliveryApi').appendSetCookie(response, parts.join('; '));
  }
}

// The server no longer holds this request, so it cannot verify the proof. Clearing only
// removes the caller's cookie for that same finished or expired request, and needs the CSRF header.
function clearGoneXamanResumeCookie(request, response, kind, requestId) {
  const headers = (request && request.headers) || {};
  if (String(headers['x-verichar-csrf'] || '').trim() !== '1') return;
  clearXamanResumeCookie(request, response, kind, requestId);
}

module.exports = { setXamanResumeCookie, verifyXamanResumeCookie, clearXamanResumeCookie, clearGoneXamanResumeCookie };
