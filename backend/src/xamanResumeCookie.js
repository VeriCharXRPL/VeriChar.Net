'use strict';

// HttpOnly resume cookies so the charity and vendor pages can finish a Xaman request
// after returning from the Xaman app without keeping the request secret in browser storage.
// Same shape as the vendor proof resume cookie in deliveryApi.js: "<requestId>.<secret>".

const RESUME_RE = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([0-9a-f]{64})$/i;

const KINDS = Object.freeze({
  charitySignIn: 'vc_xaman_charity_signin',
  charityDecision: 'vc_xaman_charity_decision',
  releaseKey: 'vc_xaman_release_key',
});

function isSecure(request) {
  if (process.env.NODE_ENV === 'production' || process.env.RENDER) return true;
  const proto = String((request && request.headers && request.headers['x-forwarded-proto']) || '').split(',')[0].trim().toLowerCase();
  if (proto === 'https') return true;
  return Boolean(request && request.socket && request.socket.encrypted);
}

function appendSetCookie(response, cookie) {
  if (!response || typeof response.setHeader !== 'function') return;
  const existing = typeof response.getHeader === 'function' ? response.getHeader('set-cookie') : undefined;
  if (!existing) response.setHeader('set-cookie', [cookie]);
  else if (Array.isArray(existing)) response.setHeader('set-cookie', existing.concat(cookie));
  else response.setHeader('set-cookie', [String(existing), cookie]);
}

function setXamanResumeCookie(request, response, kind, requestId, secret, expiresAt) {
  const base = KINDS[kind];
  if (!base) throw new Error('unknown Xaman resume cookie kind');
  const secure = isSecure(request);
  const name = (secure ? '__Host-' : '') + base;
  const endMs = typeof expiresAt === 'number' ? expiresAt : Date.parse(expiresAt);
  const maxAge = Math.max(1, Math.ceil((endMs - Date.now()) / 1000));
  const parts = [name + '=' + String(requestId).toLowerCase() + '.' + String(secret).toLowerCase(), 'HttpOnly', 'Path=/', 'SameSite=Lax', 'Max-Age=' + maxAge];
  if (secure) parts.push('Secure');
  appendSetCookie(response, parts.join('; '));
}

// The cookie is only honoured when the page sends its CSRF header, which a cross-site form cannot set.
function readXamanResumeCookie(request, kind, requestId) {
  const base = KINDS[kind];
  if (!base || typeof requestId !== 'string') return null;
  const headers = (request && request.headers) || {};
  if (String(headers['x-verichar-csrf'] || '').trim() !== '1') return null;
  const accepted = isSecure(request) ? ['__Host-' + base] : [base, '__Host-' + base];
  for (const part of String(headers.cookie || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0 || !accepted.includes(part.slice(0, idx).trim())) continue;
    const m = RESUME_RE.exec(part.slice(idx + 1).trim());
    if (m && m[1].toLowerCase() === requestId.toLowerCase()) return m[2].toLowerCase();
  }
  return null;
}

module.exports = { setXamanResumeCookie, readXamanResumeCookie };
