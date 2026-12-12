'use strict';

/**
 * Public https:// website validation shared by vendor profiles. Matches the Enterprise company
 * profile editor (enterprise.html safeHttpsUrl) and tightens it for server-side use:
 *   - https only (no http:, javascript:, data:, file:, ftp:, ...);
 *   - no spaces or control characters, no username / password, no explicit port;
 *   - a real public domain name: dot-separated labels with an alphabetic TLD. This alone rejects
 *     every IPv4 literal (including 127.x, 10.x, 172.16-31.x, 192.168.x, 169.254.x, and the
 *     short / hex / octal forms WHATWG URL normalizes to dotted quads) and every IPv6 literal
 *     (::1, fe80::, fc00::, [..]), because none of them end in an alphabetic TLD;
 *   - and, for names that look public but are not: localhost, and names under .localhost, .local,
 *     .internal, .localdomain, .lan, .home, .arpa (home.arpa), .corp, .intranet.
 * This is a syntax check; it does not resolve DNS. VeriChar never fetches vendor websites.
 */

const MAX_URL_LENGTH = 2048;
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;
const NON_PUBLIC_SUFFIXES = Object.freeze([
  'localhost', 'local', 'internal', 'localdomain', 'lan', 'home', 'arpa', 'corp', 'intranet',
]);

/** @returns {string|null} the normalized https URL, or null when it is not a public https URL. */
function publicHttpsUrl(value) {
  if (typeof value !== 'string' || value.length > MAX_URL_LENGTH) return null;
  const s = value.trim();
  if (!s || /[\u0000-\u001F\u007F\s]/.test(s) || !/^https:\/\//i.test(s)) return null;
  let url;
  try { url = new URL(s); } catch { return null; }
  if (url.protocol !== 'https:' || url.username || url.password || url.port) return null;
  const host = url.hostname.replace(/\.$/, '').toLowerCase();
  if (!DOMAIN_RE.test(host)) return null;
  if (NON_PUBLIC_SUFFIXES.includes(host.slice(host.lastIndexOf('.') + 1))) return null;
  return url.href;
}

module.exports = { publicHttpsUrl, MAX_URL_LENGTH };
