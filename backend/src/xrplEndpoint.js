'use strict';

/**
 * Validation of an operator-configured dedicated Mainnet XRPL WebSocket endpoint
 * (XRPL_MAINNET_DEDICATED_WSS_URL). Pure and side-effect free: no network access, no env reads,
 * so config.js and scripts/mainnetPreflight.js can both share it. Error text never echoes the
 * URL (a provider URL can carry an API token in its path).
 *
 * A dedicated endpoint is a PRIVATE-PROVIDER convenience for production Mainnet traffic. It is
 * Mainnet-only: config.js ignores it on Testnet, so it can never loosen a Testnet check.
 * It must be wss:, carry no credentials, use a public DNS name (or public IP literal), and
 * never name a Testnet / Devnet / Altnet host.
 * Public servers: https://xrpl.org/docs/tutorials/public-servers
 */

const TESTNET_MARKER = /(altnet|testnet|devnet|rippletest)/i;
const PRIVATE_SUFFIXES = Object.freeze(['.localhost', '.local', '.internal', '.localdomain', '.lan', '.home.arpa', '.intranet', '.corp']);

function ipv4Octets(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : null;
}

/** True for every IPv4 literal that is not a public unicast address. */
function ipv4NonPublic([a, b, c]) {
  return a === 0 || a === 10 || a === 127
    || (a === 100 && b >= 64 && b <= 127)
    || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 0 && c === 0)
    || (a === 192 && b === 168)
    || (a === 198 && (b === 18 || b === 19))
    || (a === 198 && b === 51 && c === 100)
    || (a === 203 && b === 0 && c === 113)
    || a >= 224;
}

/** Expand an IPv6 literal (no brackets) to eight 16-bit groups, or null when malformed. */
function ipv6Groups(host) {
  if (!/^[0-9a-f:.]+$/i.test(host) || !host.includes(':')) return null;
  let h = host.toLowerCase();
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(h);
  if (v4) {
    const o = ipv4Octets(v4[1]);
    if (!o) return null;
    h = h.slice(0, -v4[1].length) + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const halves = h.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  let groups;
  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return null;
    groups = [...head, ...Array(fill).fill('0'), ...tail];
  } else groups = head;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}

/** True for every IPv6 literal that is not a global unicast address. */
function ipv6NonPublic(g) {
  const first = g[0];
  return (g.slice(0, 7).every((x) => x === 0) && g[7] <= 1) // :: and ::1
    || (g.slice(0, 5).every((x) => x === 0)) // ::/80 incl. IPv4-compatible and IPv4-mapped (::ffff:a.b.c.d)
    || (first & 0xfe00) === 0xfc00 // fc00::/7 unique local
    || (first & 0xffc0) === 0xfe80 // fe80::/10 link local
    || (first & 0xff00) === 0xff00 // multicast
    || first === 0x0064 // 64:ff9b::/96 NAT64
    || (first === 0x2001 && g[1] === 0x0db8) // documentation
    || (first & 0xe000) !== 0x2000; // outside 2000::/3 global unicast
}

/**
 * Validate a dedicated Mainnet endpoint.
 * @param {unknown} value
 * @returns {{ ok: true, url: string, host: string } | { ok: false, reason: string }}
 */
function validateDedicatedMainnetWssUrl(value) {
  if (typeof value !== 'string' || value.trim() === '') return { ok: false, reason: 'is empty' };
  const raw = value.trim();
  let parsed;
  try { parsed = new URL(raw); } catch { return { ok: false, reason: 'is not a valid URL' }; }
  if (parsed.protocol !== 'wss:') return { ok: false, reason: 'must use wss: (ws:, http: and https: are rejected)' };
  if (parsed.username || parsed.password) return { ok: false, reason: 'must not embed credentials' };
  const bracketed = parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']');
  const host = (bracketed ? parsed.hostname.slice(1, -1) : parsed.hostname).toLowerCase().replace(/\.$/, '');
  if (host === '') return { ok: false, reason: 'has no host' };
  if (TESTNET_MARKER.test(host)) return { ok: false, reason: 'names a Testnet / Devnet / Altnet host' };
  if (host === 'localhost' || host === '0.0.0.0' || PRIVATE_SUFFIXES.some((s) => host.endsWith(s))) return { ok: false, reason: 'must not be localhost or a private / internal name' };
  if (bracketed) {
    const groups = ipv6Groups(host);
    if (!groups || ipv6NonPublic(groups)) return { ok: false, reason: 'must not be a loopback, private, link-local, or unspecified IP address' };
  } else if (/^[0-9.]+$/.test(host)) {
    const octets = ipv4Octets(host);
    if (!octets || ipv4NonPublic(octets)) return { ok: false, reason: 'must not be a loopback, private, link-local, or unspecified IP address' };
  } else if (!host.includes('.')) {
    return { ok: false, reason: 'must be a fully qualified public DNS name' };
  }
  return { ok: true, url: raw, host };
}

/** Throwing form used by config.js (fail closed, SECURITY-prefixed, never echoes the URL). */
function assertDedicatedMainnetWssUrl(value) {
  const result = validateDedicatedMainnetWssUrl(value);
  if (!result.ok) throw new Error('SECURITY: XRPL_MAINNET_DEDICATED_WSS_URL ' + result.reason + '. Refusing to start.');
  return result;
}

/**
 * Validate an outbound HTTPS URL against SSRF (blocks non-HTTPS, credentials,
 * localhost, private/link-local/metadata IPv4/IPv6, and internal DNS suffixes).
 * Localhost HTTP/HTTPS is allowed ONLY when allowLocalhost === true (explicit test flag).
 * @param {unknown} value
 * @param {{ allowLocalhost?: boolean }} [opts]
 * @returns {{ ok: true, url: string, host: string } | { ok: false, reason: string }}
 */
function validateHttpsPublicUrl(value, { allowLocalhost = false } = {}) {
  if (typeof value !== 'string' || value.trim() === '') return { ok: false, reason: 'is empty' };
  const raw = value.trim();
  let parsed;
  try { parsed = new URL(raw); } catch { return { ok: false, reason: 'is not a valid URL' }; }
  if (parsed.username || parsed.password) return { ok: false, reason: 'must not embed credentials' };
  const bracketed = parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']');
  const host = (bracketed ? parsed.hostname.slice(1, -1) : parsed.hostname).toLowerCase().replace(/\.$/, '');
  if (host === '') return { ok: false, reason: 'has no host' };
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  if (allowLocalhost && isLoopback) {
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, reason: 'must use http: or https:' };
    }
    return { ok: true, url: raw, host };
  }
  if (parsed.protocol !== 'https:') return { ok: false, reason: 'must use https:' };
  if (host === 'localhost' || host === '0.0.0.0' || PRIVATE_SUFFIXES.some((s) => host.endsWith(s))) {
    return { ok: false, reason: 'must not be localhost or a private / internal name' };
  }
  if (bracketed) {
    const groups = ipv6Groups(host);
    if (!groups || ipv6NonPublic(groups)) return { ok: false, reason: 'must not be a loopback, private, link-local, or unspecified IP address' };
  } else if (/^[0-9.]+$/.test(host)) {
    const octets = ipv4Octets(host);
    if (!octets || ipv4NonPublic(octets)) return { ok: false, reason: 'must not be a loopback, private, link-local, or unspecified IP address' };
  } else if (!host.includes('.')) {
    return { ok: false, reason: 'must be a fully qualified public DNS name' };
  }
  return { ok: true, url: raw, host };
}

module.exports = { validateDedicatedMainnetWssUrl, assertDedicatedMainnetWssUrl, validateHttpsPublicUrl };
