'use strict';

/**
 * Email sign-in codes for low-stakes Charity Portal actions (view the dashboard, save
 * drafts, withdraw a listing). Publishing or editing a public need still needs a wallet
 * signature (a wallet session).
 *
 * Security:
 * - The contact email is matched by an HMAC (key derived from APPLICATION_DATA_KEY with
 *   HKDF); the address itself stays encrypted in the application.
 * - Codes are 6 random digits, stored only as an HMAC bound to the code record id, valid
 *   for 10 minutes, single use, at most 5 wrong tries per code, at most 3 codes per email
 *   per 15 minutes. The start route always answers the same way, so it does not reveal
 *   whether an email belongs to a charity.
 * - Email is off unless EMAIL_PROVIDER is set. No provider account is created by VeriChar.
 */

const { createHmac, hkdfSync, randomInt, timingSafeEqual } = require('node:crypto');

const CODE_TTL_SECONDS = 600;
const MAX_ATTEMPTS = 5;
const MAX_CODES_PER_WINDOW = 3;
const CODE_WINDOW_SECONDS = 900;
const EMAIL_RE = /^[^\s@<>"',;:\\()[\]]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const CODE_RE = /^\d{6}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

class EmailLoginError extends Error {
  constructor(code) {
    super(code);
    this.name = 'EmailLoginError';
    this.code = code;
  }
}

/** Lowercased, trimmed address, or null when it is not a plausible email. */
function normalizeEmail(value) {
  if (typeof value !== 'string') return null;
  const email = value.trim().toLowerCase();
  if (email.length > 254 || !EMAIL_RE.test(email)) return null;
  return email;
}

function deriveEmailKey(applicationDataKey) {
  if (!Buffer.isBuffer(applicationDataKey) || applicationDataKey.length !== 32) {
    throw new Error('application data key must be 32 bytes');
  }
  return Buffer.from(hkdfSync('sha256', applicationDataKey, Buffer.alloc(0), 'verichar charity email login v1', 32));
}

function emailHash(emailKey, email) {
  const normalized = normalizeEmail(email);
  if (!normalized) return null;
  return createHmac('sha256', emailKey).update(`email:${normalized}`, 'utf8').digest('hex');
}

function generateCode() {
  return String(randomInt(0, 1000000)).padStart(6, '0');
}

function codeHash(emailKey, recordId, code) {
  return createHmac('sha256', emailKey).update(`code:${recordId}:${code}`, 'utf8').digest('hex');
}

function codeMatches(emailKey, recordId, code, storedHash) {
  if (!CODE_RE.test(String(code)) || !HEX64_RE.test(String(storedHash))) return false;
  return timingSafeEqual(Buffer.from(codeHash(emailKey, recordId, code), 'hex'), Buffer.from(storedHash, 'hex'));
}

function signInEmail({ code, organizationName }) {
  const minutes = CODE_TTL_SECONDS / 60;
  const subject = `Your VeriChar sign-in code: ${code}`;
  const text = [
    `Your VeriChar Charity Portal sign-in code is ${code}.`,
    '',
    `It works once and expires in ${minutes} minutes.${organizationName ? ` It is for ${organizationName}.` : ''}`,
    'With an email sign-in you can view your dashboard, save draft needs, and withdraw a listing.',
    'Publishing a need still needs a wallet sign-in.',
    '',
    'If you did not ask for this code, you can ignore this email. Nobody can sign in without it.',
    'VeriChar will never ask you for your wallet secret, Secret Numbers, or recovery words.',
    '',
    'VeriChar · XRPL Testnet · Questions: VeriChar@proton.me',
  ].join('\n');
  return { subject, text };
}

/**
 * One safe log line for a failed provider send: the provider HTTP status and its numeric
 * error code only. Never the recipient, sender, subject, code, or token.
 */
function logEmailFailure(status, code) {
  console.error('Email send failed (cloudflare status ' + status + ', code ' + code + ').');
}

/** Numeric provider error code from a Cloudflare API error body, or 'none'. */
function providerErrorCode(json) {
  const first = json && Array.isArray(json.errors) ? json.errors[0] : null;
  return first && Number.isInteger(first.code) ? String(first.code) : 'none';
}

/**
 * Email provider from env. EMAIL_PROVIDER:
 *   (unset) | 'disabled'  email sign-in is off (default)
 *   'cloudflare'          Cloudflare Email Sending REST API (needs CLOUDFLARE_EMAIL_ACCOUNT_ID,
 *                         CLOUDFLARE_EMAIL_API_TOKEN with Email Sending Write, EMAIL_FROM on an
 *                         onboarded domain)
 *   'log'                 local development only: prints that a code was issued (refused when
 *                         NODE_ENV=production or RENDER is set)
 * @returns {{ name: string, send: (msg: { to: string, subject: string, text: string }) => Promise<void> } | null}
 */
function createEmailSender(env = process.env, { fetchImpl = fetch, log = console.log } = {}) {
  const provider = (env.EMAIL_PROVIDER || '').trim().toLowerCase();
  if (!provider || provider === 'disabled') return null;
  if (provider === 'log') {
    if (env.NODE_ENV === 'production' || env.RENDER) throw new Error('EMAIL_PROVIDER=log is for local development only.');
    return {
      name: 'log',
      async send({ to, subject }) {
        // The code is in the subject; print it only for local testing, never the address.
        log(`[email:log] ${subject} (to ${to.replace(/^(.).*(@.*)$/, '$1…$2')})`);
      },
    };
  }
  if (provider === 'cloudflare') {
    const accountId = (env.CLOUDFLARE_EMAIL_ACCOUNT_ID || '').trim();
    const token = (env.CLOUDFLARE_EMAIL_API_TOKEN || '').trim();
    const from = normalizeEmail(env.EMAIL_FROM || '');
    if (!/^[0-9a-f]{32}$/.test(accountId) || !token || !from) {
      throw new Error('EMAIL_PROVIDER=cloudflare needs CLOUDFLARE_EMAIL_ACCOUNT_ID (32 hex), CLOUDFLARE_EMAIL_API_TOKEN, and EMAIL_FROM.');
    }
    return {
      name: 'cloudflare',
      async send({ to, subject, text }) {
        let response;
        try {
          response = await fetchImpl(`https://api.cloudflare.com/client/v4/accounts/${accountId}/email/sending/send`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
            body: JSON.stringify({ from, to: [to], subject, text }),
            signal: AbortSignal.timeout(8000),
          });
        } catch (error) {
          logEmailFailure('none', error && error.name === 'TimeoutError' ? 'timeout' : 'network_error');
          throw new EmailLoginError('email_send_failed');
        }
        let json = null;
        try { json = await response.json(); } catch { json = null; }
        if (!response.ok || !json || json.success !== true) {
          logEmailFailure(response.status, providerErrorCode(json));
          throw new EmailLoginError('email_send_failed');
        }
      },
    };
  }
  throw new Error(`Unknown EMAIL_PROVIDER "${provider}". Use disabled, cloudflare, or log.`);
}

module.exports = {
  CODE_TTL_SECONDS,
  MAX_ATTEMPTS,
  MAX_CODES_PER_WINDOW,
  CODE_WINDOW_SECONDS,
  EmailLoginError,
  normalizeEmail,
  deriveEmailKey,
  emailHash,
  generateCode,
  codeHash,
  codeMatches,
  signInEmail,
  createEmailSender,
};
