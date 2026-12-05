'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  normalizeEmail, deriveEmailKey, emailHash, generateCode, codeHash, codeMatches, signInEmail, createEmailSender,
  CODE_TTL_SECONDS, MAX_ATTEMPTS, MAX_CODES_PER_WINDOW,
} = require('../src/emailLogin');

const KEY = deriveEmailKey(Buffer.alloc(32, 9));

describe('email sign-in helpers', () => {
  it('normalizes plausible addresses and refuses junk', () => {
    assert.equal(normalizeEmail('  Office@Example.ORG '), 'office@example.org');
    for (const bad of ['', 'office', 'office@', '@example.org', 'office@example', 'a b@example.org', 'office@exa mple.org', '<x>@example.org', 42, null]) {
      assert.equal(normalizeEmail(bad), null, String(bad));
    }
  });

  it('hashes emails with a deployment key (stable, case-insensitive, not reversible)', () => {
    const h = emailHash(KEY, 'Office@Example.org');
    assert.match(h, /^[0-9a-f]{64}$/);
    assert.equal(h, emailHash(KEY, 'office@example.org'));
    assert.notEqual(h, emailHash(deriveEmailKey(Buffer.alloc(32, 1)), 'office@example.org'));
    assert.ok(!h.includes('office'));
    assert.equal(emailHash(KEY, 'nope'), null);
    assert.throws(() => deriveEmailKey(Buffer.alloc(16)), /32 bytes/);
  });

  it('makes 6-digit codes and stores only a record-bound HMAC', () => {
    const seen = new Set();
    for (let i = 0; i < 200; i += 1) {
      const c = generateCode();
      assert.match(c, /^\d{6}$/);
      seen.add(c);
    }
    assert.ok(seen.size > 150, 'codes are random');
    const h = codeHash(KEY, 'rec-1', '012345');
    assert.equal(codeMatches(KEY, 'rec-1', '012345', h), true);
    assert.equal(codeMatches(KEY, 'rec-2', '012345', h), false, 'bound to the record id');
    assert.equal(codeMatches(KEY, 'rec-1', '012346', h), false);
    assert.equal(codeMatches(KEY, 'rec-1', '12345', h), false);
    assert.equal(codeMatches(KEY, 'rec-1', '012345', 'zz'), false);
  });

  it('uses short-lived, single-use, rate-limited codes', () => {
    assert.ok(CODE_TTL_SECONDS <= 600);
    assert.ok(MAX_ATTEMPTS <= 5);
    assert.ok(MAX_CODES_PER_WINDOW <= 3);
  });

  it('writes a plain email that never asks for wallet secrets', () => {
    const { subject, text } = signInEmail({ code: '123456', organizationName: 'Lakeside Community Health' });
    assert.match(subject, /123456/);
    assert.match(text, /expires in 10 minutes/);
    assert.match(text, /Publishing a need still needs a wallet sign-in/);
    assert.match(text, /never ask you for your wallet secret/);
    assert.match(text, /VeriChar@proton\.me/);
  });
});

describe('email provider (env-gated, off by default)', () => {
  it('is disabled unless EMAIL_PROVIDER is set', () => {
    assert.equal(createEmailSender({}), null);
    assert.equal(createEmailSender({ EMAIL_PROVIDER: 'disabled' }), null);
    assert.throws(() => createEmailSender({ EMAIL_PROVIDER: 'smtp' }), /Unknown EMAIL_PROVIDER/);
  });

  it('refuses the log provider in production and masks the address in local logs', async () => {
    assert.throws(() => createEmailSender({ EMAIL_PROVIDER: 'log', NODE_ENV: 'production' }), /local development only/);
    assert.throws(() => createEmailSender({ EMAIL_PROVIDER: 'log', RENDER: 'true' }), /local development only/);
    const lines = [];
    const sender = createEmailSender({ EMAIL_PROVIDER: 'log' }, { log: (l) => lines.push(l) });
    await sender.send({ to: 'office@example.org', subject: 'Your VeriChar sign-in code: 123456', text: 'x' });
    assert.equal(lines.length, 1);
    assert.ok(!lines[0].includes('office@example.org'));
    assert.match(lines[0], /o…@example\.org/);
  });

  it('calls the Cloudflare Email Sending API with a bearer token', async () => {
    assert.throws(() => createEmailSender({ EMAIL_PROVIDER: 'cloudflare' }), /needs CLOUDFLARE_EMAIL_ACCOUNT_ID/);
    const calls = [];
    const env = {
      EMAIL_PROVIDER: 'cloudflare',
      CLOUDFLARE_EMAIL_ACCOUNT_ID: 'a'.repeat(32),
      CLOUDFLARE_EMAIL_API_TOKEN: 'test-token',
      EMAIL_FROM: 'signin@verichar.net',
    };
    const ok = createEmailSender(env, {
      fetchImpl: async (url, init) => {
        calls.push({ url, init });
        return new Response(JSON.stringify({ success: true, errors: [], result: { delivered: ['office@example.org'] } }), { status: 200 });
      },
    });
    await ok.send({ to: 'office@example.org', subject: 's', text: 't' });
    assert.equal(calls[0].url, `https://api.cloudflare.com/client/v4/accounts/${'a'.repeat(32)}/email/sending/send`);
    assert.equal(calls[0].init.headers.authorization, 'Bearer test-token');
    assert.deepEqual(JSON.parse(calls[0].init.body), { from: 'signin@verichar.net', to: ['office@example.org'], subject: 's', text: 't' });
    const failing = createEmailSender(env, { fetchImpl: async () => new Response('{"success":false}', { status: 400 }) });
    await assert.rejects(failing.send({ to: 'office@example.org', subject: 's', text: 't' }), { code: 'email_send_failed' });
  });
});
