'use strict';

// Runtime: a failed Cloudflare send logs the provider HTTP status and error code only,
// never the recipient, sender, subject, code, or token. The caller still gets email_send_failed.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createEmailSender } = require('../src/emailLogin');

const TOKEN = 'secret-provider-token-value';
const TO = 'livelyminnow36+donor@mail.grokbot.com';
const env = {
  EMAIL_PROVIDER: 'cloudflare',
  CLOUDFLARE_EMAIL_ACCOUNT_ID: 'a'.repeat(32),
  CLOUDFLARE_EMAIL_API_TOKEN: TOKEN,
  EMAIL_FROM: 'noreply@verichar.net',
};

async function captureErrors(fn) {
  const lines = [];
  const original = console.error;
  console.error = (...args) => { lines.push(args.map(String).join(' ')); };
  try { await fn(); } finally { console.error = original; }
  return lines;
}

function assertNoPii(lines) {
  const all = lines.join('\n');
  for (const secret of [TO, 'livelyminnow36', 'mail.grokbot.com', 'noreply@verichar.net', TOKEN, '654321', 'sign-in code']) {
    assert.ok(!all.includes(secret), 'log must not contain ' + secret + ': ' + all);
  }
}

describe('email provider failure logging', () => {
  it('logs the Cloudflare status and error code when the provider refuses the send', async () => {
    const sender = createEmailSender(env, {
      fetchImpl: async () => new Response(JSON.stringify({
        success: false,
        errors: [{ code: 10208, message: 'email.sending.error.email.recipient_plan_restricted for ' + TO }],
        result: null,
      }), { status: 403 }),
    });
    let caught = null;
    const lines = await captureErrors(async () => {
      try { await sender.send({ to: TO, subject: 'Your VeriChar sign-in code: 654321', text: 'code 654321' }); } catch (e) { caught = e; }
    });
    assert.equal(caught && caught.code, 'email_send_failed');
    assert.deepEqual(lines, ['Email send failed (cloudflare status 403, code 10208).']);
    assertNoPii(lines);
  });

  it('logs status with code none when the error body is unreadable, and a network failure without a status', async () => {
    const unreadable = createEmailSender(env, { fetchImpl: async () => new Response('<html>bad gateway</html>', { status: 502 }) });
    const l1 = await captureErrors(async () => {
      await assert.rejects(unreadable.send({ to: TO, subject: 's', text: 't' }), { code: 'email_send_failed' });
    });
    assert.deepEqual(l1, ['Email send failed (cloudflare status 502, code none).']);

    const down = createEmailSender(env, { fetchImpl: async () => { throw new TypeError('fetch failed to ' + TO); } });
    const l2 = await captureErrors(async () => {
      await assert.rejects(down.send({ to: TO, subject: 's', text: 't' }), { code: 'email_send_failed' });
    });
    assert.deepEqual(l2, ['Email send failed (cloudflare status none, code network_error).']);
    assertNoPii([...l1, ...l2]);
  });

  it('logs nothing on a successful send', async () => {
    const ok = createEmailSender(env, {
      fetchImpl: async () => new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 }),
    });
    const lines = await captureErrors(() => ok.send({ to: TO, subject: 's', text: 't' }));
    assert.deepEqual(lines, []);
  });
});
