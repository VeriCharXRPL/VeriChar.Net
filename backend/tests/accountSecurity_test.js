'use strict';

// Account security primitives (December 2026 hardening): zero-knowledge lock-down of request
// bodies and vault records, RFC 6238 TOTP, scrypt verifiers, AES-256-GCM at rest, OTPs, and
// the SMS adapter that fails closed in production.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const sec = require('../src/accountSecurity');

const b64u = (n, fill = 1) => Buffer.alloc(n, fill).toString('base64url');

describe('zero-knowledge lock-down: forbidden fields', () => {
  it('rejects passcodes, private keys, seeds, vault keys, PRF output and biometric data anywhere in a body', () => {
    for (const body of [
      { passcode: 'x' }, { password: 'x' }, { nested: { privateKey: 'x' } }, { list: [{ seed: 'x' }] }, { mnemonic: 'x' },
      { jwk: { kty: 'EC', d: 'x' } }, { vaultKey: 'x' }, { DEK: 'x' }, { prfOutput: 'x' }, { mlkem768Seed: 'x' },
      { faceTemplate: 'x' }, { biometricHash: 'x' }, { attestationObject: 'x' }, { clientDataJSON: 'x' }, { userHandle: 'x' },
    ]) {
      assert.throws(() => sec.assertZeroKnowledgeBody(body), (e) => e.code === 'forbidden_field', JSON.stringify(body));
    }
    assert.doesNotThrow(() => sec.assertZeroKnowledgeBody({ authVerifier: b64u(32), kdf: { alg: 'PBKDF2' }, code: '123456' }));
  });

  it('KDF parameters must be PBKDF2-SHA-256 with at least 600,000 iterations and a 16-byte salt', () => {
    const kdf = { alg: 'PBKDF2', hash: 'SHA-256', hkdf: 'HKDF-SHA-256', iterations: 600000, salt: b64u(16) };
    assert.deepEqual(sec.validateKdf(kdf), kdf);
    assert.throws(() => sec.validateKdf({ ...kdf, iterations: 599999 }));
    assert.throws(() => sec.validateKdf({ ...kdf, salt: b64u(8) }));
    assert.throws(() => sec.validateKdf({ ...kdf, hash: 'SHA-1' }));
    assert.throws(() => sec.validateKdf({ ...kdf, extra: 1 }));
    assert.throws(() => sec.validateAuthVerifier(b64u(16)));
  });
});

describe('RFC 6238 TOTP (SHA-1, 30 s, 6 digits, ±1 step, replay-proof)', () => {
  const secret = sec.base32Encode(Buffer.from('12345678901234567890'));
  it('matches the RFC 6238 SHA-1 test vectors', () => {
    assert.equal(sec.hotp(Buffer.from('12345678901234567890'), 1, 8), '94287082'); // T = 59 s
    assert.equal(sec.hotp(Buffer.from('12345678901234567890'), 37037036, 8), '07081804'); // T = 1111111109 s
    assert.equal(sec.totpCode(secret, 59_000), '287082');
  });
  it('accepts the previous and next step only, and never the same step twice', () => {
    const t = 1_111_111_109_000;
    const code = sec.totpCode(secret, t);
    assert.equal(sec.verifyTotp(secret, code, { nowMs: t }).ok, true);
    assert.equal(sec.verifyTotp(secret, code, { nowMs: t + 30_000 }).ok, true);
    assert.equal(sec.verifyTotp(secret, code, { nowMs: t + 90_000 }).ok, false);
    const step = sec.verifyTotp(secret, code, { nowMs: t }).step;
    assert.equal(sec.verifyTotp(secret, code, { nowMs: t, lastStep: step }).reason, 'code_already_used');
    assert.equal(sec.verifyTotp(secret, '12345', { nowMs: t }).ok, false);
  });
  it('makes a standard otpauth:// URI with a 160-bit secret', () => {
    const s = sec.generateTotpSecret();
    assert.equal(sec.base32Decode(s).length, 20);
    const uri = new URL(sec.otpauthUri({ secret: s, role: 'charity', address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe' }));
    assert.equal(uri.protocol, 'otpauth:');
    assert.equal(uri.searchParams.get('algorithm'), 'SHA1');
    assert.equal(uri.searchParams.get('digits'), '6');
    assert.equal(uri.searchParams.get('period'), '30');
  });
});

describe('secrets at rest', () => {
  it('stores only a scrypt hash of the authVerifier (async scrypt, bounded parameters)', async () => {
    const v = b64u(32, 5);
    const h = await sec.hashVerifier(v);
    assert.doesNotMatch(JSON.stringify(h), new RegExp(v));
    assert.equal(await sec.verifierMatches(v, h), true);
    assert.equal(await sec.verifierMatches(b64u(32, 6), h), false);
  });
  it('seals second-factor secrets with AES-256-GCM bound to the account', () => {
    const key = sec.deriveAccountSecurityKey(Buffer.alloc(32, 9));
    const box = sec.sealSecret(key, 'JBSWY3DPEHPK3PXP', 'acct-1:totp');
    assert.equal(sec.openSecret(key, box, 'acct-1:totp'), 'JBSWY3DPEHPK3PXP');
    assert.throws(() => sec.openSecret(key, box, 'acct-2:totp'));
    assert.throws(() => sec.deriveAccountSecurityKey(null));
  });
  it('one-time codes are 6 digits; recovery codes are 10 and unique', () => {
    for (let i = 0; i < 50; i += 1) assert.match(sec.generateOtp(), /^\d{6}$/);
    const codes = sec.generateRecoveryCodes();
    assert.equal(codes.length, 10);
    assert.equal(new Set(codes).size, 10);
    assert.equal(sec.OTP_TTL_MS, 10 * 60_000);
    assert.equal(sec.normalizePhone('+1 (312) 555 0100'), '+13125550100');
    assert.throws(() => sec.normalizePhone('3125550100'));
  });
});

describe('SMS adapter fails closed', () => {
  const twilio = { SMS_PROVIDER: 'twilio', TWILIO_ACCOUNT_SID: 'AC' + 'a'.repeat(32), TWILIO_AUTH_TOKEN: 't', TWILIO_FROM: '+13125550100' };
  it('is off unless configured, refuses the log adapter in production, and refuses a half configuration', () => {
    assert.equal(sec.createSmsSender({}), null);
    assert.equal(sec.createSmsSender({ SMS_PROVIDER: 'disabled' }), null);
    assert.throws(() => sec.createSmsSender({ SMS_PROVIDER: 'log', NODE_ENV: 'production' }), /local development/);
    assert.throws(() => sec.createSmsSender({ SMS_PROVIDER: 'log', RENDER: 'true' }), /local development/);
    assert.throws(() => sec.createSmsSender({ ...twilio, TWILIO_AUTH_TOKEN: '' }));
    assert.throws(() => sec.createSmsSender({ SMS_PROVIDER: 'carrier-pigeon' }));
  });
  it('sends through Twilio and reports failures as sms_send_failed (test hook: fetchImpl)', async () => {
    const calls = [];
    const ok = sec.createSmsSender(twilio, { fetchImpl: async (url, init) => { calls.push({ url, init }); return { ok: true }; } });
    await ok.send({ to: '+13125550199', text: 'code 123456' });
    assert.match(calls[0].url, /api\.twilio\.com\/2010-04-01\/Accounts\/AC/);
    assert.match(calls[0].init.body, /To=%2B13125550199/);
    const bad = sec.createSmsSender(twilio, { fetchImpl: async () => ({ ok: false }) });
    await assert.rejects(bad.send({ to: '+13125550199', text: 'x' }), (e) => e.code === 'sms_send_failed');
    const down = sec.createSmsSender(twilio, { fetchImpl: async () => { throw new Error('net'); } });
    await assert.rejects(down.send({ to: '+13125550199', text: 'x' }), (e) => e.code === 'sms_send_failed');
  });
});
