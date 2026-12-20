'use strict';

/**
 * Constant-time GF(256) arithmetic used by Shamir secret splitting.
 * Exhaustive field checks against the AES polynomial 0x11B, plus split/combine
 * compatibility between fulfillmentCustody.js and releaseKit.js.
 */

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const custody = require('../src/fulfillmentCustody');
const kitLib = require('../src/releaseKit');

/** Independent AES-field multiply (FIPS-197 xtime), used only as a test oracle. */
function aesMul(a, b) {
  let p = 0;
  let x = a & 0xff;
  let y = b & 0xff;
  for (let i = 0; i < 8; i += 1) {
    if (y & 1) p ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi) x ^= 0x1b;
    y >>= 1;
  }
  return p;
}

function aesInv(a) {
  if (a === 0) return 0;
  for (let b = 1; b < 256; b += 1) {
    if (aesMul(a, b) === 1) return b;
  }
  throw new Error('no inverse');
}

const IMPLEMENTATIONS = [
  { name: 'fulfillmentCustody', gfMul: custody.gfMul, gfDiv: custody.gfDiv },
  { name: 'releaseKit', gfMul: kitLib.gfMul, gfDiv: kitLib.gfDiv },
];

const SOURCES = [
  path.join(__dirname, '..', 'src', 'fulfillmentCustody.js'),
  path.join(__dirname, '..', 'src', 'releaseKit.js'),
];

describe('GF(256) constant-time arithmetic (AES 0x11B)', () => {
  it('sources no longer use EXP/LOG tables or secret-dependent zero branches', () => {
    for (const file of SOURCES) {
      const src = fs.readFileSync(file, 'utf8');
      assert.doesNotMatch(src, /\bEXP\b/, file + ' still mentions EXP');
      assert.doesNotMatch(src, /\bLOG\b/, file + ' still mentions LOG');
      assert.doesNotMatch(src, /a === 0 \|\| b === 0/, file + ' still has a secret-dependent zero check');
      assert.match(src, /0x1b/, file + ' must reduce with the AES polynomial constant');
    }
  });

  it('matches FIPS-197 AES multiplication examples', () => {
    // FIPS-197 §4.2.1: {57}•{83}={c1}; xtime chain for {57}.
    for (const { name, gfMul } of IMPLEMENTATIONS) {
      assert.equal(gfMul(0x57, 0x83), 0xc1, name);
      assert.equal(gfMul(0x57, 0x02), 0xae, name);
      assert.equal(gfMul(0x57, 0x04), 0x47, name);
      assert.equal(gfMul(0x57, 0x08), 0x8e, name);
      assert.equal(gfMul(0x57, 0x10), 0x07, name);
      assert.equal(gfMul(0x57, 0x13), 0xfe, name);
    }
  });

  it('gfMul agrees with the AES field for every pair of bytes', () => {
    for (const { name, gfMul } of IMPLEMENTATIONS) {
      for (let a = 0; a < 256; a += 1) {
        for (let b = 0; b < 256; b += 1) {
          const got = gfMul(a, b);
          const want = aesMul(a, b);
          assert.equal(got, want, `${name} gfMul(${a},${b})`);
          assert.equal(gfMul(b, a), want, `${name} commutativity ${a},${b}`);
        }
      }
    }
  });

  it('gfMul identities: zero, one, and both implementations agree', () => {
    for (let a = 0; a < 256; a += 1) {
      for (const { name, gfMul } of IMPLEMENTATIONS) {
        assert.equal(gfMul(a, 0), 0, `${name} ${a}*0`);
        assert.equal(gfMul(0, a), 0, `${name} 0*${a}`);
        assert.equal(gfMul(a, 1), a, `${name} ${a}*1`);
        assert.equal(gfMul(1, a), a, `${name} 1*${a}`);
      }
      assert.equal(kitLib.gfMul(a, 0x53), custody.gfMul(a, 0x53));
    }
  });

  it('gfDiv and inverse: every non-zero element, zero numerator, division by zero', () => {
    for (const { name, gfMul, gfDiv } of IMPLEMENTATIONS) {
      assert.equal(gfDiv(0, 1), 0, name + ' 0/1');
      assert.throws(() => gfDiv(1, 0), /division by zero/, name);
      assert.throws(() => gfDiv(0, 0), /division by zero/, name);
      for (let a = 1; a < 256; a += 1) {
        const inv = gfDiv(1, a);
        assert.equal(inv, aesInv(a), `${name} inv(${a})`);
        assert.equal(gfMul(a, inv), 1, `${name} ${a}*inv(${a})`);
        assert.equal(gfDiv(a, a), 1, `${name} ${a}/${a}`);
        assert.equal(gfDiv(0, a), 0, `${name} 0/${a}`);
        for (let b = 1; b < 256; b += 1) {
          const q = gfDiv(a, b);
          assert.equal(gfMul(q, b), a, `${name} (${a}/${b})*${b}`);
          assert.equal(q, aesMul(a, aesInv(b)), `${name} ${a}/${b} vs AES`);
        }
      }
    }
  });
});

describe('Shamir split/combine compatibility across releaseKit and fulfillmentCustody', () => {
  it('2-of-2 shares from fulfillmentCustody reconstruct with both combiners', () => {
    const secret = Buffer.from('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex');
    const shares = custody.splitSecret(secret, { shares: 2, threshold: 2 });
    assert.equal(shares[0].v, 1);
    assert.equal(shares[0].threshold, 2);
    assert.equal(shares[0].y.length, 64);
    assert.ok(custody.reconstructSecret(shares).equals(secret));
    assert.equal(kitLib.toHex(kitLib.combineShares(shares)).toLowerCase(), secret.toString('hex'));
  });

  it('releaseKit splitSecret shares reconstruct with fulfillmentCustody.reconstructSecret', () => {
    const secret = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) secret[i] = (i * 17 + 9) & 0xff;
    const raw = kitLib.splitSecret(secret, 2, 2);
    const shares = raw.map((s) => ({ v: 1, threshold: s.threshold, x: s.x, y: kitLib.toHex(s.y).toLowerCase() }));
    assert.ok(custody.reconstructSecret(shares).equals(Buffer.from(secret)));
    assert.deepEqual(kitLib.combineShares(shares), secret);
  });

  it('threshold reconstruction still works for 2-of-3 and 3-of-5 after the arithmetic change', () => {
    const secret = Buffer.from('deadbeefcafebabe', 'hex');
    const shares23 = custody.splitSecret(secret, { shares: 3, threshold: 2 });
    for (const pair of [[0, 1], [0, 2], [1, 2]]) {
      assert.ok(custody.reconstructSecret(pair.map((i) => shares23[i])).equals(secret));
    }
    const shares35 = custody.splitSecret(secret, { shares: 5, threshold: 3 });
    assert.ok(custody.reconstructSecret([shares35[4], shares35[0], shares35[2]]).equals(secret));
  });

  it('share bytes stay in the documented { v, threshold, x, y } hex format', () => {
    const shares = custody.splitSecret(Buffer.alloc(32, 0x5a), { shares: 2, threshold: 2 });
    for (const share of shares) {
      assert.deepEqual(Object.keys(share).sort(), ['threshold', 'v', 'x', 'y']);
      assert.equal(share.v, 1);
      assert.match(share.y, /^[0-9a-f]{64}$/);
    }
  });
});
