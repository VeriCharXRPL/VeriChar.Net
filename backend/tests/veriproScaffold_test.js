'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const ROOT = path.resolve(__dirname, '../..');
const MIGRATIONS = path.join(ROOT, 'backend/migrations');

describe('VeriPro scaffold, isolation, and migration guards', () => {
  it('publishes veripro/veripro.html in publish-static-site.sh and keeps VERIPRO_TESTNET unset in render blueprints', () => {
    const pub = fs.readFileSync(path.join(ROOT, 'scripts/publish-static-site.sh'), 'utf8');
    assert.match(pub, /veripro\/veripro\.html/, 'publish-static-site.sh must publish veripro/veripro.html');
    assert.match(pub, /veripro\/index\.html/, 'publish-static-site.sh must publish /veripro/index.html');

    for (const yml of ['render.yaml', 'render-static.yaml']) {
      const content = fs.readFileSync(path.join(ROOT, yml), 'utf8');
      assert.doesNotMatch(content, /VERIPRO_TESTNET/, yml + ' must keep VERIPRO_TESTNET unset');
    }
  });

  it('keeps migration 025 reserved and guards 002/017/030 against narrowing veripro_member', () => {
    const files = fs.readdirSync(MIGRATIONS).filter((f) => f.endsWith('.sql')).sort();
    assert.ok(!files.some((f) => f.startsWith('025_')), '025 stays reserved for shelved ML-DSA-65');
    assert.ok(files.includes('031_veripro_jobs.sql'), '031_veripro_jobs.sql must exist');

    for (const f of ['002_waitlist_applicant_kinds.sql', '017_medical_care_vouchers.sql', '030_verinow_relief.sql']) {
      const sql = fs.readFileSync(path.join(MIGRATIONS, f), 'utf8');
      assert.match(sql, /veripro_member/, f + ' must preserve veripro_member on re-runs');
    }
  });

  it('never uses prohibited words ("simulated" or "prototype") in VeriPro backend or docs', () => {
    const targets = [
      path.join(ROOT, 'backend/src/veriproStore.js'),
      path.join(ROOT, 'backend/src/veriproApi.js'),
      path.join(ROOT, 'veripro/README.md'),
    ];
    for (const f of targets) {
      const text = fs.readFileSync(f, 'utf8');
      assert.doesNotMatch(text, /\b(simulated|prototype)\b/i, path.relative(ROOT, f) + ' must not use prohibited wording');
    }
  });

  it('veripro/veripro.html has one-tap Take drop-off photo, plain USD + hover/tap XRP, and zero prohibited wording', () => {
    const html = fs.readFileSync(path.join(ROOT, 'veripro/veripro.html'), 'utf8');
    assert.doesNotMatch(html, /\b(simulated|prototype)\b/i, 'veripro.html must not use prohibited wording');
    assert.match(html, /Take drop-off photo/, 'veripro.html must include one-tap Take drop-off photo button');
    assert.match(html, /xrp-reveal/, 'veripro.html must reveal XRP on hover/tap');
    assert.doesNotMatch(html, /watchPosition/, 'veripro.html must never use background GPS tracking');
  });

  it('keeps camera and GPS prompts strictly off Enterprise and Donor pages and merged into one-tap Take drop-off photo on web hubs', () => {
    for (const f of ['web/enterprise.html', 'web/donate.html']) {
      const html = fs.readFileSync(path.join(ROOT, f), 'utf8');
      assert.doesNotMatch(html, /navigator\.geolocation|capture="environment"/, f + ' must not prompt for camera or GPS');
    }
    for (const f of ['web/vendor.html', 'web/charity.html', 'verinow/verinow.html', 'veripro/veripro.html']) {
      const html = fs.readFileSync(path.join(ROOT, f), 'utf8');
      assert.match(html, /Take drop-off photo/, f + ' must have one-tap Take drop-off photo button');
      assert.doesNotMatch(html, /watchPosition/, f + ' must never use background GPS tracking');
    }
  });
});
