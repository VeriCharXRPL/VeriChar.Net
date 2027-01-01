'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { createApiServer } = require('../../src/api');
const { repoFile } = require('./repoFile');

const markers = ['RENDER', 'RENDER_SERVICE_ID', 'RENDER_EXTERNAL_URL', 'VERCEL', 'VERCEL_ENV', 'NETLIFY', 'FLY_APP_NAME', 'K_SERVICE', 'DYNO'];
const cases = [
  { name: 'unset', vars: { NODE_ENV: 'test' }, enforced: true },
  { name: 'empty', vars: { NODE_ENV: 'test', ACCOUNT_SECURITY_ENFORCED: '' }, enforced: true },
  { name: 'uppercase FALSE', vars: { NODE_ENV: 'test', ACCOUNT_SECURITY_ENFORCED: 'FALSE' }, enforced: true },
  { name: 'zero', vars: { NODE_ENV: 'development', ACCOUNT_SECURITY_ENFORCED: '0' }, enforced: true },
  { name: 'true', vars: { NODE_ENV: 'test', ACCOUNT_SECURITY_ENFORCED: 'true' }, enforced: true },
  { name: 'false in tests', vars: { NODE_ENV: 'test', ACCOUNT_SECURITY_ENFORCED: 'false' }, enforced: false },
  { name: 'false in local development', vars: { NODE_ENV: 'development', ACCOUNT_SECURITY_ENFORCED: 'false' }, enforced: false },
  { name: 'false with no NODE_ENV locally', vars: { ACCOUNT_SECURITY_ENFORCED: 'false' }, enforced: false },
  { name: 'false in production', vars: { NODE_ENV: 'production', ACCOUNT_SECURITY_ENFORCED: 'false' }, enforced: true },
  { name: 'false on Render', vars: { NODE_ENV: 'test', ACCOUNT_SECURITY_ENFORCED: 'false', RENDER: 'true' }, enforced: true },
  { name: 'false on Render service', vars: { ACCOUNT_SECURITY_ENFORCED: 'false', RENDER_SERVICE_ID: 'srv-test' }, enforced: true },
  { name: 'false on Vercel', vars: { NODE_ENV: 'development', ACCOUNT_SECURITY_ENFORCED: 'false', VERCEL: '1' }, enforced: true },
  { name: 'explicit disabled option in production', vars: { NODE_ENV: 'production', ACCOUNT_SECURITY_ENFORCED: 'false' }, option: false, enforced: true },
];

async function checkEnforcement(serverOptions, actions) {
  const render = fs.readFileSync(repoFile('render.yaml'), 'utf8');
  assert.match(render, /- key: ACCOUNT_SECURITY_ENFORCED\n\s+value: "true"\n/);
  const keys = ['NODE_ENV', 'ACCOUNT_SECURITY_ENFORCED', ...markers];
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  try {
    const renderValue = render.split('- key: ACCOUNT_SECURITY_ENFORCED')[1].trim().split(String.fromCharCode(10))[0].replace(/^value:\s*/, '').replace(/"/g, '');
    assert.equal(renderValue, 'true');
    for (const c of [{ name: 'Render blueprint', vars: { RENDER: 'true', ACCOUNT_SECURITY_ENFORCED: renderValue }, enforced: true }, ...cases]) {
      for (const k of keys) delete process.env[k];
      Object.assign(process.env, c.vars);
      const options = { ...serverOptions };
      delete options.accountSecurityEnforced;
      if (c.option !== undefined) options.accountSecurityEnforced = c.option;
      const server = createApiServer(options);
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      try {
        for (const a of actions) {
          const res = await fetch('http://127.0.0.1:' + server.address().port + a.path, {
            method: 'POST',
            headers: { 'content-type': 'application/json', ...a.headers },
            body: JSON.stringify(a.body),
          });
          const body = await res.json();
          const message = c.name + ' / ' + a.name + ': ' + res.status + ' ' + JSON.stringify(body);
          if (c.enforced) {
            assert.equal(res.status, 403, message);
            assert.equal(body.error, 'account_security_required', message);
          } else {
            assert.equal(['account_security_required', 'step_up_required', 'account_security_unavailable'].includes(body.error), false, message);
            if (a.disabledStatus) assert.equal(res.status, a.disabledStatus, message);
            if (a.reset) a.reset();
          }
        }
      } finally {
        await new Promise((resolve) => server.close(resolve));
      }
    }
  } finally {
    for (const k of keys) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
}

module.exports = { checkEnforcement };
