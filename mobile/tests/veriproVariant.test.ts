import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildConfig, resolveProduct, validateBuildEnv } from '../app.config.ts';
import { productFrom } from '../src/config/appProduct.ts';
import { GOOD_ENV } from './helpers.ts';
import { assertVeriProRoute, createVeriProClient } from '../src/veripro/client.ts';
import { buildJobBody, buildRegisterBody, canAcceptJobs, defaultTierForTrade, escrowStatusLine, gateCopy } from '../src/veripro/model.ts';
import { ApiError, type FetchLike } from '../src/api/client.ts';
import { loadRuntimeConfig } from '../src/config/runtimeConfig.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const NET = { EXPO_PUBLIC_NETWORK: 'testnet', EXPO_PUBLIC_API_BASE_URL: 'https://api.verichar.net' };

test('APP_VARIANT default and verichar keep the companion identity', () => {
  assert.equal(resolveProduct({}), 'verichar');
  assert.equal(resolveProduct({ APP_VARIANT: 'preview' }), 'verichar');
  assert.equal(resolveProduct({ APP_VARIANT: 'verichar' }), 'verichar');
  const def = buildConfig(GOOD_ENV);
  assert.equal(def.name, 'VeriChar Preview');
  assert.equal(def.slug, 'verichar-companion');
  assert.equal(def.scheme, 'verichar');
  assert.equal(def.ios?.bundleIdentifier, 'net.verichar.companion.preview');
  assert.equal(def.android?.package, 'net.verichar.companion.preview');
  assert.deepEqual(def.extra, { network: 'testnet', apiBaseUrl: 'https://api.verichar.net', variant: 'preview' });
  const named = buildConfig({ ...NET, APP_VARIANT: 'verichar' });
  assert.equal(named.ios?.bundleIdentifier, 'net.verichar.companion.dev');
  assert.equal(named.scheme, 'verichar');
  assert.equal(productFrom(undefined, undefined), 'verichar');
});

test('APP_VARIANT=veripro builds the standalone VeriPro app and keeps Testnet fail-closed', () => {
  assert.equal(resolveProduct({ APP_VARIANT: 'veripro' }), 'veripro');
  const dev = buildConfig({ ...NET, APP_VARIANT: 'veripro' });
  assert.equal(dev.name, 'VeriPro Dev');
  assert.equal(dev.slug, 'veripro');
  assert.equal(dev.scheme, 'veripro');
  assert.equal(dev.ios?.bundleIdentifier, 'net.veripro.app.dev');
  assert.equal(dev.android?.package, 'net.veripro.app.dev');
  assert.deepEqual(dev.extra, { network: 'testnet', apiBaseUrl: 'https://api.verichar.net', variant: 'development', product: 'veripro' });
  const preview = buildConfig({ ...NET, APP_VARIANT: 'veripro', APP_BUILD_PROFILE: 'preview' });
  assert.equal(preview.name, 'VeriPro Preview');
  assert.equal(preview.ios?.bundleIdentifier, 'net.veripro.app.preview');
  assert.throws(() => buildConfig({ ...NET, APP_VARIANT: 'veripro', APP_BUILD_PROFILE: 'production' }), /blocked/);
  assert.throws(() => validateBuildEnv({ ...NET, APP_VARIANT: 'veripro', EXPO_PUBLIC_NETWORK: 'mainnet' }), /testnet/);
  assert.throws(() => validateBuildEnv({ ...NET, APP_VARIANT: 'staging' }), /APP_VARIANT/);
  assert.equal(productFrom('veripro', undefined), 'veripro');
  assert.equal(productFrom(undefined, 'veripro'), 'veripro');
  const loc = (dev.plugins as unknown[]).find((p) => Array.isArray(p) && p[0] === 'expo-location') as [string, Record<string, unknown>];
  assert.equal(loc[1].isAndroidBackgroundLocationEnabled, false);
  assert.equal(loc[1].isIosBackgroundLocationEnabled, false);
  assert.ok(dev.android?.blockedPermissions?.includes('android.permission.ACCESS_BACKGROUND_LOCATION'));
});

test('eas.json keeps companion profiles and adds VeriPro profiles', () => {
  const eas = JSON.parse(readFileSync(join(ROOT, 'eas.json'), 'utf8')) as { build: Record<string, { extends?: string; env?: Record<string, string> }> };
  assert.equal(eas.build.development?.env?.APP_VARIANT, 'development');
  assert.equal(eas.build.preview?.env?.APP_VARIANT, 'preview');
  assert.equal(eas.build.production?.env?.APP_VARIANT, 'production');
  assert.equal(eas.build.production?.env?.VERICHAR_STORE_RELEASE_APPROVED, 'false');
  for (const [name, profile] of [['veripro-development', 'development'], ['veripro-preview', 'preview'], ['veripro-production', 'production']] as const) {
    const p = eas.build[name];
    assert.ok(p, name);
    assert.equal(p.extends, profile);
    assert.equal(p.env?.APP_VARIANT, 'veripro');
    assert.equal(p.env?.APP_BUILD_PROFILE, profile);
    assert.equal(p.env?.EXPO_PUBLIC_APP_PRODUCT, 'veripro');
  }
  assert.equal(eas.build['veripro-production']?.env?.VERICHAR_STORE_RELEASE_APPROVED, 'false');
});

test('VeriPro forms match the backend field contract', () => {
  const reg = buildRegisterBody({
    memberRole: 'professional', organizationName: 'Northside Electric', tradeCategory: 'electrical', jurisdiction: 'Illinois',
    xrplAddress: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', recordSource: 'state_contractor_license', recordId: 'LIC-100',
    sourceUrl: 'https://example.gov/license/LIC-100', contactEmail: 'Office@Example.GOV',
  });
  assert.equal(reg.ok, true);
  if (reg.ok) {
    assert.deepEqual(Object.keys(reg.body).sort(), ['contactEmail', 'jurisdiction', 'memberRole', 'organizationName', 'publicRecord', 'tradeCategory', 'xrplAddress']);
    assert.equal(reg.body.contactEmail, 'office@example.gov');
    assert.equal(reg.body.publicRecord.sourceUrl, 'https://example.gov/license/LIC-100');
  }
  const bad = buildRegisterBody({
    memberRole: 'professional', organizationName: 'A', tradeCategory: 'electrical', jurisdiction: 'IL',
    xrplAddress: 'not-an-address', recordSource: 'sam_gov', recordId: '1', sourceUrl: '', contactEmail: 'a@b.co',
  });
  assert.equal(bad.ok, false);

  const now = Date.parse('2026-12-26T12:00:00Z');
  const job = buildJobBody({
    posterMemberId: '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d', tradeCategory: 'plumbing', jobTitle: 'Repair main',
    jurisdiction: 'Illinois', scopeSummary: 'Replace the supply line', amountUsd: '250.5', unitPriceXrp: '12.5',
    quantity: '2', listingDays: '7', cancelAfterDays: '14', shippingTier: '', sourceWing: 'veripro',
  }, now);
  assert.equal(job.ok, true);
  if (job.ok) {
    assert.equal(job.body.amountUsd, 250.5);
    assert.equal(job.body.unitPriceXrp, '12.5');
    assert.equal(job.body.quantity, 2);
    assert.equal(job.body.cancelAfterDays, 14);
    assert.equal(job.body.listingExpiresAt, '2027-01-02T12:00:00Z');
    assert.equal(job.body.sourceWing, 'veripro');
  }
  assert.equal(defaultTierForTrade('electrical'), 'crew_dispatch');
  assert.equal(defaultTierForTrade('medical_supplies'), 'domestic_express');
  assert.equal(canAcceptJobs('client'), false);
  assert.equal(canAcceptJobs('supplier'), true);
  assert.match(gateCopy('veripro_disabled') ?? '', /in development/);
  assert.match(gateCopy('mainnet_disabled') ?? '', /Mainnet/);
  assert.match(escrowStatusLine(null), /No status/);
});

test('VeriPro client calls the live routes with the member session and refuses other routes', async () => {
  const calls: { url: string; method: string; headers: Record<string, string>; body?: string }[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    calls.push({ url, method: init.method, headers: init.headers, body: init.body });
    const path = new URL(url).pathname;
    if (path === '/v1/veripro/status') return { status: 503, text: async () => JSON.stringify({ error: 'veripro_disabled', network: 'testnet' }) };
    if (path.endsWith('/accept')) return { status: 200, text: async () => JSON.stringify({ network: 'testnet', job: { needId: '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d', status: 'accepted' } }) };
    if (path === '/v1/veripro/jobs' && init.method === 'GET') return { status: 200, text: async () => JSON.stringify({ network: 'testnet', jobs: [] }) };
    return { status: 200, text: async () => JSON.stringify({ network: 'testnet' }) };
  };
  const config = loadRuntimeConfig({ EXPO_PUBLIC_NETWORK: 'testnet', EXPO_PUBLIC_API_BASE_URL: 'https://api.verichar.net', APP_VARIANT: 'preview' });
  const token = 'vcs_' + 'ab'.repeat(32);
  const api = createVeriProClient({ config, fetchImpl, getSessionToken: () => token });
  await assert.rejects(() => api.status(), (e: unknown) => e instanceof ApiError && e.code === 'veripro_disabled' && e.status === 503);
  await api.listJobs({ status: 'open', tradeCategory: 'plumbing' });
  await api.acceptJob('3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d');
  const list = calls.find((c) => c.method === 'GET' && c.url.includes('/v1/veripro/jobs'));
  assert.ok(list?.url.startsWith('https://api.verichar.net/v1/veripro/jobs?'));
  assert.ok(list?.url.includes('status=open'));
  const accept = calls.find((c) => c.url.endsWith('/accept'));
  assert.equal(accept?.method, 'POST');
  assert.equal(accept?.headers.authorization, 'Bearer ' + token);
  assert.equal(accept?.body, '{}');
  assert.throws(() => assertVeriProRoute('POST', '/v1/donor/needs/3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d/gifts'), /not a VeriPro route/);
  assert.throws(() => assertVeriProRoute('GET', '/v1/veripro/members'), /not a VeriPro route/);
});

test('VeriPro screens reuse one-tap drop-off capture and stay free of prohibited wording', () => {
  const src = readFileSync(join(ROOT, 'src/veripro/VeriProApp.tsx'), 'utf8');
  assert.match(src, /Take drop-off photo/);
  assert.match(src, /captureDropOff/);
  assert.match(src, /takePhoto/);
  assert.match(src, /currentFix/);
  assert.doesNotMatch(src, /startLocationUpdatesAsync|requestBackgroundPermissionsAsync|watchPositionAsync/);
  assert.doesNotMatch(src, /\b(simulated|prototype)\b/i);
  assert.doesNotMatch(src, /netlify/i);
  const app = readFileSync(join(ROOT, 'src/App.tsx'), 'utf8');
  assert.match(app, /VeriProApp/);
  assert.match(app, /productFrom/);
});
