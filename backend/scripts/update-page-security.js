#!/usr/bin/env node
'use strict';

/**
 * H3 (December 2026 hardening): per-page Content-Security-Policy with SHA-256 hashes of every
 * inline <script>, written into render.yaml, plus Subresource Integrity (sha384) for the
 * first-party scripts the pages load. No page gets 'unsafe-inline' for scripts any more.
 * render-static.yaml (the static-only Blueprint for verichar-web in Render "My Workspace")
 * gets the same verichar-web block, copied from render.yaml after its CSP block is updated.
 *
 *   node scripts/update-page-security.js          rewrite render.yaml + render-static.yaml CSP blocks + SRI attributes
 *   node scripts/update-page-security.js --check  exit 1 if anything is stale (CI / tests)
 *
 * Render's static-site header docs do not say what happens when two rules for the same header
 * match one path, so the CSP rules never overlap: each page gets its own exact paths
 * (/page, /page.html, /page/*), and there is no /* CSP rule. Other headers stay on /*.
 *
 * Permissions-Policy is generated per page the same way (no /* rule, so never two values for
 * one path): every page is locked down (camera=(), geolocation=() ...) except the signed-in
 * vendor and charity pages (sensors: true), which may ask for the camera and the live location
 * for delivery verification: camera=(self), geolocation=(self). Public pages (donate, charity
 * bio pages on /donate, index, ...) never get them.
 */

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

const ROOT = path.join(__dirname, '..', '..');
const BEGIN = '      # BEGIN generated per-page CSP (backend/scripts/update-page-security.js; do not edit by hand)';
const END = '      # END generated per-page CSP';

// render-static.yaml = STATIC_HEADER + the verichar-web block of render.yaml, byte for byte
// (from its "  - type: web" line through the blank line before the verichar-api service).
const STATIC_BLUEPRINT = 'render-static.yaml';
const WORKER_FILE = 'cloudflare/trim-trailing-whitespace-worker.mjs';
const WEB_START = '  - type: web\n    name: verichar-web\n';
const API_START = '\n  - type: web\n    name: verichar-api\n';
const STATIC_HEADER = [
  '# Render Blueprint: verichar.net static site only (verichar-web)',
  '# Source of truth for app updates: Render',
  '# Dashboard: New -> Blueprint -> connect this repo, Blueprint Path: render-static.yaml',
  '# Docs: https://render.com/docs/blueprint-spec',
  '#',
  '# This static-only Blueprint deploys verichar-web in Render "My Workspace" without',
  '# touching the live Api.VeriChar.Net service or verichar-db (it defines no API, database,',
  '# or cron resources). The custom domain (verichar.net) is attached in the dashboard.',
  '# The verichar-web block below is copied from render.yaml and kept in sync with it by',
  '# backend/scripts/update-page-security.js; edit render.yaml, then run that script.',
  '',
  'services:',
  '',
].join('\n');

const API = 'https://api.verichar.net';
const TURNSTILE = 'https://challenges.cloudflare.com';
const XUMM_IMG = 'https://xumm.app';
const XUMM_WS = 'wss://xumm.app';
const YT = ['https://www.youtube.com', 'https://www.youtube-nocookie.com'];

/** Every public HTML page, its URL paths, and the third parties it really uses. */
const PAGES = [
  // /index and /index/ also serve index.html on Render (extensionless alias), so they get the same headers.
  { file: 'index.html', paths: ['/', '/index.html', '/index', '/index/'], api: true, turnstile: true, youtube: true },
  { file: 'enterprise.html', paths: ['/enterprise', '/enterprise.html', '/enterprise/*'], api: true, xaman: true },
  { file: 'how-it-works.html', paths: ['/how-it-works', '/how-it-works.html', '/how-it-works/*'] },
  { file: 'charity.html', paths: ['/charity', '/charity.html', '/charity/*'], api: true, turnstile: true, xaman: true, sensors: true },
  { file: 'vendor.html', paths: ['/vendor', '/vendor.html', '/vendor/*'], api: true, xaman: true, sensors: true },
  { file: 'clinician.html', paths: ['/clinician', '/clinician.html', '/clinician/*'], api: true },
  { file: 'vericare/vericare.html', paths: ['/vericare', '/vericare.html', '/vericare/*'] },
  { file: 'verinow/verinow.html', paths: ['/verinow', '/verinow.html', '/verinow/*'], xaman: true, sensors: true },
  { file: 'veripro/veripro.html', paths: ['/veripro', '/veripro.html', '/veripro/*'], api: true, xaman: true, sensors: true },
  { file: 'donate.html', paths: ['/donate', '/donate.html', '/donate/*'], api: true, xaman: true },
  { file: 'account.html', paths: ['/account', '/account.html', '/account/*'], api: true, turnstile: true, xaman: true },
  { file: 'review.html', paths: ['/review', '/review.html', '/review/*'], api: true },
  { file: 'privacy.html', paths: ['/privacy', '/privacy.html', '/privacy/*'] },
  { file: 'terms.html', paths: ['/terms', '/terms.html', '/terms/*'] },
  { file: 'hurdles.html', paths: ['/hurdles', '/hurdles.html', '/hurdles/*'] },
  // /verichar-whitepaper and /verichar-whitepaper/ also serve verichar-whitepaper.html on Render.
  { file: 'verichar-whitepaper.html', paths: ['/verichar-whitepaper.html', '/whitepaper/*', '/verichar-whitepaper', '/verichar-whitepaper/'] },
  // /404 and /404/ (no .html) also serve 404.html on Render; header rules match the requested path.
  { file: '404.html', paths: ['/404', '/404.html', '/404/*'] },
];

/** First-party scripts pinned with SRI: page src -> source file. */
const SRI_SOURCES = {
  '/assets/verichar-release-kit.js': 'backend/src/releaseKit.js',
  '/assets/verichar-pq.js': 'backend/src/vendor/verichar-pq.js',
  '/assets/verichar-key-vault.js': 'backend/src/keyVault.js',
  '/assets/verichar-account.js': 'assets/verichar-account.js',
  '/assets/verichar-xaman-watch.js': 'assets/verichar-xaman-watch.js',
  '/assets/verichar-safe-url.js': 'assets/verichar-safe-url.js',
  '/assets/qrcode-generator-1.4.4.js': 'assets/qrcode-generator-1.4.4.js',
};

const pagePath = (f) => (f.includes('/') ? path.join(ROOT, f) : path.join(ROOT, 'web', f));
const read = (f) => fs.readFileSync(f === 'render.yaml' || f === STATIC_BLUEPRINT ? path.join(ROOT, f) : pagePath(f), 'utf8');
const sri = (f) => 'sha384-' + createHash('sha384').update(fs.readFileSync(path.join(ROOT, f))).digest('base64');

/** Inline executable scripts (not src=, not JSON data blocks) and their CSP hashes. */
function inlineScriptHashes(html) {
  const out = [];
  const re = /<script(\s[^>]*)?>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[1] || '';
    if (/\ssrc\s*=/.test(attrs)) continue;
    const type = /\stype\s*=\s*"([^"]*)"/i.exec(attrs);
    if (type && !/^(text\/javascript|module|application\/javascript)$/i.test(type[1])) continue; // e.g. application/ld+json: data, never executed
    out.push("'sha256-" + createHash('sha256').update(m[2], 'utf8').digest('base64') + "'");
  }
  return out;
}

function cspFor(page, html) {
  const script = ["'self'", ...inlineScriptHashes(html)];
  if (page.turnstile) script.push(TURNSTILE);
  const connect = ["'self'"];
  if (page.api) connect.push(API);
  if (page.turnstile) connect.push(TURNSTILE);
  if (page.xaman) connect.push(XUMM_WS);
  const img = ["'self'", 'data:'];
  if (page.xaman) img.push(XUMM_IMG);
  const frame = [];
  if (page.turnstile) frame.push(TURNSTILE);
  if (page.youtube) frame.push(...YT);
  return [
    "default-src 'self'",
    'script-src ' + script.join(' '),
    "script-src-attr 'none'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    'img-src ' + img.join(' '),
    "media-src 'self'",
    'connect-src ' + connect.join(' '),
    'frame-src ' + (frame.length ? frame.join(' ') : "'none'"),
    "worker-src 'none'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    'upgrade-insecure-requests',
  ].join('; ');
}

const LOCKED_FEATURES = 'microphone=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), browsing-topics=()';
/** Permissions-Policy for one page: sensors only where delivery verification needs them. */
function permissionsFor(page) {
  return (page.sensors ? 'camera=(self), geolocation=(self), ' : 'camera=(), geolocation=(), ') + LOCKED_FEATURES;
}

function cspBlock() {
  const lines = [BEGIN];
  for (const page of PAGES) {
    const value = cspFor(page, read(page.file));
    for (const p of page.paths) {
      lines.push('      - path: ' + p, '        name: Content-Security-Policy', '        value: "' + value + '"');
      lines.push('      - path: ' + p, '        name: Permissions-Policy', '        value: "' + permissionsFor(page) + '"');
    }
  }
  lines.push(END);
  return lines.join('\n');
}

function updatedRenderYaml(yaml) {
  const i = yaml.indexOf(BEGIN);
  const j = yaml.indexOf(END);
  if (i < 0 || j < 0) throw new Error('render.yaml is missing the generated CSP markers');
  return yaml.slice(0, i) + cspBlock() + yaml.slice(j + END.length);
}

/** The verichar-web static-site service block of render.yaml, exactly as written. */
function webBlock(yaml) {
  const i = yaml.indexOf(WEB_START);
  const api = yaml.indexOf(API_START);
  if (i < 0 || api < i) throw new Error('render.yaml is missing the verichar-web or verichar-api service block');
  return yaml.slice(i, api + 1);
}

function staticBlueprintFor(yaml) {
  return STATIC_HEADER + webBlock(yaml);
}

function readIfExists(f) {
  const p = path.join(ROOT, f);
  return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null;
}

function updatedPage(html) {
  return html.replace(/<script src="(\/assets\/[^"]+)" integrity="([^"]*)"><\/script>/g, (all, src) => {
    if (!SRI_SOURCES[src]) return all;
    return '<script src="' + src + '" integrity="' + sri(SRI_SOURCES[src]) + '"><\/script>';
  });
}

function updatedWorker(src, indexCsp) {
  const re = /^const INDEX_CSP = "([^"]*)";$/m;
  if (!re.test(src)) throw new Error(WORKER_FILE + ' is missing const INDEX_CSP = "..."');
  return src.replace(re, 'const INDEX_CSP = "' + indexCsp + '";');
}

function run({ check = false } = {}) {
  const stale = [];
  // SRI first: it changes the pages, and so the inline-hash inputs never change from it
  // (SRI attributes sit on src= scripts, which are not hashed), but keep the order explicit.
  for (const page of PAGES) {
    const before = read(page.file);
    const after = updatedPage(before);
    if (after !== before) { stale.push(page.file + ' (SRI)'); if (!check) fs.writeFileSync(pagePath(page.file), after); }
  }
  const yaml = read('render.yaml');
  const nextYaml = updatedRenderYaml(yaml);
  if (nextYaml !== yaml) { stale.push('render.yaml (CSP)'); if (!check) fs.writeFileSync(path.join(ROOT, 'render.yaml'), nextYaml); }
  // Mirror the (updated) verichar-web block into the static-only Blueprint.
  const staticYaml = readIfExists(STATIC_BLUEPRINT);
  const nextStatic = staticBlueprintFor(nextYaml);
  if (staticYaml !== nextStatic) {
    stale.push(STATIC_BLUEPRINT + ' (verichar-web block)');
    if (!check) fs.writeFileSync(path.join(ROOT, STATIC_BLUEPRINT), nextStatic);
  }
  const worker = readIfExists(WORKER_FILE);
  if (worker !== null) {
    const indexPage = PAGES.find((p) => p.file === 'index.html');
    const nextWorker = updatedWorker(worker, cspFor(indexPage, read('index.html')));
    if (nextWorker !== worker) {
      stale.push(WORKER_FILE + ' (INDEX_CSP)');
      if (!check) fs.writeFileSync(path.join(ROOT, WORKER_FILE), nextWorker);
    }
  }
  return stale;
}

if (require.main === module) {
  const check = process.argv.includes('--check');
  const stale = run({ check });
  if (check && stale.length) { console.error('Stale page security: ' + stale.join(', ') + '. Run: node backend/scripts/update-page-security.js'); process.exit(1); }
  console.log(stale.length ? (check ? '' : 'Updated: ' + stale.join(', ')) : 'Page security (CSP hashes + SRI) is up to date.');
}

module.exports = { PAGES, SRI_SOURCES, inlineScriptHashes, cspFor, permissionsFor, cspBlock, run, BEGIN, END, webBlock, staticBlueprintFor, STATIC_BLUEPRINT, STATIC_HEADER, WORKER_FILE, updatedWorker };
