'use strict';

// No-sale-of-data guardrail (Layer 1). Offline, zero-dependency checks that the
// repository ships no third-party advertising, analytics, session-replay, or
// tracking packages, scripts, domains, or pixels, no external beacons, and no
// backend route that sells, brokers, or exports user data for monetization.
//
// Legitimate external services already in the repo are deliberately NOT matched:
// Google Fonts (fonts.googleapis.com, fonts.gstatic.com), Cloudflare Turnstile
// (challenges.cloudflare.com), the YouTube embed on the home page, Xaman QR
// images (xumm.app), Google Maps search links, FCM / APNs push delivery, Twilio
// SMS, and XRPL / IRS / OFAC / SAM.gov / HHS-OIG data sources. First-party
// reporting routes (/v1/enterprise/analytics-schema, /v1/vendor/analytics,
// /v1/enterprise/trail/export, /v1/receipts) and carrier shipment tracking are
// also allowed.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const ROOT = path.join(__dirname, '..', '..');

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage']);
const TEXT_EXT = new Set(['.html', '.htm', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.yaml', '.yml', '.toml', '.txt', '.xml', '.sh']);

function abs(rel) {
  return path.join(ROOT, rel);
}

function exists(rel) {
  return fs.existsSync(abs(rel));
}

function read(rel) {
  return fs.readFileSync(abs(rel), 'utf8');
}

/** Recursively list text files under a repo-relative file or directory. */
function listFiles(rel, out = []) {
  const full = abs(rel);
  if (!fs.existsSync(full)) return out;
  const stat = fs.statSync(full);
  if (stat.isFile()) {
    if (TEXT_EXT.has(path.extname(full).toLowerCase())) out.push(rel);
    return out;
  }
  for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) listFiles(path.join(rel, entry.name), out);
    } else if (entry.isFile() && TEXT_EXT.has(path.extname(entry.name).toLowerCase())) {
      out.push(path.join(rel, entry.name));
    }
  }
  return out;
}

function walkAll(rel, predicate, out = []) {
  const full = abs(rel);
  if (!fs.existsSync(full)) return out;
  for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
    const child = path.join(rel, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walkAll(child, predicate, out);
    } else if (entry.isFile() && predicate(entry.name)) {
      out.push(child);
    }
  }
  return out;
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index; i += 1) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

function findMatches(file, patterns) {
  const text = read(file);
  const hits = [];
  for (const [label, re] of patterns) {
    const rx = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
    let m;
    while ((m = rx.exec(text)) !== null) {
      hits.push(file + ':' + lineOf(text, m.index) + ' [' + label + '] ' + m[0].slice(0, 80));
      if (m[0].length === 0) rx.lastIndex += 1;
    }
  }
  return hits;
}

// ---------------------------------------------------------------------------
// Tracker / ad / analytics / session-replay domain denylist (host suffixes).
// ---------------------------------------------------------------------------
const TRACKER_HOSTS = [
  // Google ads / analytics / tag manager
  'google-analytics.com', 'googletagmanager.com', 'googletagservices.com', 'googleadservices.com',
  'googlesyndication.com', 'doubleclick.net', 'adservice.google.com', 'app-measurement.com',
  'firebaseinstallations.googleapis.com', 'firebaselogging.googleapis.com', 'crashlytics.com',
  // Meta
  'connect.facebook.net', 'facebook.com/tr', 'an.facebook.com',
  // Other ad / social pixels
  'analytics.tiktok.com', 'ads.tiktok.com', 'analytics-sg.tiktok.com',
  'snap.licdn.com', 'px.ads.linkedin.com', 'ads.linkedin.com',
  'bat.bing.com', 'ads.microsoft.com', 'ads-twitter.com', 'analytics.twitter.com', 'static.ads-twitter.com',
  'sc-static.net', 'tr.snapchat.com', 'ct.pinterest.com',
  'mc.yandex.ru', 'mc.yandex.com', 'hm.baidu.com',
  // Session replay / product analytics / RUM
  'hotjar.com', 'hotjar.io', 'clarity.ms', 'fullstory.com',
  'heap.io', 'heapanalytics.com', 'logrocket.com', 'logrocket.io', 'lr-ingest.io', 'lr-in-prod.com',
  'pendo.io', 'mouseflow.com', 'crazyegg.com', 'inspectlet.com', 'smartlook.com', 'luckyorange.com',
  'newrelic.com', 'nr-data.net', 'browser-intake-datadoghq.com', 'datadoghq-browser-agent.com',
  'sentry-cdn.com', 'ingest.sentry.io',
  // CDP / marketing automation
  'segment.com', 'segment.io', 'mixpanel.com', 'mxpnl.com', 'amplitude.com', 'posthog.com',
  'plausible.io', 'matomo.cloud', 'hs-scripts.com', 'hs-analytics.net', 'hsadspixel.net',
  'munchkin.marketo.net', 'optimizely.com', 'kissmetrics.com', 'kissmetrics.io', 'chartbeat.com', 'chartbeat.net',
  'parsely.com', 'quantserve.com', 'quantcount.com', 'scorecardresearch.com', 'imrworldwide.com',
  // Ad exchanges / data brokers / DMPs
  'criteo.com', 'criteo.net', 'taboola.com', 'outbrain.com', 'liveramp.com', 'rlcdn.com', 'bluekai.com',
  'bkrtx.com', 'demdex.net', 'adnxs.com', 'adsrvr.org', 'rubiconproject.com', 'pubmatic.com',
  'openx.net', 'casalemedia.com', 'tapad.com', 'adroll.com', 'bidswitch.net', 'agkn.com', 'exelator.com',
  'crwdcntrl.net', 'eyeota.net', 'lijit.com', 'sharethrough.com', 'moatads.com', 'adsafeprotected.com',
  // Cloudflare Web Analytics
  'cloudflareinsights.com',
  // Mobile attribution
  'appsflyer.com', 'adjust.com', 'app.adjust.com', 'branch.io', 'kochava.com',
];

// Pure string host-boundary scan (no RegExp over hostname literals) so "cheap" or base64 blobs never match.
/**
 * Normalize common obfuscation/evasion forms so tracker hosts and forbidden routes
 * cannot slip past literal substring scans:
 *   - String.fromCharCode(...) / String.fromCodePoint(...)
 *   - \uXXXX, \u{X...}, \xXX escapes
 *   - %XX percent-encoding (printable ASCII)
 *   - Adjacent string literal concatenation ('a' + 'b', "a" + "b", `a` + `b`)
 *   - Literal array join (['a', 'b'].join(''))
 */
function deobfuscateForScan(text) {
  let s = String(text);
  // Decode String.fromCharCode / fromCodePoint with numeric arguments
  s = s.replace(/String\.(?:fromCharCode|fromCodePoint)\s*\(([0-9a-fA-FxX,\s]+)\)/g, (full, args) => {
    try {
      const codes = args.split(',').map((t) => Number(t.trim())).filter((n) => Number.isInteger(n) && n >= 0 && n <= 0x10ffff);
      if (codes.length === 0) return full;
      return "'" + String.fromCodePoint(...codes) + "'";
    } catch { return full; }
  });
  // Decode \u{...}, \uXXXX, \xXX escapes
  s = s.replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_, h) => String.fromCodePoint(parseInt(h, 16)));
  s = s.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  s = s.replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  // Decode printable ASCII percent-encoding (%20..%7E)
  s = s.replace(/%([2-6][0-9a-fA-F]|7[0-9a-eA-E])/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  // Collapse ['a', 'b', ...].join('')
  s = s.replace(/\[\s*((?:['"`][^'"`\\]*['"`]\s*,\s*)*['"`][^'"`\\]*['"`])\s*\]\s*\.join\(\s*['"`]['"`]\s*\)/g, (full, inner) => {
    const parts = [];
    const rx = /['"`]([^'"`\\]*)['"`]/g;
    let m;
    while ((m = rx.exec(inner)) !== null) parts.push(m[1]);
    return parts.length ? "'" + parts.join('') + "'" : full;
  });
  // Collapse repeated string literal concatenation ('a' + 'b' + 'c')
  for (let i = 0; i < 8; i += 1) {
    const next = s.replace(/(['"`])([^'"`\n]{0,200})\1\s*\+\s*(['"`])([^'"`\n]{0,200})\3/g, (_, q, a, _q2, b) => q + a + b + q);
    if (next === s) break;
    s = next;
  }
  return s;
}

function findTrackerDomainMatchesInText(file, text) {
  const variants = [text];
  const norm = deobfuscateForScan(text);
  if (norm !== text) variants.push(norm);
  const hits = [];
  const seen = new Set();
  for (const variant of variants) {
  const lower = variant.toLowerCase();
  for (const host of TRACKER_HOSTS) {
    let from = 0;
    while (true) {
      const idx = lower.indexOf(host, from);
      if (idx === -1) break;
      const before = idx > 0 ? lower[idx - 1] : '';
      const after = idx + host.length < lower.length ? lower[idx + host.length] : '';
      const beforeOk = !before || before === '.' || !/[a-z0-9-]/.test(before);
      const afterOk = !after || !/[a-z0-9-]/.test(after);
      if (beforeOk && afterOk) {
        const key = host + '@' + lineOf(variant, idx);
        if (!seen.has(key)) {
          seen.add(key);
          hits.push(file + ':' + lineOf(variant, idx) + ' [' + host + '] ' + variant.slice(idx, idx + host.length));
        }
      }
      from = idx + host.length;
    }
  }
  }
  return hits;
}

function findTrackerDomainMatches(file) {
  return findTrackerDomainMatchesInText(file, read(file));
}

// Tracker loader / pixel API calls and well-known script file names.
const TRACKER_CODE_PATTERNS = [
  ['gtag()', /\bgtag\s*\(/],
  ['Google Analytics ga()', /(^|[^a-z0-9_$.])ga\s*\(\s*['"](create|send|require)['"]/],
  ['dataLayer', /\bdataLayer\b/],
  ['Meta Pixel fbq()', /\bfbq\s*\(/],
  ['TikTok ttq', /\bttq\s*\.\s*(load|page|track)\s*\(/],
  ['LinkedIn lintrk()', /\blintrk\s*\(/],
  ['Bing UET uetq', /\buetq\b/],
  ['Hotjar hj()', /(^|[^a-z0-9_$.])hj\s*\(/],
  ['Microsoft Clarity', /\bclarity\s*\(\s*['"]/],
  ['Matomo _paq', /\b_paq\b/],
  ['Segment analytics.js calls', /\banalytics\s*\.\s*(track|page|identify|load)\s*\(/],
  ['Google Analytics script', /\bgoogle-analytics\.com\/analytics\.js\b|\/analytics\.js\b/i],
  ['GTM script', /\bgtm\.js\b/i],
  ['Facebook pixel', /\bfbevents\.js\b/i],
  ['Cloudflare beacon', /\bbeacon\.min\.js\b/i],
];

const BEACON_PATTERNS = [
  ['navigator.sendBeacon', /\bsendBeacon\s*\(/],
  ['tracking pixel <img> 1x1', /<img\b[^>]*\b(?:width|height)\s*=\s*['"]?1(?:px)?['"]?[^>]*\bsrc\s*=\s*['"]\s*(?:https?:)?\/\//i],
  ['tracking pixel <img> 1x1', /<img\b[^>]*\bsrc\s*=\s*['"]\s*(?:https?:)?\/\/[^'"]*['"][^>]*\b(?:width|height)\s*=\s*['"]?1(?:px)?['"]?/i],
  ['external pixel image', /<img\b[^>]*\bsrc\s*=\s*['"]\s*(?:https?:)?\/\/[^'"]*\/(?:pixel|track|tr|collect|beacon)(?:\.gif|\.png)?(?:[?'"]|$)/i],
];

// ---------------------------------------------------------------------------
// Package denylist (npm names, exact or scoped prefix).
// ---------------------------------------------------------------------------
const FORBIDDEN_PACKAGES = [
  /^(@google-analytics\/.*|google-analytics|react-ga4?|ga-gtag|gtag|universal-analytics)$/,
  /^(@next\/third-parties|@vercel\/analytics|@vercel\/speed-insights)$/,
  /^(@segment\/.*|analytics-node|analytics)$/,
  /^(mixpanel|mixpanel-browser|mixpanel-react-native)$/,
  /^(@amplitude\/.*|amplitude-js|amplitude)$/,
  /^(posthog-js|posthog-node|posthog-react-native)$/,
  /^(hotjar|@hotjar\/.*|react-hotjar)$/,
  /^(@microsoft\/clarity|react-microsoft-clarity|@microsoft\/react-native-clarity|react-native-clarity)$/,
  /^(@fullstory\/.*|fullstory|react-fullstory)$/,
  /^(heap|heap-api|react-native-heap|@heap\/.*)$/,
  /^(logrocket|logrocket-react-native|@logrocket\/.*)$/,
  /^(@pendo\/.*|pendo|react-native-pendo-sdk)$/,
  /^(newrelic|@newrelic\/.*)$/,
  /^(@datadog\/browser-.*|@datadog\/mobile-react-native|dd-trace)$/,
  /^(@sentry\/.*|sentry-expo)$/,
  /^(@bugsnag\/.*|bugsnag.*)$/,
  /^(react-facebook-pixel|react-native-fbsdk.*|react-native-fbads|facebook-nodejs-business-sdk)$/,
  /^(react-tiktok-pixel|tiktok-pixel|@tiktok\/.*)$/,
  /^(firebase|@react-native-firebase\/.*|expo-firebase-analytics|@firebase\/analytics)$/,
  /^(react-native-google-analytics.*|react-native-firebase)$/,
  /^(plausible-tracker|@plausible-analytics\/.*|react-plausible)$/,
  /^(matomo-tracker|@datapunt\/matomo-tracker-react|react-matomo)$/,
  /^(smartlook.*|react-native-smartlook.*)$/,
  /^(appsflyer.*|react-native-appsflyer|react-native-adjust|@adjustcom\/.*|react-native-branch|react-native-kochava.*)$/,
  /^(react-native-onesignal|onesignal.*|@braze\/.*|react-native-appboy-sdk|clevertap.*|@intercom\/.*|intercom.*)$/,
  /^(crazyegg|mouseflow|inspectlet)$/,
];

function forbiddenPackage(name) {
  return FORBIDDEN_PACKAGES.some((re) => re.test(name));
}

// ---------------------------------------------------------------------------
// Backend route denylist: data-broker / monetization / bulk user-data export.
// ---------------------------------------------------------------------------
const FORBIDDEN_ROUTE_PATTERNS = [
  ['data broker', /\/data[-_]?brokers?(\/|$)/i],
  ['broker export', /\/broker[-_]?(export|sync|feed|upload)/i],
  ['sell data', /\/sell[-_]?(data|users?|donors?|profiles?|pii|leads?)(\/|$)/i],
  ['data sale', /\/data[-_]?sale(\/|$)/i],
  ['monetize', /\/monetiz(e|ation)(\/|$|-|_)/i],
  ['ad targeting', /\/(ad|ads)[-_]?(targeting|audience|sync|pixel|export)(\/|$)/i],
  ['audience export', /\/audiences?[-_\/]?(export|sync|upload|share)/i],
  ['donor list export', /\/donor[-_]?lists?(\/|$)/i],
  ['user profile export', /\/user[-_]?profiles?\/(export|dump|download)/i],
  ['users export', /\/(users|accounts|donors|contacts|waitlist|applicants)\/(export|dump|download)(\/|$)/i],
  ['pii export', /\/pii[-_\/]?(export|dump|download|share)/i],
  ['lead export', /\/leads?[-_\/]?(export|sync|sale|sell|list)/i],
  ['marketing export', /\/marketing[-_\/]?(export|sync|list|audience)/i],
  ['cdp/dmp sync', /\/(cdp|dmp)[-_\/]?(sync|export|ingest|push|upload)/i],
  ['analytics ingest', /\/analytics\/(ingest|collect|track|events?)(\/|$)/i],
  ['telemetry', /\/telemetry(\/|$)/i],
  ['tracking pixel', /\/(track|pixel|beacon)(\/|$|\.)/i],
  ['collect endpoint', /\/(collect|events\/collect)(\/|$)/i],
];

// First-party routes that must stay allowed (checked so the denylist cannot drift into them).
const ALLOWED_ROUTES = [
  '/v1/enterprise/analytics-schema',
  '/v1/vendor/analytics',
  '/v1/enterprise/trail/export',
  '/v1/enterprise/trail/search',
  '/v1/receipts',
  '/v1/vendor/shipments',
  '/v1/shipping/carrier-events',
  '/v1/account/vault',
  '/v1/account/delete',
  '/v1/account/session/logout',
  '/v1/custody/release-kits/{condition}/backup',
];

/** Path-like string literals and regex route matchers in a backend source file. */
function routeLiterals(text) {
  const out = [];
  const rx = /(['"`])((?:(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?\/[A-Za-z0-9_\-./:{}*$]*)\1/g;
  let m;
  while ((m = rx.exec(text)) !== null) {
    out.push({ value: m[2].replace(/^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/, ''), index: m.index });
  }
  // Regex route matchers such as /^\/v1\/donor-list\/export$/
  const rxRe = /\/\^?((?:\\\/[A-Za-z0-9_\-.*+?()|[\]{}:$]+)+)/g;
  while ((m = rxRe.exec(text)) !== null) out.push({ value: m[1].replace(/\\\//g, '/'), index: m.index });
  return out;
}

function routeViolationsInText(file, text) {
  const variants = [text];
  const norm = deobfuscateForScan(text);
  if (norm !== text) variants.push(norm);
  const hits = [];
  const seen = new Set();
  for (const variant of variants) {
    for (const { value, index } of routeLiterals(variant)) {
      for (const [label, re] of FORBIDDEN_ROUTE_PATTERNS) {
        if (re.test(value)) {
          const key = label + '@' + value;
          if (!seen.has(key)) {
            seen.add(key);
            hits.push(file + ':' + lineOf(variant, index) + ' [' + label + '] ' + value);
          }
        }
      }
    }
  }
  return hits;
}

function routeViolations(file) {
  return routeViolationsInText(file, read(file));
}

// ---------------------------------------------------------------------------
// Surfaces
// ---------------------------------------------------------------------------
const HTML_FILES = walkAll('.', (name) => /\.html?$/i.test(name)).filter((f) => !f.startsWith('archive' + path.sep));
const FRONTEND_JS = [
  ...listFiles('assets'),
  // Browser bundles published from backend sources by scripts/publish-static-site.sh
  'backend/src/releaseKit.js',
  'backend/src/keyVault.js',
  'backend/src/vendor/verichar-pq.js',
].filter((f, i, a) => exists(f) && /\.(js|mjs|cjs)$/.test(f) && a.indexOf(f) === i);
const MOBILE_SRC = listFiles('mobile/src');
const MOBILE_CONFIG = ['mobile/app.config.ts', 'mobile/eas.json', 'mobile/index.ts'].filter(exists);
const DEPLOY_CONFIG = ['render.yaml', 'render-static.yaml', 'backend/src/securityHeaders.js', 'backend/scripts/update-page-security.js'].filter(exists);
const CLOUDFLARE = listFiles('cloudflare');
const SCRIPTS = [...listFiles('scripts'), ...listFiles('backend/scripts')];
const BACKEND_SRC = listFiles('backend/src').filter((f) => /\.(js|mjs|cjs)$/.test(f));

const TRACKING_SURFACES = [...new Set([...HTML_FILES, ...FRONTEND_JS, ...MOBILE_SRC, ...MOBILE_CONFIG, ...DEPLOY_CONFIG, ...CLOUDFLARE, ...SCRIPTS])];
const BEACON_SURFACES = [...new Set([...HTML_FILES, ...FRONTEND_JS, ...MOBILE_SRC])];

describe('no sale of data: code and CI guardrail', () => {
  it('scans the expected surfaces (pages, assets, mobile, deploy config, backend)', () => {
    assert.ok(HTML_FILES.length >= 10, 'found HTML pages: ' + HTML_FILES.join(', '));
    assert.ok(HTML_FILES.includes(path.join('web', 'privacy.html')), 'web/privacy.html scanned');
    for (const page of [
      path.join('verinow', 'verinow.html'),
      path.join('vericare', 'vericare.html'),
      path.join('veripro', 'veripro.html'),
    ]) {
      assert.ok(HTML_FILES.includes(page), page + ' scanned');
    }
    assert.ok(!HTML_FILES.some((f) => f.startsWith('archive' + path.sep)), 'archive/ stays out of the HTML scan');
    assert.ok(FRONTEND_JS.includes(path.join('assets', 'verichar-account.js')), 'assets JS scanned');
    assert.ok(MOBILE_SRC.length > 0, 'mobile/src scanned');
    assert.ok(exists('render.yaml') && exists('render-static.yaml'), 'render configs present');
    assert.ok(CLOUDFLARE.length > 0, 'cloudflare/ scanned');
    assert.ok(BACKEND_SRC.length > 50, 'backend/src scanned');
  });

  for (const manifest of ['backend/package.json', 'mobile/package.json']) {
    it(manifest + ' declares no advertising, analytics, session-replay, or tracking packages', () => {
      const pkg = JSON.parse(read(manifest));
      const names = [];
      for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
        names.push(...Object.keys(pkg[field] || {}));
      }
      const bad = names.filter(forbiddenPackage);
      assert.deepEqual(bad, [], manifest + ' forbidden packages: ' + bad.join(', '));
    });
  }

  for (const lock of ['backend/package-lock.json', 'mobile/package-lock.json']) {
    it(lock + ' installs no advertising, analytics, session-replay, or tracking packages (transitive included)', () => {
      if (!exists(lock)) return;
      const parsed = JSON.parse(read(lock));
      const names = Object.keys(parsed.packages || {})
        .filter((k) => k.includes('node_modules/'))
        .map((k) => k.slice(k.lastIndexOf('node_modules/') + 'node_modules/'.length));
      const bad = [...new Set(names.filter(forbiddenPackage))];
      assert.deepEqual(bad, [], lock + ' forbidden packages: ' + bad.join(', '));
    });
  }

  it('mobile app config registers no analytics or tracking plugin', () => {
    const hits = MOBILE_CONFIG.flatMap((f) => findMatches(f, [
      ['analytics plugin', /['"](expo-firebase-analytics|@react-native-firebase\/[a-z-]+|@sentry\/react-native|sentry-expo|posthog-react-native|@datadog\/mobile-react-native|react-native-appsflyer|react-native-fbsdk[^'"]*)['"]/],
      ['google services file', /googleServicesFile/],
    ]));
    assert.deepEqual(hits, [], hits.join('\n'));
  });

  it('no third-party ad, analytics, session-replay, or tracking domains on any scanned surface', () => {
    const hits = TRACKING_SURFACES.flatMap(findTrackerDomainMatches);
    assert.deepEqual(hits, [], 'tracker domains found:\n' + hits.join('\n'));
  });

  it('no tracker loader calls, tag-manager snippets, or pixel scripts on any scanned surface', () => {
    const hits = TRACKING_SURFACES.flatMap((f) => findMatches(f, TRACKER_CODE_PATTERNS));
    assert.deepEqual(hits, [], 'tracker code found:\n' + hits.join('\n'));
  });

  it('no navigator.sendBeacon or ad-tracking pixel beacons in frontend HTML, JS, or mobile source', () => {
    const hits = BEACON_SURFACES.flatMap((f) => findMatches(f, BEACON_PATTERNS));
    assert.deepEqual(hits, [], 'beacons found:\n' + hits.join('\n'));
  });

  it('no data-broker, monetization, or bulk user-data export routes in backend/src', () => {
    const hits = BACKEND_SRC.flatMap(routeViolations);
    assert.deepEqual(hits, [], 'forbidden routes found:\n' + hits.join('\n'));
  });

  it('first-party reporting, audit-export, receipt, and shipment routes stay allowed', () => {
    for (const route of ALLOWED_ROUTES) {
      const flagged = FORBIDDEN_ROUTE_PATTERNS.filter(([, re]) => re.test(route)).map(([label]) => label);
      assert.deepEqual(flagged, [], route + ' wrongly flagged: ' + flagged.join(', '));
    }
    // The legitimate routes really exist, so this allowlist tracks the real API.
    const api = BACKEND_SRC.map(read).join('\n');
    for (const route of ['/v1/enterprise/analytics-schema', '/v1/vendor/analytics', '/v1/enterprise/trail/export']) {
      assert.ok(api.includes("'" + route + "'"), route + ' exists in backend/src');
    }
  });

  it('the denylists catch known trackers and monetization routes (detector self-check)', () => {
    const domainHit = (s) => findTrackerDomainMatchesInText('<inline>', s).length > 0;
    for (const s of [
      '<script src="https://www.googletagmanager.com/gtm.js?id=GTM-X"></script>',
      'https://www.google-analytics.com/analytics.js',
      '//static.cloudflareinsights.com/beacon.min.js',
      'https://connect.facebook.net/en_US/fbevents.js',
      'https://cdn.segment.com/analytics.js/v1/x/analytics.min.js',
      'https://static.hotjar.com/c/hotjar-1.js',
      'https://snap.licdn.com/li.lms-analytics/insight.min.js',
    ]) assert.ok(domainHit(s), 'should flag ' + s);
    for (const s of [
      'https://fonts.googleapis.com/css2?family=Instrument+Sans',
      'https://fonts.gstatic.com',
      'https://challenges.cloudflare.com/turnstile/v0/api.js',
      'https://www.youtube-nocookie.com/embed/x',
      'https://www.google.com/maps/search/?api=1&query=x',
      'https://fcm.googleapis.com/v1/projects/p/messages:send',
      'https://oauth2.googleapis.com/token',
      'https://xumm.app/sign/x',
      'cheaply', 'Facebook', 'TikTok',
    ]) assert.ok(!domainHit(s), 'should not flag ' + s);

    const routeHit = (r) => FORBIDDEN_ROUTE_PATTERNS.some(([, re]) => re.test(r));
    for (const r of [
      '/v1/data-broker/export', '/broker-export', '/sell-data', '/v1/monetize', '/ad-targeting',
      '/audience-export', '/donor-list/export', '/user-profiles/export', '/pii-export', '/lead-export',
      '/marketing-export', '/cdp-sync', '/dmp-sync', '/analytics/ingest', '/telemetry/track', '/v1/users/export',
    ]) assert.ok(routeHit(r), 'should flag route ' + r);
    for (const r of ALLOWED_ROUTES) assert.ok(!routeHit(r), 'should not flag route ' + r);

    // Evasion checks: string concatenation, array join, String.fromCharCode, \u escapes, percent-encoding, and concatenated routes
    for (const evasive of [
      "const u = 'https://www.' + 'google-' + 'analytics.com/analytics.js';",
      "const u = ['double', 'click', '.net'].join('');",
      "const u = String.fromCharCode(100,111,117,98,108,101,99,108,105,99,107,46,110,101,116);",
      "const u = 'https://www.google-\\u0061nalytics.com/g.js';",
      "const u = 'https://www.double%63lick.net/ad.js';",
    ]) assert.ok(domainHit(evasive), 'should catch evasive host: ' + evasive);

    for (const evasiveRoute of [
      "const r = '/v1/sell' + '-data';",
      "const r = '/v1/data-' + 'broker/export';",
      "const r = '/v1/donor\\u002dlist';",
      "const r = '/v1/pii%2dexport';",
    ]) assert.ok(routeViolationsInText('<inline>', evasiveRoute).length > 0, 'should catch evasive route: ' + evasiveRoute);

    assert.ok(SCRIPTS.length > 0, 'scripts/ directory scanned');
        assert.ok(forbiddenPackage('posthog-js') && forbiddenPackage('@segment/analytics-next') && forbiddenPackage('mixpanel-browser'));
    assert.ok(!forbiddenPackage('xrpl') && !forbiddenPackage('expo') && !forbiddenPackage('pg') && !forbiddenPackage('@noble/post-quantum'));
  });
});
