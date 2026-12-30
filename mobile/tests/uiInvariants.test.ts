/**
 * Brianne's rules, enforced: the app never looks crypto-y (no "wallet", "custody" or "pool" in anything a user can
 * read), it uses the live web tokens and brand mark, every control is >= 44 pt, and no donor / clinician / care /
 * Mainnet / seed-entry / release-signing surface exists in the UI.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { entryTheme, theme, web } from '../src/ui/theme.ts';

const root = fileURLToPath(new URL('..', import.meta.url).href);
const walk = (d: string): string[] => readdirSync(d).flatMap((f) => { const p = join(d, f); return statSync(p).isDirectory() ? walk(p) : [p]; });
const uiFiles = walk(join(root, 'src')).filter((f) => /\.(tsx)$/.test(f) || /ui\/copy\.ts$|security\/evidence\.ts$|auth\/xamanSession\.ts$|boot\/bootGate\.ts$/.test(f));
/** User-visible text: JSX text nodes and string literals, with comments removed. */
function visible(src: string): string[] {
  const noComments = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
  const lits = [...noComments.matchAll(/'([^'\\\n]*(?:\\.[^'\\\n]*)*)'|"([^"\\\n]*)"|`([^`]*)`/g)].map((m) => m[1] ?? m[2] ?? m[3] ?? '');
  const jsx = [...noComments.matchAll(/>([^<>{}]+)</g)].map((m) => m[1]!);
  return [...lits, ...jsx];
}

test('copy: no "wallet", "custody", "pool" (or other crypto jargon) in any user-visible string', () => {
  const banned = /\b(wallets?|custody|custodial|pools?|seed|mnemonic|private key|blockchain|crypto(currency)?|ledger|escrow|XRPL|XRP|drops|token)\b/i;
  const allow = /^(\.\.?\/|@|expo|react|\.\/)/; // import specifiers
  const hits: string[] = [];
  // Brianne approved this exact payout option label on December 29, 2026.
  // Only this whole string, only on the vendor profile screen, is exempt.
  const approvedPayoutLabel = 'Keep digital cash (XRP)';
  // GET /v1/vendor/analytics returns released payouts only in XRP (backend/src/vendorAnalytics.js).
  // The vendor overview shows that exact released total, as web/vendor.html does; no dollar amount is inferred.
  // Only this whole template, only on the vendor orders screen, is exempt.
  const releasedPayoutTotal = '${paid.totalXrp} XRP';
  for (const f of uiFiles) for (const s of visible(readFileSync(f, 'utf8'))) if (!(f === join(root, 'src', 'screens', 'vendor', 'VendorProfile.tsx') && s === approvedPayoutLabel) && !(f === join(root, 'src', 'screens', 'vendor', 'VendorOrders.tsx') && s === releasedPayoutTotal) && !allow.test(s) && banned.test(s) && !/[A-Za-z]+\.[A-Za-z]+\(|^[a-z_]+$/.test(s)) hits.push(f.replace(root, '') + ': ' + s.trim().slice(0, 80));
  assert.deepEqual(hits, []);
});

test('theme: colors are exactly the live web tokens (charity.html :root)', () => {
  const html = readFileSync(join(root, '..', 'web', 'charity.html'), 'utf8');
  const rootCss = /:root\{([^}]*)\}/.exec(html)![1]!;
  for (const [k, v] of Object.entries(web)) {
    const m = new RegExp('--' + k + ':([^;]+);').exec(rootCss);
    assert.ok(m, 'token --' + k + ' exists on the web');
    assert.equal(m![1]!.trim(), v, '--' + k);
  }
  // charity.html / vendor.html load Instrument Sans only since 488557c (Polish/landing fortune500, #45)
  assert.match(html, /family=Instrument\+Sans/);
  assert.doesNotMatch(html, /family=Newsreader/);
  assert.equal(theme.font.heading, 'InstrumentSans_500Medium'); assert.equal(theme.font.body, 'InstrumentSans_400Regular');
});

import { LOGO_MARK_BASE64 } from '../src/assets/logoMark.ts';

test('brand: the app logo is the web logo-mark.png, byte for byte', () => {
  const webHash = createHash('sha256').update(readFileSync(join(root, '..', 'assets', 'logo-mark.png'))).digest('hex');
  const appHash = createHash('sha256').update(Buffer.from(LOGO_MARK_BASE64, 'base64')).digest('hex');
  assert.equal(appHash, webHash);
});

test('touch targets >= 44 pt and the Testnet badge is on every workspace header', () => {
  assert.ok(theme.minTarget >= 44); assert.ok(theme.slide.knob >= 44);
  const kit = readFileSync(join(root, 'src', 'ui', 'kit.tsx'), 'utf8');
  assert.match(kit, /btn: \{ minHeight: theme\.minTarget, minWidth: theme\.minTarget/);
  assert.match(kit, /check: \{[^}]*minHeight: theme\.minTarget/);
  assert.match(kit, /field: \{ minHeight: theme\.minTarget/);
  assert.match(kit, /<TestnetBanner \/>/);
  const banner = readFileSync(join(root, 'src', 'ui', 'TestnetBanner.tsx'), 'utf8');
  assert.match(banner, /Testnet only/); assert.ok(!/onPress|onClose|setVisible/.test(banner), 'never dismissible');
});

test('scope: no donor / clinician / care / Mainnet / seed entry / payout-signing surface in the app', () => {
  const src = walk(join(root, 'src')).filter((f) => /\.(ts|tsx)$/.test(f) && !f.includes('/crypto/shared/') && !f.endsWith('runtimeConfig.ts')).map((f) => readFileSync(f, 'utf8')).join('\n');
  assert.ok(!/EscrowFinish\b(?![^\n]*(stays|never|No |no ))/.test(src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '')), 'no EscrowFinish code path');
  for (const re of [/\/v1\/care\//, /\/v1\/clinician/, /mainnet\.|s1\.ripple\.com|xrplcluster/i, /familySeed|fromSeed|Wallet\.from/, /launchImageLibraryAsync|saveToLibraryAsync|MediaLibrary/]) assert.ok(!re.test(src), String(re));
});

test('sign-in branding uses the homepage palette', () => {
  const html = readFileSync(join(root, '..', 'web', 'index.html'), 'utf8');
  const pairs = { bg: 'navy', bg2: 'navy2', ink: 'ink', soft: 'soft', muted: 'muted', green: 'green', accent: 'vc-green', accentDark: 'vc-green2', blue: 'vc-blue' } as const;
  const rootCss = html.split(':root{')[1]!.split('}')[0]!;
  for (const [key, token] of Object.entries(pairs)) {
    const m = new RegExp('--' + token + ':([^;]+);').exec(rootCss);
    assert.ok(m, 'homepage token --' + token);
    assert.equal(entryTheme[key as keyof typeof pairs], m[1]!.trim());
  }
});

test('copy: the released payout unit is used once, only by the vendor overview payout total', () => {
  const src = readFileSync(join(root, 'src', 'screens', 'vendor', 'VendorOrders.tsx'), 'utf8');
  assert.equal(visible(src).filter((v) => v === '${paid.totalXrp} XRP').length, 1);
  assert.match(src, /function payoutReleasedTotal\(analytics: VendorAnalytics\)/);
});

test('entry logo stays fully visible: centered scroll content cannot start above the scroll origin', () => {
  const kit = readFileSync(join(root, 'src', 'ui', 'kit.tsx'), 'utf8');
  // The entry ScrollView must not center its content container. Centering a container that is
  // shorter than its children shifts the logo above the scroll origin, where it is clipped and
  // cannot be scrolled back into view. Centering belongs on the inner content, which grows.
  assert.match(kit, /contentContainerStyle=\{\[e\.scroll, e\.scrollStart\]\}/);
  assert.match(kit, /scrollStart: \{ justifyContent: 'flex-start' \}/);
  assert.match(kit, /<View style=\{\[e\.content, e\.contentCenter\]\}>/);
  assert.match(kit, /contentCenter: \{ flexGrow: 1, justifyContent: 'center' \}/);
  // The hero logo keeps the 240 x 209 proportions and cannot be shrunk by the compact row.
  assert.match(kit, /logo: \{ width: 56, height: 56 \* 209 \/ 240, maxWidth: '100%', flexShrink: 0, margin: 2 \}/);
  assert.match(kit, /logoCompact: \{ width: 44, height: 44 \* 209 \/ 240, maxWidth: '100%', flexShrink: 0, margin: 2 \}/);
  assert.match(kit, /logoImage: \{ width: 56, height: 56 \* 209 \/ 240 \}/);
  assert.match(kit, /logoImageCompact: \{ width: 44, height: 44 \* 209 \/ 240 \}/);
  assert.match(kit, /resizeMode="contain"/);
  assert.match(kit, /brandCompact: \{ flexDirection: 'row', alignItems: 'center'/);
});
