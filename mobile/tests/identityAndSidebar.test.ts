import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  clearRememberedProfile,
  loadRememberedProfile,
  profileFromSecurity,
  resolveAccountRole,
  saveRememberedProfile,
  workspaceRouteFor,
  type ProfileStorage,
} from '../src/state/identity.ts';
import { assertStorable, type AllowedStorageKey } from '../src/security/seedGuard.ts';
import type { SecurityStatus } from '../src/api/client.ts';

const root = fileURLToPath(new URL('..', import.meta.url).href);
const src = (p: string) => readFileSync(root + 'src/' + p, 'utf8');

function memoryStore(): ProfileStorage & { map: Map<string, string> } {
  const map = new Map<string, string>();
  return {
    map,
    load: async (k: AllowedStorageKey) => map.get(k) ?? null,
    save: async (k: AllowedStorageKey, v: string) => { assertStorable(k, v); map.set(k, v); },
    del: async (k: AllowedStorageKey) => { map.delete(k); },
  };
}

test('identity: persists and restores remembered profile and falls back to legacy vc.role', async () => {
  const store = memoryStore();
  assert.equal(await loadRememberedProfile(store), null);

  await store.save('vc.role', 'vendor');
  assert.deepEqual(await loadRememberedProfile(store), {
    role: 'vendor',
    contact: null,
    accountId: null,
    signingAddress: null,
  });

  await saveRememberedProfile({
    role: 'charity',
    contact: 'b***@verichar.net',
    accountId: 'acct_1234567890abcdef',
    signingAddress: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
  }, store);

  assert.deepEqual(await loadRememberedProfile(store), {
    role: 'charity',
    contact: 'b***@verichar.net',
    accountId: 'acct_1234567890abcdef',
    signingAddress: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
  });
  assert.equal(store.map.get('vc.role'), 'charity');

  await clearRememberedProfile(store);
  assert.equal(await loadRememberedProfile(store), null);
});

test('identity: derives authoritative role, contact, and Xaman signing address from backend SecurityStatus', () => {
  const sec: SecurityStatus = {
    account: {
      id: 'acct_99',
      role: 'vendor',
      address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
      walletLinked: true,
      signInContact: { method: 'email', sentTo: 'v***@verichar.net' },
    },
    passcode: { set: true, lockedUntil: null },
    secondFactor: { enabled: true },
  };
  assert.equal(resolveAccountRole(sec, 'charity'), 'vendor');
  assert.equal(resolveAccountRole({ ...sec, account: { ...sec.account, role: 'donor' } }, 'charity'), 'donor');
  assert.equal(resolveAccountRole({ ...sec, account: { ...sec.account, role: 'clinician' } }, 'charity'), 'charity');
  assert.deepEqual(profileFromSecurity(sec, null, 'charity'), {
    role: 'vendor',
    contact: 'v***@verichar.net',
    accountId: 'acct_99',
    signingAddress: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
  });
});

test('identity: workspaceRouteFor skips extra steps when session is already ready', () => {
  assert.equal(workspaceRouteFor('vendor'), 'vendor-orders');
  assert.equal(workspaceRouteFor('charity'), 'charity-queue');
});

test('layout & sidebar invariants: SafeAreaProvider/SafeAreaView from safe-area-context, sign-in first, 3 sidebar sections, anti-clipping headers', () => {
  const app = src('App.tsx');
  assert.match(app, /from 'react-native-safe-area-context'/);
  assert.doesNotMatch(app, /import {[^}]*SafeAreaView[^}]*} from 'react-native'/);
  assert.match(app, /<SafeAreaProvider>/);
  assert.ok(app.includes("useState<Route>({ at: 'signin' })"));
  assert.match(app, /<Sidebar/);

  const vp = src('veripro/VeriProApp.tsx');
  assert.match(vp, /from 'react-native-safe-area-context'/);
  assert.match(vp, /<StatusBar style="light" \/>/);

  const sidebar = src('ui/Sidebar.tsx');
  assert.match(sidebar, />Account</);
  assert.match(sidebar, />Type of account</);
  assert.match(sidebar, />Signing</);
  assert.match(sidebar, /useSafeAreaInsets/);

  const kit = src('ui/kit.tsx');
  assert.match(kit, /includeFontPadding: false/);
  assert.ok(kit.includes('numberOfLines={1}'));
  assert.match(kit, /minWidth: 0/);

  const banner = src('ui/TestnetBanner.tsx');
  assert.match(banner, /flexShrink: 0/);
  assert.ok(banner.includes('numberOfLines={1}'));
});
