import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

function mount(needs: Any[]) {
  const slots: Any[] = [];
  const effects: Array<() => void> = [];
  let index = 0;
  const React = {
    Fragment: 'Fragment',
    createElement(type: Any, props: Any, ...children: Any[]) { return { type, props: { ...(props || {}), children } }; },
    useState(init: Any) {
      const k = index++;
      if (!(k in slots)) slots[k] = typeof init === 'function' ? init() : init;
      return [slots[k], (v: Any) => { slots[k] = typeof v === 'function' ? v(slots[k]) : v; }];
    },
    useCallback(fn: Any) { index++; return fn; },
    useEffect(fn: () => void) {
      const k = index++;
      if (!(k in slots)) { slots[k] = true; effects.push(fn); }
    },
  };
  const calls: Any[] = [];
  const api: Any = {
    getSession: async () => ({ account: { role: 'donor', address: 'rDonor' }, passkeyRegistered: true }),
    donorNeeds: async () => ({ network: 'testnet', giving: { available: true, postQuantumRequired: true }, needs }),
    donorGifts: async () => ({ gifts: [] }),
    startDonorGift: async (id: string, body: Any) => {
      calls.push({ action: 'start', id, body });
      const n = needs.find((x) => x.id === id);
      return {
        gift: { id: 'gift-1' }, requestSecret: 'secret',
        unsignedTx: { TransactionType: 'EscrowCreate', Condition: body.condition, Destination: n.vendor.address,
          DestinationTag: n.destinationTag, Amount: n.totalDrops, Account: 'rDonor' },
      };
    },
  };
  const kit = {
    createVerifiedReleaseKit: async (input: Any) => {
      calls.push({ action: 'kit', input });
      return { condition: 'condition', sealedEnvelope: {}, oracleShares: [] };
    },
  };
  const component = (name: string) => { const f = () => null; Object.defineProperty(f, 'name', { value: name }); return f; };
  const ui = new Proxy({}, { get: (target: Any, name: string) => {
    if (name === '__esModule') return false;
    if (!(name in target)) target[name] = component(name);
    return target[name];
  } });
  const mocks: Record<string, Any> = {
    react: { ...React, default: React },
    'react-native': { StyleSheet: { create: (s: Any) => s }, Text: 'Text', View: 'View', Share: {} },
    '../../api/client.ts': { ApiError: class ApiError extends Error { code: string; constructor(_s: number, code: string) { super(code); this.code = code; } } },
    '../../flows/signer.tsx': {
      recoveredLink() {}, useXamanRecovered() {},
      useSigner: () => ({ sign: async () => { calls.push({ action: 'sign' }); return { state: 'done' }; } }),
    },
    '../../ui/copy.ts': { codeOf: (e: Any) => e?.code, say: (e: Any) => String(e) },
    '../../ui/Amount.tsx': ui,
    '../../ui/kit.tsx': ui,
    '../../ui/money.ts': { toggleReveal: () => null },
    '../../ui/theme.ts': { theme: { font: {} } },
    '../../shared/recordsCsv.ts': {},
    '../../crypto/shared/releaseKit.js': { __esModule: true, default: kit, ...kit },
  };
  const module = { exports: {} as Any };
  const source = readFileSync(new URL('../src/screens/donor/DonorHome.tsx', import.meta.url).pathname, 'utf8');
  const code = ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React, esModuleInterop: true },
  }).outputText;
  vm.runInNewContext(code, {
    module, exports: module.exports, React, console, Date, Error, Promise, Set, Map,
    require(name: string) {
      if (name in mocks) return mocks[name];
      throw new Error('Unexpected import: ' + name);
    },
  });
  let tree: Any;
  const render = () => {
    index = 0;
    tree = module.exports.DonorHome({ api, view: 'needs', onMenu() {} });
    while (effects.length) effects.shift()!();
  };
  const settle = async () => { await new Promise((r) => setTimeout(r, 15)); render(); };
  const all = (node: Any = tree, out: Any[] = []): Any[] => {
    if (node == null || typeof node !== 'object') return out;
    if (Array.isArray(node)) { for (const n of node) all(n, out); return out; }
    if (node.props) { out.push(node); all(node.props.children, out); }
    return out;
  };
  const text = (node: Any = tree): string => {
    if (node == null || typeof node === 'boolean') return '';
    if (typeof node === 'string' || typeof node === 'number') return String(node);
    if (Array.isArray(node)) return node.map((n) => text(n)).join('');
    if (node.props) return (node.props.children ? text(node.props.children) : '') + (typeof node.props.text === 'string' ? node.props.text : '') + '\n';
    return '';
  };
  return {
    calls, text,
    async start() { render(); await settle(); await settle(); },
    async press(label: string) {
      const b = all().find((n) => typeof n.type === 'function' && n.type.name === 'Button' && n.props.label === label);
      assert.ok(b, 'Missing button ' + label);
      assert.equal(Boolean(b.props.disabled), false);
      b.props.onPress();
      await settle();
    },
  };
}

test('DonorHome renders a masked charity and gives after a professional claims the need', async () => {
  const charity = { name: 'Protected charity (details after accept)', walletAddress: 'rCharity' };
  const base = {
    id: 'need-1', item: 'Water', quantity: 1, totalXrp: '2', totalDrops: '2000000', amountUsd: '5',
    destinationTag: 7, listingExpiresAt: new Date(Date.now() + 86400000).toISOString(), cancelAfterDays: 30,
    funded: false, charity, vendor: null, claimed: false, givingPausedReason: 'awaiting_pro_claim',
    releaseKeys: { vendor: null, charity: null },
  };
  const waiting = mount([base]);
  await waiting.start();
  assert.ok(waiting.text().includes('For Protected charity (details after accept)'), waiting.text());

  const claimed = {
    ...base, vendor: { name: 'First Pro', address: 'rPro' }, claimed: true, givingPausedReason: null,
    releaseKeys: { vendor: { signerAddress: 'rPro' }, charity: { signerAddress: 'rCharity' } },
  };
  const s = mount([claimed]);
  await s.start();
  assert.ok(s.text().includes('For Protected charity (details after accept)'), s.text());
  await s.press('Give this');
  await s.press('Sign gift in Xaman');
  assert.deepEqual(s.calls.map((c) => c.action), ['kit', 'start', 'sign'], s.text());
  assert.ok(s.text().includes('Your gift is locked.'), s.text());
});
