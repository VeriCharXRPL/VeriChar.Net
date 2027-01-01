import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';
import * as needsState from '../src/state/charityNeeds.ts';
import * as copy from '../src/ui/copy.ts';
import * as veriproModel from '../src/veripro/model.ts';
import type { CharityNeed } from '../src/state/charityNeeds.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

function mount(initial: CharityNeed[] = [], actualCopy = false) {
  const slots: Any[] = [];
  const effects: Array<() => void> = [];
  let index = 0;
  const React = {
    Fragment: 'Fragment',
    createElement(type: Any, props: Any, ...children: Any[]) {
      return { type, props: { ...(props || {}), children } };
    },
    useState(init: Any) {
      const k = index++;
      if (!(k in slots)) slots[k] = typeof init === 'function' ? init() : init;
      return [slots[k], (v: Any) => { slots[k] = typeof v === 'function' ? v(slots[k]) : v; }];
    },
    useRef(init: Any) {
      const k = index++;
      if (!(k in slots)) slots[k] = { current: init };
      return slots[k];
    },
    useEffect(fn: () => void) {
      const k = index++;
      if (!(k in slots)) { slots[k] = true; effects.push(fn); }
    },
    useCallback(fn: Any) { index++; return fn; },
  };
  let needs = initial;
  const calls: Array<{ action: string; id?: string; body?: Any }> = [];
  const scrollCalls: Array<{ y: number; animated?: boolean }> = [];
  const focusedLabels: string[] = [];
  const control: {
  releaseError: boolean; reserved: boolean; failure?: { code?: string; remove?: boolean; listFails?: boolean; released?: boolean; success?: boolean };
  listFails?: boolean; lists: number; claimDuringEdit?: boolean;
} = { releaseError: false, reserved: false, lists: 0 };
  const api = {
    listCharityNeeds: async () => {
      control.lists += 1;
      if (control.listFails) throw Object.assign(new Error('list_unavailable_code'), { code: 'list_unavailable_code' });
      return { needs };
    },
    getCharityProfile: async () => ({ charity: { organizationName: 'River Relief', canPublish: true } }),
    getCharityPortalConfig: async () => ({ shippingTiers: [] }),
    createCharityNeed: async (body: Any, draft: boolean) => {
      calls.push({ action: 'create', body });
      const need = { ...body, id: 'need-1', status: draft ? 'draft' : 'open', vendor: null, totalXrp: '10' } as CharityNeed;
      needs = [need];
      return { need };
    },
    updateCharityNeed: async (id: string, body: Any) => {
      calls.push({ action: 'update', id, body });
      if (control.claimDuringEdit) {
        needs = needs.map((n) => n.id === id ? { ...n, claimed: true, claimedByPro: true, vendor: { name: 'Claiming Pro', address: 'rAddress' } } : n);
        throw Object.assign(new Error('need_claimed_fields_locked'), { code: 'need_claimed_fields_locked', status: 409 });
      }
      needs = needs.map((n) => n.id === id ? { ...n, ...body } : n);
      return { need: needs.find((n) => n.id === id) };
    },
    releaseCharityClaim: async (id: string) => {
      calls.push({ action: 'release', id });
      if (control.failure) {
        const f = control.failure;
        if (f.remove) needs = needs.filter((n) => n.id !== id);
        if (f.released || f.success) {
          needs = needs.map((n) => n.id === id ? { ...n, vendor: null, claimed: false, claimedByPro: false } : n);
        }
        control.listFails = Boolean(f.listFails);
        if (f.success) return { need: needs.find((n) => n.id === id) };
        if (f.code === undefined) throw new Error('unexpected_internal_error');
        throw Object.assign(new Error(f.code), { code: f.code });
      }
      if (control.reserved) {
        needs = needs.map((n) => n.id === id ? { ...n, funded: true } : n);
        throw Object.assign(new Error('need_reserved'), { code: 'need_reserved' });
      }
      if (control.releaseError) throw Object.assign(new Error('reserved'), { code: 'need_not_open' });
      needs = needs.map((n) => n.id === id ? { ...n, vendor: null, claimed: false, claimedByPro: false } : n);
      return { need: needs.find((n) => n.id === id) };
    },
  };
  const stubs: Record<string, Any> = {};
  for (const name of ['AmountReveal', 'AmountText', 'Body', 'Button', 'Field', 'Note', 'Row', 'Title', 'Workspace']) {
    const stub: Any = function Component() { return null; };
    stub.displayName = name;
    stubs[name] = stub;
  }
  const mocks: Record<string, Any> = {
    react: { ...React, default: React },
    'react-native': { StyleSheet: { create: (s: Any) => s }, Text: 'Text', View: 'View' },
    '../../ui/Amount.tsx': stubs,
    '../../ui/kit.tsx': { ...stubs, FOOTER_LINE: '' },
    '../../ui/copy.ts': actualCopy ? copy : { codeOf: (e: Any) => e?.code, say: (e: Any) => String(e?.message || e) },
    '../../ui/money.ts': { toggleReveal: () => null },
    '../../ui/theme.ts': { theme: { font: {} } },
    '../../state/charityNeeds.ts': needsState,
    '../../veripro/model.ts': veriproModel,
  };
  const module = { exports: {} as Any };
  const source = readFileSync(new URL('../src/screens/charity/CharityNeeds.tsx', import.meta.url).pathname, 'utf8');
  const code = ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React },
  }).outputText;
  vm.runInNewContext(code, {
    module, exports: module.exports, React, console, Date, Error, Promise,
    require(name: string) {
      if (name in mocks) return mocks[name];
      throw new Error('Unexpected import: ' + name);
    },
  });

  let tree: Any;
  const attachRefs = (node: Any) => {
    if (node == null || typeof node !== 'object') return;
    if (Array.isArray(node)) { for (const n of node) attachRefs(n); return; }
    if (node.props) {
      if (node.type === stubs.Workspace && node.props.scrollRef && !node.props.scrollRef.current) {
        node.props.scrollRef.current = { scrollTo: (o: { y: number; animated?: boolean }) => { scrollCalls.push(o); } };
      }
      if (node.type === stubs.Field && node.props.inputRef && !node.props.inputRef.current) {
        const lbl = node.props.label;
        node.props.inputRef.current = { focus: () => { focusedLabels.push(lbl); } };
      }
      attachRefs(node.props.children);
    }
  };
  const render = () => {
    index = 0;
    tree = module.exports.CharityNeeds({ api, onMenu() {} });
    attachRefs(tree);
    while (effects.length) effects.shift()!();
  };
  const settle = async () => {
    await new Promise((r) => setTimeout(r, 10));
    render();
  };
  const all = (node: Any = tree, out: Any[] = []): Any[] => {
    if (node == null || typeof node !== 'object') return out;
    if (Array.isArray(node)) { for (const n of node) all(n, out); return out; }
    if (node.props) {
      out.push(node);
      all(node.props.children, out);
    }
    return out;
  };
  const named = (name: string) => all().filter((n) => n.type === stubs[name]);
  const text = (node: Any = tree): string => {
    if (node == null || typeof node === 'boolean') return '';
    if (typeof node === 'string' || typeof node === 'number') return String(node);
    if (Array.isArray(node)) return node.map((n) => text(n)).join('');
    return node.props ? text(node.props.children) + '\n' : '';
  };
  const button = (label: string) => named('Button').find((b) => b.props.label === label);
  const press = async (label: string) => {
    const b = button(label);
    assert.ok(b, 'Missing button: ' + label + '; have ' + named('Button').map((x) => x.props.label).join(', '));
    assert.equal(Boolean(b.props.disabled), false);
    b.props.onPress();
    await settle();
  };
  const fill = async (label: string, value: string) => {
    const f = named('Field').find((x) => x.props.label === label);
    assert.ok(f, 'Missing field: ' + label);
    f.props.onChangeText(value);
    await settle();
  };
  return {
    calls, control, named, all, text, button, press, fill, scrollCalls, focusedLabels,
    async start() { render(); await settle(); },
  };
}

test('CharityNeeds renders a form that submits without a vendor and shows Awaiting verified pro', async () => {
  const s = mount();
  await s.start();
  await s.press('Post a need');
  assert.equal(s.named('Field').some((f) => /vendor/i.test(f.props.label)), false);
  await s.fill('Item', 'Winter coats');
  await s.fill('Quantity', '2');
  await s.fill('Total invoice amount (USD)', '100');
  assert.equal(s.named('Field').some((f) => /settlement|xrp/i.test(f.props.label)), false);
  await s.fill('Description', 'Warm coats for families.');
  await s.press('Publish need');

  assert.equal(s.calls.length, 1, s.text());
  const body = s.calls[0]!.body;
  assert.equal(body.item, 'Winter coats');
  assert.equal(body.amountUsd, '100.00');
  assert.equal(Object.hasOwn(body, 'unitPriceXrp'), false);
  assert.equal(Object.hasOwn(body, 'vendorName'), false);
  assert.equal(Object.hasOwn(body, 'vendorAddress'), false);
  assert.ok(s.text().includes('Awaiting verified pro'), s.text());

  await s.press('Edit');
  assert.equal(s.named('Field').some((f) => /vendor/i.test(f.props.label)), false);
  await s.fill('Description', 'Updated winter coats.');
  await s.press('Save changes');
  assert.equal(s.calls[1]!.action, 'update');
  assert.equal(Object.hasOwn(s.calls[1]!.body, 'vendorName'), false);
  assert.equal(Object.hasOwn(s.calls[1]!.body, 'vendorAddress'), false);
});

test('CharityNeeds renders release control only for professional claims and restores the open need', async () => {
  const claimed: CharityNeed = {
    id: 'claimed-1', status: 'open', item: 'Water', quantity: 1, unitPriceXrp: '2', totalXrp: '2',
    amountUsd: '5', currency: 'XRP', vendor: { name: 'Claiming Pro', address: 'rAddress' },
    claimed: true, claimedByPro: true, description: 'Drinking water.',
    listingExpiresAt: new Date(Date.now() + 86400000).toISOString(), cancelAfterDays: 30,
  };
  const legacy: CharityNeed = {
    ...claimed, id: 'legacy-1', item: 'Blankets', vendor: { name: 'Named vendor', address: 'rOther' }, claimedByPro: false,
  };
  const s = mount([claimed, legacy]);
  await s.start();
  assert.equal(s.named('Button').filter((b) => b.props.label === 'Release claim').length, 1);

  s.control.releaseError = true;
  await s.press('Release claim');
  assert.ok(s.text().includes('Claiming Pro'));
  assert.ok(s.text().includes('This need is no longer open.'));

  s.control.releaseError = false;
  await s.press('Release claim');
  assert.deepEqual(s.calls.at(-1), { action: 'release', id: 'claimed-1' });
  assert.ok(s.text().includes('Awaiting verified pro'));
  assert.equal(s.button('Release claim'), undefined);
});

test('CharityNeeds hides release for funded needs and silently refreshes after need_reserved', async () => {
  const base: CharityNeed = {
    id: 'funded-1', status: 'open', item: 'Water', quantity: 1, unitPriceXrp: '2', totalXrp: '2',
    amountUsd: '5', currency: 'XRP', vendor: { name: 'Claiming Pro', address: 'rAddress' },
    claimed: true, claimedByPro: true, funded: true, description: 'Drinking water.',
    listingExpiresAt: new Date(Date.now() + 86400000).toISOString(), cancelAfterDays: 30,
  };
  const s = mount([base, { ...base, id: 'racing-1', item: 'Blankets', funded: false }]);
  await s.start();
  assert.equal(s.named('Button').filter((b) => b.props.label === 'Release claim').length, 1);

  s.control.reserved = true;
  await s.press('Release claim');
  assert.deepEqual(s.calls.at(-1), { action: 'release', id: 'racing-1' });
  assert.equal(s.named('Button').filter((b) => b.props.label === 'Release claim').length, 0);
  assert.equal(s.named('Note').length, 0);
  assert.equal(s.text().includes('need_reserved'), false);
  assert.ok(s.text().includes('Blankets'));

  const fundedOnly = mount([base]);
  await fundedOnly.start();
  assert.equal(fundedOnly.button('Release claim'), undefined);
});

test('CharityNeeds shows safe errors for failed releases, allows retry, and silently drops a missing need', async () => {
  const base: CharityNeed = {
    id: 'need-1', status: 'open', item: 'Water', quantity: 1, unitPriceXrp: '2', totalXrp: '2',
    amountUsd: '5', currency: 'XRP', vendor: { name: 'Claiming Pro', address: 'rAddress' },
    claimed: true, claimedByPro: true, description: 'Drinking water.',
    listingExpiresAt: new Date(Date.now() + 86400000).toISOString(), cancelAfterDays: 30,
  };
  const other = { ...base, id: 'need-2', item: 'Blankets' };
  const generic = 'Something went wrong. Nothing was sent. Try again.';
  const cases: Array<[string | undefined, string]> = [
    ['some_unmapped_code', generic],
    ['invalid_field', generic],
    ['claim_not_releasable', generic],
    ['__proto__', generic],
    ['constructor', generic],
    [undefined, generic],
    ['network', "You're offline. Nothing was sent."],
    ['need_not_open', 'This need is no longer open. Refresh the list to see its latest status.'],
    ['wallet_signature_required', 'Sign in with Xaman first.'],
  ];
  for (const [code, expected] of cases) {
    const s = mount([base, other], true);
    await s.start();
    s.control.failure = { code };
    await s.press('Release claim');
    assert.deepEqual(s.named('Note').map((n) => n.props.children.flat().join('')), [expected], String(code));
    assert.equal(s.named('Button').filter((b) => b.props.label === 'Release claim').length, 2);
    s.control.failure = undefined;
    await s.press('Release claim');
    assert.equal(s.named('Button').filter((b) => b.props.label === 'Release claim').length, 1);
    assert.equal(s.named('Note').length, 0);
  }

  const missing = mount([base, other], true);
  await missing.start();
  missing.control.failure = { code: 'need_not_found', remove: true };
  await missing.press('Release claim');
  assert.equal(missing.named('Note').length, 0);
  assert.equal(missing.text().includes('Water'), false);
  assert.ok(missing.text().includes('Blankets'));

  const already = mount([base, other], true);
  await already.start();
  already.control.failure = { code: 'need_not_claimed', released: true };
  await already.press('Release claim');
  assert.equal(already.named('Note').length, 0);
  assert.equal(already.named('Button').filter((b) => b.props.label === 'Release claim').length, 1);

  for (const failure of [
    { code: 'some_unmapped_code', listFails: true },
    { code: 'need_not_found', remove: true, listFails: true },
    { success: true, listFails: true },
  ]) {
    const s = mount([base, other], true);
    await s.start();
    s.control.failure = failure;
    await s.press('Release claim');
    assert.deepEqual(s.named('Note').map((n) => n.props.children.flat().join('')), [generic]);
    assert.equal(s.named('Button').filter((b) => b.props.label === 'Release claim').length,
      failure.code === 'some_unmapped_code' ? 2 : 1);
  }
});

test('CharityNeeds makes trade and ZIP code read-only after a need is claimed', async () => {
  const open: CharityNeed = {
    id: 'need-1', status: 'open', item: 'Water', quantity: 1, unitPriceXrp: '2', totalXrp: '2',
    amountUsd: '5', currency: 'XRP', vendor: null, claimed: false, description: 'Drinking water.',
    tradeCategory: 'plumbing', postalCode: '73301',
    listingExpiresAt: new Date(Date.now() + 86400000).toISOString(), cancelAfterDays: 30,
  };
  const editable = mount([open]);
  await editable.start();
  await editable.press('Edit');
  assert.ok(editable.button('Plumbing'));
  assert.notEqual(editable.named('Field').find((f) => f.props.label === 'ZIP code')!.props.editable, false);

  const claimed = mount([{
    ...open, claimed: true, claimedByPro: true, vendor: { name: 'Claiming Pro', address: 'rAddress' },
  }]);
  await claimed.start();
  await claimed.press('Edit');
  assert.equal(claimed.button('Plumbing'), undefined);
  assert.ok(claimed.text().includes('Plumbing'));
  const zip = claimed.named('Field').find((f) => f.props.label === 'ZIP code')!;
  assert.equal(zip.props.value, '73301');
  assert.equal(zip.props.editable, false);
  await claimed.fill('Description', 'Updated drinking water details.');
  await claimed.press('Save changes');
  const update = claimed.calls.find((c) => c.action === 'update');
  assert.ok(update, claimed.text());
  assert.equal(update.body.description, 'Updated drinking water details.');
  assert.equal(Object.hasOwn(update.body, 'tradeCategory'), false);
  assert.equal(Object.hasOwn(update.body, 'postalCode'), false);
});

test('CharityNeeds refreshes the editor when the need was claimed during editing', async () => {
  const open: CharityNeed = {
    id: 'need-1', status: 'open', item: 'Water', quantity: 1, unitPriceXrp: '2', totalXrp: '2',
    amountUsd: '5', currency: 'XRP', vendor: null, claimed: false, description: 'Drinking water.',
    tradeCategory: 'plumbing', postalCode: '73301',
    listingExpiresAt: new Date(Date.now() + 86400000).toISOString(), cancelAfterDays: 30,
  };
  const s = mount([open]);
  await s.start();
  await s.press('Edit');
  await s.fill('ZIP code', '73302');
  s.control.claimDuringEdit = true;
  const lists = s.control.lists;
  await s.press('Save changes');
  assert.ok(s.control.lists > lists);
  assert.deepEqual(s.named('Note').map((n) => n.props.children.flat().join('')), ['Someone already accepted this job.']);
  const zip = s.named('Field').find((f) => f.props.label === 'ZIP code')!;
  assert.equal(zip.props.value, '73301');
  assert.equal(zip.props.editable, false);
  assert.equal(s.button('Plumbing'), undefined);
});

test('CharityNeeds: uses <Workspace home> (no card-in-card), puts validation errors at each field, scrolls & focuses first invalid field, and posts USD-only without XRP', async () => {
  const s = mount();
  await s.start();
  await s.press('Post a need');

  const workspaces = s.named('Workspace');
  assert.ok(workspaces.length >= 1);
  assert.equal(workspaces[0]!.props.home, true, 'form uses clean <Workspace home> with no outer card border');

  assert.equal(s.named('Field').some((f: Any) => /settlement|xrp/i.test(f.props.label)), false);
  assert.equal(s.named('Button').some((b: Any) => /settlement/i.test(b.props.label)), false);

  // Trigger onLayout on field wrappers so scrollTo receives Y positions
  const views = s.all().filter((v: Any) => v.type === 'View' && typeof v.props.onLayout === 'function');
  views.forEach((v: Any, i: number) => v.props.onLayout({ nativeEvent: { layout: { y: (i + 1) * 80 } } }));

  // Submit blank form -> errors sit at each invalid field, and first invalid field (Item) is scrolled + focused
  await s.press('Publish need');
  assert.equal(s.calls.length, 0);
  const itemF = s.named('Field').find((f: Any) => f.props.label === 'Item')!;
  const usdF = s.named('Field').find((f: Any) => f.props.label === 'Total invoice amount (USD)')!;
  const descF = s.named('Field').find((f: Any) => f.props.label === 'Description')!;
  assert.match(String(itemF.props.error), /item name/i);
  assert.match(String(usdF.props.error), /total dollar amount/i);
  assert.match(String(descF.props.error), /description/i);
  assert.equal(s.focusedLabels[0], 'Item');
  assert.ok(s.scrollCalls.length >= 1);

  // Fill Brianne's exact test case (Blanket, qty 1, $20.22, Shelter) -> publishes cleanly with USD only
  await s.fill('Item', 'Blanket');
  await s.fill('Quantity', '1');
  await s.fill('Total invoice amount (USD)', '20.22');
  await s.fill('Description', 'Shelter');
  await s.press('Publish need');

  assert.equal(s.calls.length, 1);
  assert.equal(s.calls[0]!.body.item, 'Blanket');
  assert.equal(s.calls[0]!.body.amountUsd, '20.22');
  assert.equal(Object.hasOwn(s.calls[0]!.body, 'unitPriceXrp'), false);
});
