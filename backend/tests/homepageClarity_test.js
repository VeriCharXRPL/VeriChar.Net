'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { repoFile } = require('./helpers/repoFile');
const { validateApplication } = require('../src/applicationData');
const xrpl = require('xrpl');

const html = fs.readFileSync(repoFile('index.html'), 'utf8');

function section(start, end, source = html) {
  const a = source.indexOf(start);
  const b = source.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a, 'could not find ' + start);
  return source.slice(a, b);
}

function attrs(tag) {
  const result = {};
  for (const m of tag.replace(/^<\w+/, '').replace(/>$/, '').matchAll(/([^\s=/>]+)(?:\s*=\s*"([^"]*)")?/g)) {
    result[m[1]] = m[2] ?? '';
  }
  return result;
}

const outputIds = ['bizFeeSave', 'bizFxSave', 'bizAuditSave', 'bizReaching', 'bizVolumeRead', 'bizFeeRead', 'bizFxRead', 'estTotal', 'estGifts', 'estFee', 'estNet', 'estYield'];

function calculator(source = html) {
  const elements = new Map();
  const markup = source.slice(0, source.lastIndexOf('<script>'));
  for (const m of markup.matchAll(/<(input|output|span|i|p)\b[^>]*>/g)) {
    const a = attrs(m[0]);
    if (!a.id) continue;
    const rest = markup.slice(m.index + m[0].length);
    const text = m[1] === 'input' ? '' : rest.split('<')[0];
    const listeners = new Map();
    elements.set(a.id, {
      value: a.value ?? '',
      textContent: text,
      initialText: text,
      style: {},
      listeners,
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
    });
  }
  const $ = (selector) => elements.get(selector.replace(/^#/, '')) || null;
  const estimator = section('/* Donor planning estimator:', 'updateEstimator();\n', source) + 'updateEstimator();\n';
  const business = section('/* Corporate savings model:', "const P=$('#portal')", source);
  vm.runInNewContext(estimator + '\n' + business, { $ });
  return elements;
}

function drift(source) {
  const elements = calculator(source);
  return outputIds.filter((id) => !elements.has(id) || elements.get(id).initialText !== elements.get(id).textContent);
}

describe('homepage calculator defaults', () => {
  it('stores the same default results in static HTML as the page calculates on load', () => {
    assert.deepEqual(drift(html), []);
  });

  it('detects changed static results and changed default inputs', () => {
    const changedOutput = html.replace(/<output id="bizFeeSave">[^<]*<\/output>/, '<output id="bizFeeSave">$0</output>');
    assert.deepEqual(drift(changedOutput), ['bizFeeSave']);

    const changedInput = html.replace(/(<input id="estMonthly"[^>]*value=")5(")/, '$1' + '6' + '$2');
    assert.notEqual(changedInput, html);
    assert.ok(drift(changedInput).includes('estTotal'));
  });

  it('recalculates both models when inputs change', () => {
    const elements = calculator();
    const update = (id, value) => {
      const el = elements.get(id);
      el.value = value;
      const listeners = el.listeners.get('input') || [];
      assert.ok(listeners.length, id + ' has no input listener');
      listeners.forEach((fn) => fn());
    };
    update('bizVolume', '100000');
    assert.equal(elements.get('bizFeeSave').textContent, '$5,000');
    assert.equal(elements.get('bizFxSave').textContent, '$2,000');
    update('estMonthly', '10');
    assert.equal(elements.get('estTotal').textContent, '120 XRP');
    assert.equal(elements.get('estGifts').textContent, '6');
  });
});

function makeElement(tag, a = {}) {
  const listeners = new Map();
  return {
    tag,
    id: a.id || '',
    name: a.name || '',
    value: a.value ?? '',
    type: a.type || '',
    hidden: 'hidden' in a,
    required: 'required' in a,
    disabled: 'disabled' in a,
    checked: 'checked' in a,
    textContent: '',
    children: [],
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatch(type) {
      for (const fn of listeners.get(type) || []) fn({ type });
    },
    querySelector(selector) {
      return this.querySelectorAll(selector)[0] || null;
    },
    querySelectorAll(selector) {
      const tags = selector.split(',');
      return this.children.filter((c) => tags.includes(c.tag));
    },
  };
}

function waitlist() {
  const formHtml = section('<form id="applicationForm">', '</form>');
  const ids = new Map();
  const named = new Map();
  const form = makeElement('form');
  form.elements = {};
  ids.set('applicationForm', form);
  for (const m of formHtml.matchAll(/<label\b[^>]*>[\s\S]*?<\/label>/g)) {
    const label = makeElement('label', attrs(m[0].match(/^<label\b[^>]*>/)[0]));
    if (label.id) ids.set(label.id, label);
    for (const inner of m[0].matchAll(/<(input|select|textarea|span)\b[^>]*>/g)) {
      const control = makeElement(inner[1], attrs(inner[0]));
      label.children.push(control);
      if (control.id) ids.set(control.id, control);
      if (control.name) {
        named.set(control.name, control);
        form.elements[control.name] = control;
      }
    }
  }
  const kind = named.get('kind');
  const options = [...formHtml.match(/<select name="kind"[\s\S]*?<\/select>/)[0].matchAll(/<option\b[^>]*>/g)].map((m) => attrs(m[0]));
  kind.value = (options.find((o) => 'selected' in o) || options[0]).value;

  class FormData {
    entries() {
      const list = [];
      for (const [name, control] of named) {
        if (control.disabled) continue;
        if (control.type === 'checkbox') {
          if (control.checked) list.push([name, 'on']);
        } else list.push([name, control.value]);
      }
      return list[Symbol.iterator]();
    }
  }
  const context = vm.createContext({
    $: (selector) => ids.get(selector.replace(/^#/, '')) || null,
    window: makeElement('window'),
    setTimeout,
    FormData,
    applicationChallengeToken: 'challenge',
  });
  vm.runInContext(section("const applicationForm=$('#applicationForm');", 'const applicationSubmit='), context);
  const submit = html.slice(html.indexOf("applicationForm.addEventListener('submit'"));
  const submitSource = section('  const values=Object.fromEntries(new FormData(applicationForm).entries());', '  try{', submit);

  function payload() {
    named.get('privacyConsent').checked = true;
    return JSON.parse(vm.runInContext('JSON.stringify((()=>{\n' + submitSource + '\nreturn values;})())', context));
  }
  function choose(role) {
    kind.value = role;
    kind.dispatch('change');
  }
  return { formHtml, ids, named, payload, choose };
}

describe('homepage waitlist fields', () => {
  it('starts with name, email, role, and organization only', () => {
    const w = waitlist();
    const order = [...w.formHtml.matchAll(/<(?:input|select)\b[^>]*\bname="([^"]+)"/g)].map((m) => m[1]);
    assert.deepEqual(order.slice(0, 4), ['contactName', 'contactEmail', 'kind', 'organizationName']);
    assert.equal(w.named.get('kind').value, '');
    for (const id of ['websiteField', 'taxIdField', 'vendorTierField', 'xrplAccountField', 'publicSummaryField', 'publicListingField']) {
      assert.equal(w.ids.get(id).hidden, true, id);
    }
  });

  it('shows verification fields only for the roles that use them and accepts each role on the server', () => {
    const wallet = xrpl.Wallet.generate().classicAddress;
    for (const role of ['charity', 'vendor', 'enterprise', 'donor']) {
      const w = waitlist();
      w.choose(role);
      const fields = ['organizationNameField', 'websiteField', 'taxIdField', 'vendorTierField', 'xrplAccountField', 'publicSummaryField', 'publicListingField'];
      const expected = {
        charity: ['organizationNameField', 'websiteField', 'taxIdField', 'xrplAccountField', 'publicSummaryField', 'publicListingField'],
        vendor: ['organizationNameField', 'websiteField', 'vendorTierField', 'xrplAccountField'],
        enterprise: ['organizationNameField', 'websiteField'],
        donor: [],
      }[role];
      assert.deepEqual(fields.filter((id) => !w.ids.get(id).hidden), expected, role);

      for (const label of [...w.ids.values()].filter((el) => el.tag === 'label' && el.hidden)) {
        for (const control of label.querySelectorAll('input,select,textarea')) {
          assert.equal(control.required, false, role + ': hidden ' + control.name + ' required');
          assert.equal(control.disabled, true, role + ': hidden ' + control.name + ' enabled');
        }
      }

      w.named.get('contactName').value = 'A. Contact';
      w.named.get('contactEmail').value = 'contact@example.org';
      if (role !== 'donor') {
        w.named.get('organizationName').value = 'Community Aid';
        assert.equal(w.named.get('organizationName').required, true);
      }
      if (role === 'charity') {
        assert.equal(w.named.get('taxId').required, true);
        assert.throws(() => validateApplication(w.payload()), /invalid_tax_id/);
        w.named.get('taxId').value = '12-3456789';
      }
      assert.equal(validateApplication(w.payload()).kind, role);

      if (role === 'charity' || role === 'vendor') {
        w.named.get('xrplAccount').value = wallet;
        assert.equal(validateApplication(w.payload()).privateData.xrplAccount, wallet);
        w.named.get('xrplAccount').value = 'invalid';
        assert.throws(() => validateApplication(w.payload()), /invalid_xrpl_account/);
        w.named.get('xrplAccount').value = wallet;
      }
      if (role === 'vendor') {
        w.named.get('vendorTier').value = 'proof_of_delivery';
        assert.equal(validateApplication(w.payload()).privateData.vendorTier, 'proof_of_delivery');
      }
      if (role === 'charity') {
        w.named.get('publicListing').checked = true;
        w.named.get('publicListing').dispatch('change');
        assert.equal(w.named.get('publicSummary').required, true);
        assert.throws(() => validateApplication(w.payload()), /invalid_public_summary/);
        w.named.get('publicSummary').value = 'Local community support.';
        assert.equal(validateApplication(w.payload()).publicListing, true);
      }
    }
  });

  it('ignores hidden values after switching from charity to donor or corporation', () => {
    for (const role of ['donor', 'enterprise']) {
      const w = waitlist();
      w.choose('charity');
      w.named.get('contactName').value = 'A. Contact';
      w.named.get('contactEmail').value = 'contact@example.org';
      w.named.get('organizationName').value = 'Community Aid';
      w.named.get('taxId').value = 'bad';
      w.named.get('xrplAccount').value = 'bad';
      w.named.get('website').value = 'bad';
      w.named.get('publicListing').checked = true;
      w.choose(role);
      if (role === 'enterprise') w.named.get('website').value = '';
      const body = w.payload();
      for (const field of ['taxId', 'xrplAccount', 'publicSummary']) assert.equal(field in body, false, field);
      assert.equal(body.publicListing, false);
      assert.equal(validateApplication(body).kind, role);

      const stale = validateApplication({
        ...body,
        taxId: 'bad',
        xrplAccount: 'bad',
        publicSummary: {},
        ...(role === 'donor' ? { website: 'bad' } : {}),
      });
      assert.equal(stale.privateData.taxId, '');
      assert.equal(stale.privateData.xrplAccount, null);
      assert.equal(stale.privateData.publicSummary, '');

      w.choose('charity');
      assert.equal(w.named.get('taxId').disabled, false);
      assert.equal(w.named.get('taxId').required, true);
    }
  });
});
