import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';
import ts from 'typescript';
import * as vendorJson from '../src/shared/vendorJson.ts';

const {
  MAX_EXPORT_FILENAME_LENGTH,
  MAX_JSON_IMPORT_BYTES,
  buildDeliveryDetailsFilename,
  buildDeliveryDetailsJson,
  buildDeliveryProofFilename,
  buildReleaseKitBackupFilename,
  buildReleasePackageFilename,
  parseCatalogImportJson,
  parseDeliveryDetailsImportJson,
  safeParseJson,
  sanitizeExportFilename,
} = vendorJson;

const REFUSED = 'Refused: this file looks like it contains a secret or session key.';
const TOO_LARGE = 'That JSON file is too large (max 256 KB).';
const ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
const WORDS = ['abandon', 'ability', 'able', 'about', 'above', 'absent', 'absorb', 'abstract', 'absurd', 'abuse', 'access', 'accident',
  'account', 'accuse', 'achieve', 'acid', 'acoustic', 'acquire', 'across', 'act', 'action', 'actor', 'actress', 'actual'];

let seed = 0x119;
function rand(n: number): number {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
  return seed % n;
}
function chars(alphabet: string, length: number): string {
  let out = '';
  for (let i = 0; i < length; i++) out += alphabet[rand(alphabet.length)];
  return out;
}

const generators: Record<string, (i: number) => string> = {
  'family seed': (i) => {
    const length = i === 0 ? 24 : 24 + rand(7);
    if (i % 3 === 2) return 'sEd' + chars(ALPHABET, length - 2);
    return 's' + chars(ALPHABET, length);
  },
  mnemonic: (i) => {
    const count = [12, 15, 18, 21, 24][i % 5]!;
    const words = Array.from({ length: count }, () => WORDS[rand(WORDS.length)]!);
    const phrase = words.join(i % 4 === 3 ? '\n' : i % 4 === 2 ? '\t' : ' ');
    return i % 2 === 0 ? phrase : phrase.toUpperCase();
  },
  '64-hex secret': (i) => {
    const value = chars('0123456789abcdef', 64);
    return i % 2 === 0 ? value : value.toUpperCase();
  },
  'PEM private key': (i) => {
    const kind = ['', 'RSA ', 'EC ', 'ENCRYPTED ', 'OPENSSH '][i % 5]!;
    return '-----BEGIN ' + kind + 'PRIVATE KEY-----\n' + chars(ALPHABET, 40) + '\n-----END ' + kind + 'PRIVATE KEY-----';
  },
};

function escapeJson(secret: string, mode: number): string {
  const encoded = JSON.stringify(secret);
  let out = '';
  for (let i = 0; i < encoded.length; i++) {
    const ch = encoded[i]!;
    if (ch === '\\') {
      out += ch + encoded[++i]!;
    } else if (ch !== '"' && (mode === 0 || (mode === 1 && i === 0) || (mode === 2 && rand(2) === 0))) {
      const hex = ch.charCodeAt(0).toString(16).padStart(4, '0');
      out += '\\u' + (i % 2 === 0 ? hex.toUpperCase() : hex);
    } else {
      out += ch;
    }
  }
  // Ensure every variant contains at least one escape.
  if (!out.includes('\\u')) {
    return '"\\u' + secret.charCodeAt(0).toString(16).padStart(4, '0') + JSON.stringify(secret.slice(1)).slice(1);
  }
  return out;
}

function assertRefused(result: { ok: boolean; error?: string }, label: string): void {
  assert.equal(result.ok, false, label);
  assert.equal(result.error, REFUSED, label);
}

for (const [name, generate] of Object.entries(generators)) {
  test('vendorJson: rejects fuzzed ' + name + ' values, plain and unicode-escaped', () => {
    for (let i = 0; i < 40; i++) {
      const secret = generate(i);
      if (name === 'family seed' && i === 0) assert.equal(secret.length, 25);
      const variants = [JSON.stringify(secret), escapeJson(secret, 0), escapeJson(secret, 1), escapeJson(secret, 2)];
      for (const v of variants) {
        assert.equal(JSON.parse(v), secret);
        const delivery = '{"kind":"verichar/delivery-details","v":2,"deliveredAt":"2026-12-29T12:00:00Z","note":' + v + '}';
        const note = delivery.replace('"note":' + v, '"note":"Left at desk. ' + v.slice(1, -1) + ' See photo."');
        assertRefused(parseDeliveryDetailsImportJson(delivery), name + ' delivery ' + i);
        assertRefused(parseDeliveryDetailsImportJson(note), name + ' delivery note ' + i);
        assertRefused(parseCatalogImportJson('[{"name":"Coats","description":' + v + '}]'), name + ' catalog ' + i);
        assertRefused(safeParseJson('{"outer":[[1,{"deep":[null,true,' + v + ']}]]}'), name + ' nested ' + i);
        assertRefused(safeParseJson('{' + v + ':"value"}'), name + ' key ' + i);
      }
    }
  });
}

test('vendorJson: keeps public delivery fingerprints only in their defined delivery-details fields', () => {
  const hash = 'ab'.repeat(32);
  const mobile = buildDeliveryDetailsJson({
    needId: '11111111-2222-3333-4444-555555555555',
    deliveredAt: '2026-12-29T12:00:00Z',
    files: [{ kind: 'invoice', sha256: hash }],
  });
  assert.equal(parseDeliveryDetailsImportJson(mobile).ok, true);

  const base = { kind: 'verichar/delivery-details', v: 2, deliveredAt: '2026-12-29T12:00:00Z' };
  const web = parseDeliveryDetailsImportJson(JSON.stringify({ ...base, photo: { sha256: hash, metaSha256: hash, name: 'photo.jpg' } }));
  assert.equal(web.ok, true);
  assert.ok(!JSON.stringify(web).includes(hash));

  assertRefused(parseDeliveryDetailsImportJson(JSON.stringify({ ...base, sha256: hash })), 'top-level hash');
  assertRefused(parseDeliveryDetailsImportJson(JSON.stringify({ ...base, note: hash })), 'note');
  assertRefused(parseDeliveryDetailsImportJson(JSON.stringify({ ...base, files: [{ kind: hash, sha256: hash }] })), 'sibling');
  assertRefused(parseDeliveryDetailsImportJson(JSON.stringify({ ...base, files: [{ sha256: 'ED' + hash }] })), 'prefixed key');
  assertRefused(parseCatalogImportJson(JSON.stringify({ ...base, catalog: [{ name: 'Coats' }], files: [{ sha256: hash }] })), 'catalog');
});

test('vendorJson: escaped prototype keys are still refused and ordinary imports still pass', () => {
  for (const key of ['__proto__', 'constructor', 'prototype']) {
    const escaped = '\\u' + key.charCodeAt(0).toString(16).padStart(4, '0') + key.slice(1);
    const result = safeParseJson('{"' + escaped + '":{"polluted":true}}');
    assert.deepEqual(result, { ok: false, error: 'That JSON file contains disallowed property names.' });
  }
  assert.equal(Object.prototype.hasOwnProperty.call(Object.prototype, 'polluted'), false);
  const ok = parseDeliveryDetailsImportJson(JSON.stringify({
    kind: 'verichar/delivery-details', v: 1, deliveredAt: '2026-12-29T12:00:00Z',
    where: 'Front desk, 123 Main St', note: 'Signed by Jane',
  }));
  assert.equal(ok.ok, true);
});

test('vendorJson: export filenames are sanitized and length-capped', () => {
  assert.equal(sanitizeExportFilename('verichar-delivery-details-11111111.json'), 'verichar-delivery-details-11111111.json');
  assert.equal(buildDeliveryDetailsFilename('../../etc/passwd'), 'verichar-delivery-details-et.json');
  assert.equal(buildDeliveryProofFilename('11111111-2222-3333-4444-555555555555'), 'verichar-delivery-proof-11111111.pdf');
  assert.equal(sanitizeExportFilename('..'), 'export');
  assert.equal(sanitizeExportFilename('/\\:\u0000'), 'export');

  const prefixes = ['', '.', '..', '...', '/', '\\', '.hidden'];
  for (let i = 0; i < 200; i++) {
    const hostile = prefixes[i % prefixes.length]! + chars('abcABC019._- /\\:\u0000\n*?<>|"é雪😀', rand(250));
    const built = [
      sanitizeExportFilename(hostile),
      sanitizeExportFilename(hostile + '.pdf'),
      buildDeliveryDetailsFilename(hostile),
      buildDeliveryProofFilename(hostile),
      buildReleasePackageFilename(hostile, i),
      buildReleaseKitBackupFilename(hostile),
    ];
    for (const name of built) {
      assert.match(name, /^[A-Za-z0-9._-]+$/, JSON.stringify(hostile));
      assert.ok(!name.includes('..'), name);
      assert.ok(name.length <= MAX_EXPORT_FILENAME_LENGTH, name);
      assert.equal(sanitizeExportFilename(name), name);
    }
  }
  const long = sanitizeExportFilename('a'.repeat(300) + '.json');
  assert.equal(long.length, MAX_EXPORT_FILENAME_LENGTH);
  assert.ok(long.endsWith('.json'));
});

type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any

function platform(options: { pickedSize?: number | null; actualSize?: number; exists?: boolean; text?: string }) {
  const calls = { reads: 0, stats: 0, deleted: 0, created: [] as string[], shared: [] as string[] };
  class FakeFile {
    uri: string;
    constructor(uri: string) { this.uri = uri; }
    info() {
      calls.stats++;
      const exists = options.exists ?? true;
      return exists ? { exists: true, size: options.actualSize } : { exists: false };
    }
    get exists() { return options.exists ?? true; }
    async text() { calls.reads++; return options.text ?? '{}'; }
    async bytes() { return new Uint8Array([1, 2, 3]); }
    write() {}
    delete() { calls.deleted++; }
  }
  const Directory = {
    pickDirectoryAsync: async () => ({
      createFile: (name: string) => { calls.created.push(name); return new FakeFile('file:///' + name); },
    }),
  };
  const mocks: Record<string, Any> = {
    'react-native': { Share: { share: async (x: { title: string }) => { calls.shared.push(x.title); } } },
    'expo-document-picker': {
      getDocumentAsync: async () => ({ canceled: false, assets: [{ uri: 'file:///cache/import.json', name: 'import.json', size: options.pickedSize }] }),
    },
    'expo-file-system': { Directory, File: FakeFile },
    'expo-print': {
      printAsync: async () => {},
      printToFileAsync: async () => ({ uri: 'file:///cache/print.pdf' }),
    },
    '../shared/vendorJson.ts': vendorJson,
  };
  const source = readFileSync(join(import.meta.dirname, '..', 'src/platform/exportFiles.ts'), 'utf8');
  const js = ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, esModuleInterop: true },
  }).outputText;
  const module = { exports: {} as Any };
  vm.runInNewContext(js, {
    module, exports: module.exports, Error, Number,
    require: (name: string) => { if (name in mocks) return mocks[name]; throw new Error('Unexpected import: ' + name); },
  });
  return { api: module.exports, calls };
}

test('exportFiles: checks filesystem size before reading when the picker omits it', async () => {
  for (const pickedSize of [null, undefined]) {
    const big = platform({ pickedSize, actualSize: MAX_JSON_IMPORT_BYTES + 1 });
    const refused = await big.api.pickJsonTextFile();
    assert.equal(refused.ok, false);
    assert.equal(refused.error, TOO_LARGE);
    assert.equal(big.calls.reads, 0);
    assert.equal(big.calls.stats, 1);
    assert.equal(big.calls.deleted, 1);

    const exact = platform({ pickedSize, actualSize: MAX_JSON_IMPORT_BYTES, text: '{"ok":true}' });
    const accepted = await exact.api.pickJsonTextFile();
    assert.equal(accepted.ok, true);
    assert.equal(accepted.text, '{"ok":true}');
    assert.equal(exact.calls.reads, 1);
  }

  for (const options of [{ pickedSize: null }, { pickedSize: null, exists: false }, { pickedSize: null, actualSize: NaN }]) {
    const unknown = platform(options);
    const result = await unknown.api.pickJsonTextFile();
    assert.equal(result.ok, false);
    assert.equal(unknown.calls.reads, 0);
  }

  const underreported = platform({ pickedSize: 10, actualSize: MAX_JSON_IMPORT_BYTES + 1 });
  assert.equal((await underreported.api.pickJsonTextFile()).error, TOO_LARGE);
  assert.equal(underreported.calls.reads, 0);
});

test('exportFiles: sanitizes filenames before saving, sharing, or creating a PDF', async () => {
  const h = platform({});
  assert.equal((await h.api.saveFileToDevice('../..//bad name.json', '{}', 'application/json')).saved, true);
  await h.api.shareTextExport('x'.repeat(200) + '.csv', 'a,b');
  assert.equal((await h.api.savePrintablePdfToDevice('..\\proof?.pdf', '<p>ok</p>')).saved, true);
  assert.deepEqual(h.calls.created, ['badname.json', 'proof.pdf']);
  assert.equal(h.calls.shared[0]!.length, MAX_EXPORT_FILENAME_LENGTH);
  assert.ok(h.calls.shared[0]!.endsWith('.csv'));
});
