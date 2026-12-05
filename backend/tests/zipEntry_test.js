'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { openSingleEntryStream, readSingleEntry } = require('../src/zipEntry');
const { makeZip } = require('./helpers/zip');

async function readAll(stream) {
  const chunks = [];
  for await (const c of stream) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

describe('single-file ZIP reader (IRS bulk downloads)', () => {
  const text = 'EIN|Legal Name|City|State|Country|PC\r\n'.repeat(2000);

  it('streams a deflated entry and checks CRC-32 and size against the central directory', async () => {
    const { entry, stream } = openSingleEntryStream(makeZip([['data-download-pub78.txt', text]]));
    assert.equal(entry.name, 'data-download-pub78.txt');
    assert.equal(entry.method, 8);
    assert.equal(await readAll(stream), text);
  });

  it('reads a stored (uncompressed) entry', async () => {
    const { stream } = openSingleEntryStream(makeZip([['a.txt', 'hello']], { method: 0 }));
    assert.equal(await readAll(stream), 'hello');
  });

  it('fails closed on a CRC-32 mismatch', async () => {
    const { stream } = openSingleEntryStream(makeZip([['a.txt', text]], { corruptCrc: true }));
    await assert.rejects(readAll(stream), (e) => e.code === 'zip_crc_mismatch');
  });

  it('does not inflate until read, so a late consumer still receives the error', async () => {
    const zip = makeZip([['a.txt', 'tiny']], { corruptCrc: true });
    const { stream } = openSingleEntryStream(zip);
    await new Promise((resolve) => setTimeout(resolve, 20));
    await assert.rejects(readAll(stream), (e) => e.code === 'zip_crc_mismatch');
    const garbled = Buffer.from(makeZip([['a.txt', text]]));
    const { dataOffset } = readSingleEntry(garbled);
    garbled.fill(0xff, dataOffset, dataOffset + 8);
    await new Promise((resolve) => setTimeout(resolve, 20));
    await assert.rejects(readAll(openSingleEntryStream(garbled).stream), (e) => e.code.startsWith('zip_'));
  });

  it('refuses archives that are not exactly one plain file', () => {
    assert.throws(() => readSingleEntry(makeZip([['a.txt', 'x'], ['b.txt', 'y']])), (e) => e.code === 'zip_expected_one_file');
    assert.throws(() => readSingleEntry(makeZip([['a.txt', 'x']], { flags: 1 })), (e) => e.code === 'zip_encrypted_not_supported');
    assert.throws(() => readSingleEntry(Buffer.from('not a zip file at all, definitely not')), (e) => e.code === 'zip_eocd_not_found');
    assert.throws(() => readSingleEntry(makeZip([['a.txt', 'x'.repeat(100)]]), { maxUncompressed: 10 }), (e) => e.code === 'zip_entry_too_large');
    const truncated = makeZip([['a.txt', text]]);
    assert.throws(() => readSingleEntry(Buffer.concat([truncated.subarray(0, 40), truncated.subarray(truncated.length - 22)])));
  });
});
