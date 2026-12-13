import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { setSha256Provider } from '../src/security/proofHash.ts';
import { evidenceProblem, hashFileThenDelete, hashLivePhotoThenDelete, toGpsFix, type FileIO } from '../src/security/evidence.ts';

setSha256Provider(async (b) => new Uint8Array(createHash('sha256').update(b).digest()));
function io(files: Record<string, Uint8Array>, failRead = false) {
  const removed: string[] = []; const reads: Uint8Array[] = [];
  const f: FileIO = { readBytes: async (u) => { if (failRead) throw new Error('read'); const b = new Uint8Array(files[u]!); reads.push(b); return b; }, remove: (u) => { removed.push(u); delete files[u]; } };
  return { f, removed, reads, files };
}

test('files are hashed then deleted; only {kind, sha256} comes back; bytes are zeroed', async () => {
  const bytes = new TextEncoder().encode('invoice #1');
  const x = io({ 'file:///cache/a.pdf': bytes });
  const c = await hashFileThenDelete(x.f, { uri: 'file:///cache/a.pdf' }, 'invoice');
  assert.deepEqual(Object.keys(c).sort(), ['kind', 'sha256']);
  assert.equal(c.sha256, createHash('sha256').update(bytes).digest('hex'));
  assert.deepEqual(x.removed, ['file:///cache/a.pdf']);
  assert.ok(x.reads[0]!.every((b) => b === 0));
});
test('the capture is deleted even when reading fails', async () => {
  const x = io({ 'file:///cache/p.jpg': new Uint8Array([1]) }, true);
  await assert.rejects(() => hashFileThenDelete(x.f, { uri: 'file:///cache/p.jpg' }, 'photo'));
  assert.deepEqual(x.removed, ['file:///cache/p.jpg']);
});
test('live photo gives the photo commitment plus photoMetadataSha256 (web metadata shape), raw file deleted', async () => {
  const x = io({ 'file:///cache/live.jpg': new Uint8Array([9, 9, 9]) });
  const r = await hashLivePhotoThenDelete(x.f, { uri: 'file:///cache/live.jpg', type: 'image/jpeg', size: 3, width: 4, height: 5, lastModified: 6 });
  assert.equal(r.commitment.kind, 'photo'); assert.match(r.photoMetadataSha256, /^[0-9a-f]{64}$/);
  assert.equal(Object.keys(x.files).length, 0);
});
test('evidence rule: invoice + one delivery record, max 16', () => {
  const h = 'a'.repeat(64);
  assert.ok(evidenceProblem([]));
  assert.ok(evidenceProblem([{ kind: 'receipt', sha256: h }]));
  assert.ok(evidenceProblem([{ kind: 'invoice', sha256: h }]));
  assert.equal(evidenceProblem([{ kind: 'invoice', sha256: h }, { kind: 'photo', sha256: h }]), null);
  assert.ok(evidenceProblem(Array.from({ length: 17 }, () => ({ kind: 'invoice' as const, sha256: h }))));
});
test('GPS fix: exactly the API shape, bad accuracy refused', () => {
  const g = toGpsFix({ coords: { latitude: 41.8, longitude: -87.6, accuracy: 12.34 }, timestamp: Date.parse('2026-12-12T20:00:00.123Z') });
  assert.deepEqual(g, { latitude: 41.8, longitude: -87.6, accuracyMeters: 12.3, capturedAt: '2026-12-12T20:00:00Z' });
  for (const acc of [0, -1, 10_001, null]) assert.throws(() => toGpsFix({ coords: { latitude: 1, longitude: 1, accuracy: acc }, timestamp: 0 }));
});
