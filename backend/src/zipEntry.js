'use strict';

/**
 * Minimal reader for a ZIP archive that holds one data file, such as the IRS bulk
 * downloads (data-download-pub78.zip, data-download-revocation.zip). No dependency.
 *
 * Format: PKWARE APPNOTE.TXT. The End of Central Directory record (0x06054b50) points at
 * the central directory (0x02014b50 per entry), whose sizes and CRC-32 are authoritative
 * even when the local header (0x04034b50) defers them to a data descriptor.
 *
 * Fail-closed: anything other than exactly one stored (0) or deflated (8) file entry, an
 * encrypted entry, ZIP64, a size over the cap, or a CRC-32 / size mismatch after
 * inflating throws ZipEntryError. The caller streams the inflated bytes; the archive is
 * held in memory (the IRS archives are tens of megabytes).
 */

const zlib = require('node:zlib');
const { Readable } = require('node:stream');

const EOCD_SIGNATURE = 0x06054b50;
const CENTRAL_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const DEFAULT_MAX_UNCOMPRESSED = 1024 * 1024 * 1024;

class ZipEntryError extends Error {
  constructor(code) {
    super(code);
    this.name = 'ZipEntryError';
    this.code = code;
  }
}

function findEocd(buffer) {
  // The EOCD is 22 bytes plus an optional comment of at most 65,535 bytes.
  const stop = Math.max(0, buffer.length - 22 - 0xffff);
  for (let offset = buffer.length - 22; offset >= stop; offset -= 1) {
    if (buffer.readUInt32LE(offset) === EOCD_SIGNATURE) return offset;
  }
  throw new ZipEntryError('zip_eocd_not_found');
}

/**
 * Locate the single file entry.
 * @param {Buffer} buffer the whole archive
 * @returns {{ name: string, method: number, compressedSize: number, uncompressedSize: number,
 *   crc32: number, dataOffset: number }}
 */
function readSingleEntry(buffer, { maxUncompressed = DEFAULT_MAX_UNCOMPRESSED } = {}) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 22) throw new ZipEntryError('zip_too_small');
  const eocd = findEocd(buffer);
  const entryCount = buffer.readUInt16LE(eocd + 10);
  const centralSize = buffer.readUInt32LE(eocd + 12);
  const centralOffset = buffer.readUInt32LE(eocd + 16);
  if (entryCount === 0xffff || centralOffset === 0xffffffff) throw new ZipEntryError('zip64_not_supported');
  if (centralOffset + centralSize > eocd) throw new ZipEntryError('zip_central_directory_invalid');

  const files = [];
  let offset = centralOffset;
  for (let i = 0; i < entryCount; i += 1) {
    if (offset + 46 > buffer.length || buffer.readUInt32LE(offset) !== CENTRAL_SIGNATURE) {
      throw new ZipEntryError('zip_central_directory_invalid');
    }
    const flags = buffer.readUInt16LE(offset + 8);
    const method = buffer.readUInt16LE(offset + 10);
    const crc32 = buffer.readUInt32LE(offset + 16);
    const compressedSize = buffer.readUInt32LE(offset + 20);
    const uncompressedSize = buffer.readUInt32LE(offset + 24);
    const nameLength = buffer.readUInt16LE(offset + 28);
    const extraLength = buffer.readUInt16LE(offset + 30);
    const commentLength = buffer.readUInt16LE(offset + 32);
    const localOffset = buffer.readUInt32LE(offset + 42);
    const name = buffer.toString('utf8', offset + 46, offset + 46 + nameLength);
    offset += 46 + nameLength + extraLength + commentLength;
    if (name.endsWith('/')) continue; // directory entry
    if (flags & 0x1) throw new ZipEntryError('zip_encrypted_not_supported');
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localOffset === 0xffffffff) {
      throw new ZipEntryError('zip64_not_supported');
    }
    files.push({ name, method, crc32, compressedSize, uncompressedSize, localOffset });
  }
  if (files.length !== 1) throw new ZipEntryError('zip_expected_one_file');
  const entry = files[0];
  if (entry.method !== 0 && entry.method !== 8) throw new ZipEntryError('zip_method_not_supported');
  if (entry.uncompressedSize > maxUncompressed) throw new ZipEntryError('zip_entry_too_large');
  const local = entry.localOffset;
  if (local + 30 > buffer.length || buffer.readUInt32LE(local) !== LOCAL_SIGNATURE) {
    throw new ZipEntryError('zip_local_header_invalid');
  }
  const dataOffset = local + 30 + buffer.readUInt16LE(local + 26) + buffer.readUInt16LE(local + 28);
  if (dataOffset + entry.compressedSize > buffer.length) throw new ZipEntryError('zip_truncated');
  return {
    name: entry.name,
    method: entry.method,
    compressedSize: entry.compressedSize,
    uncompressedSize: entry.uncompressedSize,
    crc32: entry.crc32,
    dataOffset,
  };
}

/**
 * Stream the single file's bytes. The stream errors with zip_crc_mismatch or
 * zip_size_mismatch if the inflated data does not match the central directory.
 * Nothing is inflated until the stream is read, so an error can never fire before the
 * consumer is attached (which would otherwise be an uncaught stream error).
 * @returns {{ entry: object, stream: import('node:stream').Readable }}
 */
function openSingleEntryStream(buffer, options) {
  const entry = readSingleEntry(buffer, options);
  const compressed = buffer.subarray(entry.dataOffset, entry.dataOffset + entry.compressedSize);
  async function* verifiedChunks() {
    let crc = 0;
    let size = 0;
    const check = (chunk) => {
      crc = zlib.crc32(chunk, crc);
      size += chunk.length;
      if (size > entry.uncompressedSize) throw new ZipEntryError('zip_size_mismatch');
    };
    if (entry.method === 8) {
      const inflate = zlib.createInflateRaw();
      inflate.end(compressed);
      try {
        for await (const chunk of inflate) {
          check(chunk);
          yield chunk;
        }
      } catch (error) {
        inflate.destroy();
        throw error instanceof ZipEntryError ? error : new ZipEntryError('zip_inflate_failed');
      }
    } else {
      for (let offset = 0; offset < compressed.length; offset += 65536) {
        const chunk = compressed.subarray(offset, offset + 65536);
        check(chunk);
        yield chunk;
      }
    }
    if (size !== entry.uncompressedSize) throw new ZipEntryError('zip_size_mismatch');
    if ((crc >>> 0) !== (entry.crc32 >>> 0)) throw new ZipEntryError('zip_crc_mismatch');
  }
  return { entry, stream: Readable.from(verifiedChunks(), { objectMode: false }) };
}

const READ_CHUNK = 64 * 1024;

async function readAt(handle, position, length) {
  const buf = Buffer.alloc(length);
  let got = 0;
  while (got < length) {
    const { bytesRead } = await handle.read(buf, got, length - got, position + got);
    if (bytesRead === 0) break;
    got += bytesRead;
  }
  return got === length ? buf : buf.subarray(0, got);
}

/**
 * Same checks as readSingleEntry, but the archive stays on disk: only the End of Central
 * Directory (at most 22 + 65,535 bytes), the central directory, and the local header are read.
 */
async function readSingleEntryFromFile(handle, size, { maxUncompressed = DEFAULT_MAX_UNCOMPRESSED } = {}) {
  if (size < 22) throw new ZipEntryError('zip_too_small');
  const tailLength = Math.min(size, 22 + 0xffff);
  const tailStart = size - tailLength;
  const tail = await readAt(handle, tailStart, tailLength);
  if (tail.length !== tailLength) throw new ZipEntryError('zip_truncated');
  const eocdInTail = findEocd(tail);
  const eocd = tailStart + eocdInTail;
  const entryCount = tail.readUInt16LE(eocdInTail + 10);
  const centralSize = tail.readUInt32LE(eocdInTail + 12);
  const centralOffset = tail.readUInt32LE(eocdInTail + 16);
  if (entryCount === 0xffff || centralOffset === 0xffffffff) throw new ZipEntryError('zip64_not_supported');
  if (centralOffset + centralSize > eocd) throw new ZipEntryError('zip_central_directory_invalid');
  const central = await readAt(handle, centralOffset, centralSize);
  if (central.length !== centralSize) throw new ZipEntryError('zip_central_directory_invalid');

  const files = [];
  let offset = 0;
  for (let i = 0; i < entryCount; i += 1) {
    if (offset + 46 > central.length || central.readUInt32LE(offset) !== CENTRAL_SIGNATURE) {
      throw new ZipEntryError('zip_central_directory_invalid');
    }
    const flags = central.readUInt16LE(offset + 8);
    const method = central.readUInt16LE(offset + 10);
    const crc32 = central.readUInt32LE(offset + 16);
    const compressedSize = central.readUInt32LE(offset + 20);
    const uncompressedSize = central.readUInt32LE(offset + 24);
    const nameLength = central.readUInt16LE(offset + 28);
    const extraLength = central.readUInt16LE(offset + 30);
    const commentLength = central.readUInt16LE(offset + 32);
    const localOffset = central.readUInt32LE(offset + 42);
    const name = central.toString('utf8', offset + 46, offset + 46 + nameLength);
    offset += 46 + nameLength + extraLength + commentLength;
    if (name.endsWith('/')) continue; // directory entry
    if (flags & 0x1) throw new ZipEntryError('zip_encrypted_not_supported');
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localOffset === 0xffffffff) {
      throw new ZipEntryError('zip64_not_supported');
    }
    files.push({ name, method, crc32, compressedSize, uncompressedSize, localOffset });
  }
  if (files.length !== 1) throw new ZipEntryError('zip_expected_one_file');
  const entry = files[0];
  if (entry.method !== 0 && entry.method !== 8) throw new ZipEntryError('zip_method_not_supported');
  if (entry.uncompressedSize > maxUncompressed) throw new ZipEntryError('zip_entry_too_large');
  const local = entry.localOffset;
  if (local + 30 > size) throw new ZipEntryError('zip_local_header_invalid');
  const header = await readAt(handle, local, 30);
  if (header.length !== 30 || header.readUInt32LE(0) !== LOCAL_SIGNATURE) {
    throw new ZipEntryError('zip_local_header_invalid');
  }
  const dataOffset = local + 30 + header.readUInt16LE(26) + header.readUInt16LE(28);
  if (dataOffset + entry.compressedSize > size) throw new ZipEntryError('zip_truncated');
  return {
    name: entry.name,
    method: entry.method,
    compressedSize: entry.compressedSize,
    uncompressedSize: entry.uncompressedSize,
    crc32: entry.crc32,
    dataOffset,
  };
}

/** Read a byte range of the open file in READ_CHUNK pieces. */
async function* fileRange(handle, start, length) {
  let position = start;
  let left = length;
  while (left > 0) {
    const want = Math.min(READ_CHUNK, left);
    const chunk = await readAt(handle, position, want);
    if (chunk.length === 0) throw new ZipEntryError('zip_truncated');
    position += chunk.length;
    left -= chunk.length;
    yield chunk;
  }
}

/**
 * Stream the single file's bytes from an archive on disk, with the same CRC-32 and size checks
 * as openSingleEntryStream. The file handle stays open; the caller closes it.
 * @returns {Promise<{ entry: object, stream: import('node:stream').Readable }>}
 */
async function openSingleEntryFileStream(handle, size, options) {
  const entry = await readSingleEntryFromFile(handle, size, options);
  async function* verifiedChunks() {
    let crc = 0;
    let inflated = 0;
    const check = (chunk) => {
      crc = zlib.crc32(chunk, crc);
      inflated += chunk.length;
      if (inflated > entry.uncompressedSize) throw new ZipEntryError('zip_size_mismatch');
    };
    const compressed = fileRange(handle, entry.dataOffset, entry.compressedSize);
    if (entry.method === 8) {
      const inflate = zlib.createInflateRaw();
      // Feed compressed bytes as the inflater asks for them (backpressure), never all at once.
      const pump = (async () => {
        try {
          for await (const chunk of compressed) {
            if (!inflate.write(chunk)) {
              // Resume on drain, or stop waiting if the reader destroyed the inflater first.
              await new Promise((resolve) => {
                const done = () => { inflate.off('drain', done); inflate.off('close', done); inflate.off('error', done); resolve(); };
                inflate.once('drain', done); inflate.once('close', done); inflate.once('error', done);
              });
              if (inflate.destroyed) return;
            }
          }
          inflate.end();
        } catch (error) {
          inflate.destroy(error instanceof Error ? error : new Error('zip_inflate_failed'));
        }
      })();
      try {
        for await (const chunk of inflate) {
          check(chunk);
          yield chunk;
        }
      } catch (error) {
        inflate.destroy();
        throw error instanceof ZipEntryError ? error : new ZipEntryError('zip_inflate_failed');
      } finally {
        await pump;
      }
    } else {
      for await (const chunk of compressed) {
        check(chunk);
        yield chunk;
      }
    }
    if (inflated !== entry.uncompressedSize) throw new ZipEntryError('zip_size_mismatch');
    if ((crc >>> 0) !== (entry.crc32 >>> 0)) throw new ZipEntryError('zip_crc_mismatch');
  }
  return { entry, stream: Readable.from(verifiedChunks(), { objectMode: false }) };
}

module.exports = {
  ZipEntryError, readSingleEntry, openSingleEntryStream, readSingleEntryFromFile, openSingleEntryFileStream,
};
