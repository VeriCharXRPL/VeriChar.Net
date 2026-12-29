/**
 * Android & iOS file export, save-to-files, printable PDF, and JSON import helpers.
 * Uses Expo SDK 58 expo-file-system (Directory.pickDirectoryAsync for Android SAF),
 * expo-print (system print dialog & PDF generation), expo-document-picker (JSON import),
 * and React Native Share (share sheet). Temp cache files are always deleted immediately.
 */
import { Share } from 'react-native';
import * as DocumentPicker from 'expo-document-picker';
import { Directory, File } from 'expo-file-system';
import * as Print from 'expo-print';
import { MAX_JSON_IMPORT_BYTES, sanitizeExportFilename } from '../shared/vendorJson.ts';

export async function shareTextExport(filename: string, content: string): Promise<void> {
  await Share.share({ title: sanitizeExportFilename(filename), message: content });
}

export async function saveFileToDevice(
  filename: string,
  content: string | Uint8Array,
  mimeType: string,
): Promise<{ saved: true; uri: string } | { saved: false; cancelled: boolean; error?: string }> {
  try {
    const safeFilename = sanitizeExportFilename(filename);
    const dir = await Directory.pickDirectoryAsync();
    const file = dir.createFile(safeFilename, mimeType);
    file.write(content);
    return { saved: true, uri: file.uri };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (/cancel/i.test(msg)) return { saved: false, cancelled: true };
    return { saved: false, cancelled: false, error: msg };
  }
}

export async function printHtmlDocument(html: string): Promise<void> {
  await Print.printAsync({ html });
}

export async function savePrintablePdfToDevice(
  filename: string,
  html: string,
): Promise<{ saved: true; uri: string } | { saved: false; cancelled: boolean; error?: string }> {
  let tempFile: File | null = null;
  try {
    const { uri } = await Print.printToFileAsync({ html });
    tempFile = new File(uri);
    const bytes = await tempFile.bytes();
    return await saveFileToDevice(sanitizeExportFilename(filename), bytes, 'application/pdf');
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (/cancel/i.test(msg)) return { saved: false, cancelled: true };
    return { saved: false, cancelled: false, error: msg };
  } finally {
    try {
      if (tempFile && tempFile.exists) tempFile.delete();
    } catch {
      // ignore temp cleanup failure
    }
  }
}

export async function pickJsonTextFile(): Promise<
  { ok: true; name: string; text: string } | { ok: false; cancelled: boolean; error?: string }
> {
  const picked = await DocumentPicker.getDocumentAsync({
    type: ['application/json', 'text/plain', '*/*'],
    multiple: false,
    copyToCacheDirectory: true,
  });
  if (picked.canceled || !picked.assets[0]) {
    return { ok: false, cancelled: true };
  }
  const asset = picked.assets[0];
  const file = new File(asset.uri);
  try {
    if (asset.size != null && asset.size > MAX_JSON_IMPORT_BYTES) {
      return { ok: false, cancelled: false, error: 'That JSON file is too large (max 256 KB).' };
    }
    // The picker may omit the size. Always check the actual file before reading its contents.
    const info = file.info();
    if (!info.exists) return { ok: false, cancelled: false, error: 'Could not read that file.' };
    const size = info.size;
    if (typeof size !== 'number' || !Number.isFinite(size) || size < 0) {
      return { ok: false, cancelled: false, error: 'Could not read that file.' };
    }
    if (size > MAX_JSON_IMPORT_BYTES) {
      return { ok: false, cancelled: false, error: 'That JSON file is too large (max 256 KB).' };
    }
    const text = await file.text();
    return { ok: true, name: asset.name ?? 'import.json', text };
  } catch {
    return { ok: false, cancelled: false, error: 'Could not read that file.' };
  } finally {
    try {
      if (file.exists) file.delete();
    } catch {
      // ignore temp cleanup failure
    }
  }
}
