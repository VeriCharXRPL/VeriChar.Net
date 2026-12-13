/**
 * Thin device adapters (camera, file picker, files, location, links). Everything privacy-relevant is decided here:
 * camera only (no gallery), exif:false, no editing, cache copies deleted right after hashing, foreground location only.
 */
import * as ImagePicker from 'expo-image-picker';
import * as DocumentPicker from 'expo-document-picker';
import * as Location from 'expo-location';
import * as Linking from 'expo-linking';
import { File } from 'expo-file-system';
import type { CaptureFile, FileIO } from '../security/evidence.ts';
import { toGpsFix } from '../security/evidence.ts';
import type { GpsFix } from '../security/proofHash.ts';

export const fileIO: FileIO = {
  readBytes: (uri) => new File(uri).bytes(),
  remove: (uri) => { const f = new File(uri); if (f.exists) f.delete(); },
};

/** Live camera photo (never the gallery). Returns null when cancelled or not allowed. */
export async function takePhoto(): Promise<CaptureFile | null> {
  const perm = await ImagePicker.requestCameraPermissionsAsync();
  if (!perm.granted) return null;
  const r = await ImagePicker.launchCameraAsync({ mediaTypes: ['images'], exif: false, allowsEditing: false, quality: 0.7, base64: false });
  const a = r.canceled ? null : r.assets[0];
  return a ? { uri: a.uri, type: a.mimeType ?? 'image/jpeg', size: a.fileSize ?? 0, width: a.width, height: a.height, lastModified: Date.now() } : null;
}

/** Pick a document (invoice, receipt...). Copied to cache so the copy can be deleted after hashing. */
export async function pickFile(): Promise<CaptureFile | null> {
  const r = await DocumentPicker.getDocumentAsync({ copyToCacheDirectory: true, multiple: false });
  const a = r.canceled ? null : r.assets[0];
  return a ? { uri: a.uri, type: a.mimeType ?? 'application/octet-stream', size: a.size ?? 0 } : null;
}

/** One fresh, foreground, high-accuracy fix. Never cached, never shown. */
export async function currentFix(): Promise<GpsFix | null> {
  const perm = await Location.requestForegroundPermissionsAsync();
  if (!perm.granted) return null;
  const p = await Location.getCurrentPositionAsync({ accuracy: Location.Accuracy.High });
  return toGpsFix(p);
}

export const openUrl = async (url: string) => { await Linking.openURL(url); };
