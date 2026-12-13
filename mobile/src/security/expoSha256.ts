import * as Crypto from 'expo-crypto';
import type { Sha256Fn } from './proofHash.ts';

/** On-device SHA-256 (native, no network). Registered once at startup with setSha256Provider(). */
export const expoSha256: Sha256Fn = (bytes) => Crypto.digest(Crypto.CryptoDigestAlgorithm.SHA256, bytes as unknown as ArrayBuffer);
