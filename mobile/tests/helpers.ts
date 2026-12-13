export const UUID_A = '3f1c2a9e-8b7d-4c6a-9e51-2d4f6a8b0c1d';
export const UUID_B = 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d';
export const HASH_A = 'a'.repeat(64);
export const TOKEN = 'vcas_' + '0123456789abcdef'.repeat(4);
// Synthetic, non-functional fixtures (never a real seed): same SHAPE as an XRPL family seed / a BIP-39 test phrase.
export const FAKE_SEED = 's' + 'EdTM1uX8pu2do5XvTnutH6HsouMa'; // 29 chars, base58 alphabet
export const FAKE_SEED_SECP = 's' + 'nM4Pq7RtVw2Xy3Zb5Cd6Ef8Gh9Jk';
export const FAKE_MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
export const GOOD_ENV = { EXPO_PUBLIC_NETWORK: 'testnet', EXPO_PUBLIC_API_BASE_URL: 'https://api.verichar.net', APP_VARIANT: 'preview' };
export const LOCATION = {
  consent: { granted: true, version: 'verichar/location-photo-consent/v1', acceptedAt: '2026-12-12T20:00:00Z' },
  gps: { latitude: 41.8781, longitude: -87.6298, accuracyMeters: 12, capturedAt: '2026-12-12T20:01:00Z' },
  photoMetadataSha256: 'b'.repeat(64),
};
