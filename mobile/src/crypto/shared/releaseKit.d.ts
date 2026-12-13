/** Types for the byte-identical copy of backend/src/releaseKit.js (UMD). Only what the app uses. */
export interface VendorKey { publicKeyJwk: JsonWebKey; mlKemPublicKey?: string }
export interface ReleaseKitView { condition: string; oracleShares: unknown[]; [k: string]: unknown }
export interface PartyKeyRecords { vendor: Record<string, unknown>; charity: Record<string, unknown>; [k: string]: unknown }
declare const Kit: {
  relockCharityHalf(input: { kit: ReleaseKitView; charityPrivateKeyJwk: JsonWebKey; vendorKey: VendorKey }): Promise<Record<string, unknown>>;
  verifyPartyKeys(keys: PartyKeyRecords, opts: { need: { id: string; vendorAddress: string }; network: string }): Promise<{ vendor: { keyId: string; address: string }; charity: { keyId: string; address: string }; postQuantum: boolean }>;
  openShare(share: unknown, key: JsonWebKey, opts: { recipient: string; condition: string }): Promise<{ v: number; threshold: number; x: number; y: string }>;
};
export default Kit;
