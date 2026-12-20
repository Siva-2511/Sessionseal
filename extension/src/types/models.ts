export type SiteMode = 'off' | 'sealed' | 'bound' | 'error';

export type ErrorCode =
  | 'SS-E001' // Helper not installed or unreachable
  | 'SS-E002' // Helper hash mismatch
  | 'SS-E003' // OS user verification cancelled or failed
  | 'SS-E004' // TPM unavailable; software key fallback active
  | 'SS-E005' // Vault decryption failed (tampered or wrong machine)
  | 'SS-E006' // DBSC registration rejected by server
  | 'SS-E007' // DBSC challenge/refresh failed
  | 'SS-E008' // Invalid or untrusted DBSC header
  | 'SS-E009' // Native messaging schema validation error
  | 'SS-E010'; // Private window excluded by policy

export interface SealedCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'strict' | 'lax' | 'none';
  expiresAt?: number; // Unix epoch ms; undefined = session cookie
  hostOnly: boolean;
}

export interface EncryptedVaultEntry {
  version: 1;
  alg: 'AES-256-GCM';
  kdf: 'HKDF-SHA-256';
  iv: string; // base64, 12 bytes
  ciphertext: string; // base64 (includes 16-byte GCM tag)
  aad: string; // base64 of `${origin}|${cookieStoreId}|${cookieName}`
  updatedAt: number;
}

export interface SiteProtectionState {
  origin: string;
  cookieStoreId: string;
  mode: SiteMode;
  errorCode?: ErrorCode;
  errorMessage?: string;
  dbscSessionId?: string;
  hardwareBacked: boolean;
  updatedAt: number;
}

export type NativeRequest =
  | { op: 'ping' }
  | { op: 'create_key'; site: string; container: string }
  | { op: 'sign_challenge'; keyHandle: string; challengeB64: string }
  | { op: 'wrap_dek'; dekB64: string }
  | { op: 'unwrap_dek'; wrappedDekB64: string }
  | { op: 'delete_key'; keyHandle: string };

export type NativeResponse =
  | { ok: true; op: 'ping'; hardwareBacked: boolean; version: string }
  | { ok: true; op: 'create_key'; keyHandle: string; publicKeyJwk: JsonWebKey; hardwareBacked: boolean }
  | { ok: true; op: 'sign_challenge'; signatureB64: string }
  | { ok: true; op: 'wrap_dek'; wrappedDekB64: string; hardwareBacked: boolean }
  | { ok: true; op: 'unwrap_dek'; dekB64: string; hardwareBacked: boolean }
  | { ok: true; op: 'delete_key' }
  | { ok: false; errorCode: ErrorCode; message: string };
