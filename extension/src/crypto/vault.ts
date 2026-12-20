import type { EncryptedVaultEntry, SealedCookie } from '../types/models';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Generates a fresh 256-bit Data Encryption Key (DEK) for the vault.
 * Caller must zeroize the buffer after wrapping and importing.
 */
export function generateVaultDek(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

/**
 * Imports a raw 256-bit DEK into a non-extractable WebCrypto HKDF key
 * and immediately zeroizes the raw Uint8Array in memory.
 */
export async function importNonExtractableMasterKey(rawDek: Uint8Array): Promise<CryptoKey> {
  try {
    return await crypto.subtle.importKey(
      'raw',
      rawDek as BufferSource,
      { name: 'HKDF' },
      false, // non-extractable: raw key bytes cannot be exported via WebCrypto
      ['deriveKey']
    );
  } finally {
    rawDek.fill(0);
  }
}

/**
 * Zeroizes a Uint8Array in place.
 */
export function zeroize(buf: Uint8Array): void {
  buf.fill(0);
}

/**
 * Derives a domain-separated AES-256-GCM subkey for (origin, cookieStoreId)
 * using HKDF-SHA-256 from a non-extractable master CryptoKey (or raw Uint8Array for tests).
 */
async function deriveSubkey(
  masterKey: CryptoKey | Uint8Array,
  origin: string,
  cookieStoreId: string
): Promise<CryptoKey> {
  const ikm =
    masterKey instanceof Uint8Array
      ? await crypto.subtle.importKey('raw', masterKey as BufferSource, { name: 'HKDF' }, false, ['deriveKey'])
      : masterKey;

  const info = textEncoder.encode(`sessionseal:v1:${origin}:${cookieStoreId}`);
  const salt = textEncoder.encode('SessionSeal-Vault-HKDF-Salt-v1');

  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info,
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypts a single SealedCookie using AES-256-GCM with:
 * - 96-bit random IV
 * - HKDF-SHA-256 subkey bound to (origin, cookieStoreId)
 * - AAD binding (origin, cookieStoreId, cookie.name) to prevent entry swapping
 */
export async function encryptCookieEntry(
  masterKey: CryptoKey | Uint8Array,
  origin: string,
  cookieStoreId: string,
  cookie: SealedCookie
): Promise<EncryptedVaultEntry> {
  const subkey = await deriveSubkey(masterKey, origin, cookieStoreId);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aadString = `${origin}|${cookieStoreId}|${cookie.name}`;
  const aadBytes = textEncoder.encode(aadString);
  const plaintext = textEncoder.encode(JSON.stringify(cookie));

  const cipherBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: aadBytes,
      tagLength: 128,
    },
    subkey,
    plaintext
  );

  return {
    version: 1,
    alg: 'AES-256-GCM',
    kdf: 'HKDF-SHA-256',
    iv: toBase64(iv),
    ciphertext: toBase64(new Uint8Array(cipherBuffer)),
    aad: toBase64(aadBytes),
    updatedAt: Date.now(),
  };
}

/**
 * Decrypts an EncryptedVaultEntry and verifies its AAD matches the expected
 * (origin, cookieStoreId, cookieName). Throws on tampering or wrong key.
 */
export async function decryptCookieEntry(
  masterKey: CryptoKey | Uint8Array,
  origin: string,
  cookieStoreId: string,
  expectedCookieName: string,
  entry: EncryptedVaultEntry
): Promise<SealedCookie> {
  const expectedAad = `${origin}|${cookieStoreId}|${expectedCookieName}`;
  const expectedAadBytes = textEncoder.encode(expectedAad);
  if (entry.aad !== toBase64(expectedAadBytes)) {
    throw new Error('SS-E005: Vault entry AAD mismatch (possible tampering)');
  }

  const subkey = await deriveSubkey(masterKey, origin, cookieStoreId);
  const iv = fromBase64(entry.iv);
  const ciphertext = fromBase64(entry.ciphertext);

  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: expectedAadBytes,
      tagLength: 128,
    },
    subkey,
    ciphertext
  );

  return JSON.parse(textDecoder.decode(plainBuffer)) as SealedCookie;
}
