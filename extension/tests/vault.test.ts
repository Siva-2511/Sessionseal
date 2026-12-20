import { describe, expect, it } from 'vitest';
import { decryptCookieEntry, encryptCookieEntry, generateVaultDek } from '../src/crypto/vault';
import type { SealedCookie } from '../src/types/models';

describe('Vault AES-256-GCM + HKDF-SHA-256 + AAD', () => {
  const sampleCookie: SealedCookie = {
    name: '__Host-session',
    value: 'super-secret-token-123',
    domain: 'example.com',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
    hostOnly: true,
  };

  it('encrypts and decrypts a cookie with matching origin, container, and name', async () => {
    const dek = generateVaultDek();
    const entry = await encryptCookieEntry(dek, 'https://example.com', 'firefox-default', sampleCookie);

    expect(entry.alg).toBe('AES-256-GCM');
    expect(entry.kdf).toBe('HKDF-SHA-256');
    expect(entry.ciphertext).not.toContain('super-secret-token-123');

    const decrypted = await decryptCookieEntry(
      dek,
      'https://example.com',
      'firefox-default',
      '__Host-session',
      entry
    );
    expect(decrypted).toEqual(sampleCookie);
  });

  it('rejects decryption if entry is transplanted to another origin (AAD/HKDF binding)', async () => {
    const dek = generateVaultDek();
    const entry = await encryptCookieEntry(dek, 'https://example.com', 'firefox-default', sampleCookie);

    await expect(
      decryptCookieEntry(dek, 'https://evil.com', 'firefox-default', '__Host-session', entry)
    ).rejects.toThrow();
  });

  it('rejects decryption with a wrong DEK', async () => {
    const dek1 = generateVaultDek();
    const dek2 = generateVaultDek();
    const entry = await encryptCookieEntry(dek1, 'https://example.com', 'firefox-default', sampleCookie);

    await expect(
      decryptCookieEntry(dek2, 'https://example.com', 'firefox-default', '__Host-session', entry)
    ).rejects.toThrow();
  });
});
