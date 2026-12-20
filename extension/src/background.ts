import browser from 'webextension-polyfill';
import { parseSetCookieHeader, shouldInjectCookie } from './core/cookieScope';
import { parseDbscRegistrationHeader } from './core/dbsc';
import {
  decryptCookieEntry,
  encryptCookieEntry,
  generateVaultDek,
  importNonExtractableMasterKey,
  zeroize,
} from './crypto/vault';
import { sendNativeRequest } from './native/client';
import type {
  EncryptedVaultEntry,
  SealedCookie,
  SiteProtectionState,
} from './types/models';
import { logger } from './utils/logger';

const STORAGE_SITES_KEY = 'sessionseal_sites_v1';
const STORAGE_VAULT_KEY = 'sessionseal_vault_v1';
const STORAGE_WRAPPED_DEK_KEY = 'sessionseal_wrapped_dek_v1';

// Non-extractable WebCrypto HKDF master key (raw bytes are zeroized immediately on import)
let activeMasterKey: CryptoKey | null = null;
let hardwareBacked = false;

// Write-through in-memory caches to avoid storage.local.get on every HTTP request
let sitesCache: Record<string, SiteProtectionState> | null = null;
let vaultCache: Record<string, Record<string, EncryptedVaultEntry>> | null = null;

function siteKey(origin: string, cookieStoreId: string): string {
  return `${cookieStoreId}::${origin}`;
}

async function getSiteStates(): Promise<Record<string, SiteProtectionState>> {
  if (sitesCache) return sitesCache;
  const data = await browser.storage.local.get(STORAGE_SITES_KEY);
  sitesCache = (data[STORAGE_SITES_KEY] as Record<string, SiteProtectionState> | undefined) ?? {};
  return sitesCache;
}

async function saveSiteState(state: SiteProtectionState): Promise<void> {
  const all = await getSiteStates();
  all[siteKey(state.origin, state.cookieStoreId)] = state;
  await browser.storage.local.set({ [STORAGE_SITES_KEY]: all });
}

async function deleteSiteAndVault(origin: string, cookieStoreId: string): Promise<void> {
  const key = siteKey(origin, cookieStoreId);
  const all = await getSiteStates();
  delete all[key];
  await browser.storage.local.set({ [STORAGE_SITES_KEY]: all });

  const vault = await getVault();
  delete vault[key];
  await browser.storage.local.set({ [STORAGE_VAULT_KEY]: vault });
  logger.info('site_removed', { origin, cookieStoreId });
}

async function getVault(): Promise<Record<string, Record<string, EncryptedVaultEntry>>> {
  if (vaultCache) return vaultCache;
  const data = await browser.storage.local.get(STORAGE_VAULT_KEY);
  vaultCache =
    (data[STORAGE_VAULT_KEY] as Record<string, Record<string, EncryptedVaultEntry>> | undefined) ??
    {};
  return vaultCache;
}

async function saveVaultEntry(
  origin: string,
  cookieStoreId: string,
  cookieName: string,
  entry: EncryptedVaultEntry
): Promise<void> {
  const vault = await getVault();
  const key = siteKey(origin, cookieStoreId);
  if (!vault[key]) vault[key] = {};
  vault[key]![cookieName] = entry;
  await browser.storage.local.set({ [STORAGE_VAULT_KEY]: vault });
}

function lockVault(): void {
  activeMasterKey = null;
  logger.info('vault_locked');
}

async function ensureDekUnlocked(): Promise<CryptoKey | null> {
  if (activeMasterKey) return activeMasterKey;

  const stored = await browser.storage.local.get(STORAGE_WRAPPED_DEK_KEY);
  const wrappedDekB64 = stored[STORAGE_WRAPPED_DEK_KEY] as string | undefined;

  if (wrappedDekB64) {
    const res = await sendNativeRequest({ op: 'unwrap_dek', wrappedDekB64 });
    if (res.ok && res.op === 'unwrap_dek') {
      const bin = atob(res.dekB64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      activeMasterKey = await importNonExtractableMasterKey(bytes);
      hardwareBacked = res.hardwareBacked;
      return activeMasterKey;
    }
    logger.error('dek_unwrap_failed', { errorCode: res.ok ? 'SS-E009' : res.errorCode });
    return null;
  }

  // First-time initialization: generate 256-bit DEK, wrap via helper, then import non-extractable
  const newDek = generateVaultDek();
  let bin = '';
  for (let i = 0; i < newDek.length; i++) bin += String.fromCharCode(newDek[i]!);
  const wrapRes = await sendNativeRequest({ op: 'wrap_dek', dekB64: btoa(bin) });
  if (wrapRes.ok && wrapRes.op === 'wrap_dek') {
    await browser.storage.local.set({ [STORAGE_WRAPPED_DEK_KEY]: wrapRes.wrappedDekB64 });
    activeMasterKey = await importNonExtractableMasterKey(newDek);
    hardwareBacked = wrapRes.hardwareBacked;
    return activeMasterKey;
  }

  zeroize(newDek);
  logger.error('dek_wrap_failed', { errorCode: wrapRes.ok ? 'SS-E009' : wrapRes.errorCode });
  return null;
}

// Intercept responses: strip Set-Cookie in Sealed mode, detect DBSC headers
browser.webRequest.onHeadersReceived.addListener(
  async (details) => {
    if (details.incognito) return {};
    const url = new URL(details.url);
    const cookieStoreId = details.cookieStoreId ?? 'firefox-default';
    const states = await getSiteStates();
    const state = states[siteKey(url.origin, cookieStoreId)];

    if (!state || state.mode === 'off') return {};

    const headers = details.responseHeaders ?? [];

    // Check for DBSC registration header
    const dbscHeader = headers.find(
      (h) => h.name.toLowerCase() === 'sec-session-registration' && h.value
    );
    if (dbscHeader?.value) {
      const parsed = parseDbscRegistrationHeader(dbscHeader.value, url.origin);
      if (parsed) {
        logger.info('dbsc_registration_detected', { origin: url.origin });
      }
    }

    if (state.mode !== 'sealed') return {};

    const masterKey = await ensureDekUnlocked();
    if (!masterKey) {
      await saveSiteState({
        ...state,
        mode: 'error',
        errorCode: 'SS-E001',
        errorMessage: 'Helper unreachable; cannot seal cookies.',
        updatedAt: Date.now(),
      });
      return {};
    }

    const keptHeaders = [];
    for (const h of headers) {
      if (h.name.toLowerCase() === 'set-cookie' && h.value) {
        const parsed = parseSetCookieHeader(h.value, url);
        if (parsed) {
          const encrypted = await encryptCookieEntry(masterKey, url.origin, cookieStoreId, parsed);
          await saveVaultEntry(url.origin, cookieStoreId, parsed.name, encrypted);
          logger.info('cookie_sealed', { origin: url.origin, name: parsed.name });
        }
        // Strip Set-Cookie so Firefox never writes it to cookies.sqlite
        continue;
      }
      keptHeaders.push(h);
    }

    return { responseHeaders: keptHeaders };
  },
  { urls: ['<all_urls>'] },
  ['blocking', 'responseHeaders']
);

// Intercept outgoing requests: inject matching sealed cookies
browser.webRequest.onBeforeSendHeaders.addListener(
  async (details) => {
    if (details.incognito) return {};
    const url = new URL(details.url);
    const cookieStoreId = details.cookieStoreId ?? 'firefox-default';
    const states = await getSiteStates();
    const state = states[siteKey(url.origin, cookieStoreId)];

    if (!state || state.mode !== 'sealed') return {};

    const masterKey = await ensureDekUnlocked();
    if (!masterKey) return {};

    const vault = await getVault();
    const siteVault = vault[siteKey(url.origin, cookieStoreId)];
    if (!siteVault) return {};

    const matchingCookies: SealedCookie[] = [];
    for (const [cookieName, entry] of Object.entries(siteVault)) {
      try {
        const decrypted = await decryptCookieEntry(
          masterKey,
          url.origin,
          cookieStoreId,
          cookieName,
          entry
        );
        if (
          shouldInjectCookie(decrypted, {
            url,
            isTopLevelNavigation: details.type === 'main_frame',
            ...(details.originUrl ? { initiatorOrigin: details.originUrl } : {}),
          })
        ) {
          matchingCookies.push(decrypted);
        }
      } catch {
        logger.error('vault_decrypt_failed', { origin: url.origin, cookieName });
      }
    }

    if (matchingCookies.length === 0) return {};

    const cookieHeaderVal = matchingCookies.map((c) => `${c.name}=${c.value}`).join('; ');
    const headers = (details.requestHeaders ?? []).filter(
      (h) => h.name.toLowerCase() !== 'cookie'
    );
    headers.push({ name: 'Cookie', value: cookieHeaderVal });
    return { requestHeaders: headers };
  },
  { urls: ['<all_urls>'] },
  ['blocking', 'requestHeaders']
);

// Catch document.cookie writes in Sealed mode and remove them from Firefox store
browser.cookies.onChanged.addListener(async (changeInfo) => {
  if (changeInfo.removed) return;
  const cookie = changeInfo.cookie;
  const protocol = cookie.secure ? 'https:' : 'http:';
  const domain = cookie.domain.replace(/^\./, '');
  const origin = `${protocol}//${domain}`;
  const states = await getSiteStates();
  const state = states[siteKey(origin, cookie.storeId)];

  if (!state || state.mode !== 'sealed') return;

  const masterKey = await ensureDekUnlocked();
  if (!masterKey) return;

  const sealed: SealedCookie = {
    name: cookie.name,
    value: cookie.value,
    domain,
    path: cookie.path,
    secure: cookie.secure,
    httpOnly: cookie.httpOnly,
    sameSite:
      cookie.sameSite === 'strict'
        ? 'strict'
        : cookie.sameSite === 'no_restriction'
          ? 'none'
          : 'lax',
    hostOnly: cookie.hostOnly,
    ...(cookie.expirationDate ? { expiresAt: cookie.expirationDate * 1000 } : {}),
  };

  const encrypted = await encryptCookieEntry(masterKey, origin, cookie.storeId, sealed);
  await saveVaultEntry(origin, cookie.storeId, cookie.name, encrypted);

  await browser.cookies.remove({
    url: `${origin}${cookie.path}`,
    name: cookie.name,
    storeId: cookie.storeId,
  });
  logger.info('document_cookie_sealed', { origin, name: cookie.name });
});

// Popup & Dashboard message handler
browser.runtime.onMessage.addListener(async (msg: unknown) => {
  if (!msg || typeof msg !== 'object' || !('type' in msg)) return;
  const m = msg as {
    type: string;
    origin?: string;
    cookieStoreId?: string;
    mode?: 'off' | 'sealed';
  };

  if (m.type === 'get_dashboard' && m.origin && m.cookieStoreId) {
    const states = await getSiteStates();
    const vault = await getVault();
    const current = states[siteKey(m.origin, m.cookieStoreId)] ?? {
      origin: m.origin,
      cookieStoreId: m.cookieStoreId,
      mode: 'off' as const,
      hardwareBacked,
      updatedAt: Date.now(),
    };
    const protectedSites = Object.values(states).filter((s) => s.mode !== 'off');
    let totalSealedCookies = 0;
    for (const siteEntries of Object.values(vault)) {
      totalSealedCookies += Object.keys(siteEntries).length;
    }
    return {
      current,
      protectedSites,
      totalSealedCookies,
      vaultUnlocked: activeMasterKey !== null,
      hardwareBacked,
    };
  }

  if (m.type === 'set_mode' && m.origin && m.cookieStoreId && m.mode) {
    if (m.mode === 'sealed') {
      const masterKey = await ensureDekUnlocked();
      if (!masterKey) {
        const errState: SiteProtectionState = {
          origin: m.origin,
          cookieStoreId: m.cookieStoreId,
          mode: 'error',
          errorCode: 'SS-E001',
          errorMessage: 'Native helper unreachable. Install or start SessionSeal helper.',
          hardwareBacked: false,
          updatedAt: Date.now(),
        };
        await saveSiteState(errState);
        return errState;
      }
    }
    const next: SiteProtectionState = {
      origin: m.origin,
      cookieStoreId: m.cookieStoreId,
      mode: m.mode,
      hardwareBacked,
      updatedAt: Date.now(),
    };
    await saveSiteState(next);
    return next;
  }

  if (m.type === 'remove_site' && m.origin && m.cookieStoreId) {
    await deleteSiteAndVault(m.origin, m.cookieStoreId);
    return { ok: true };
  }

  if (m.type === 'lock_vault') {
    lockVault();
    return { unlocked: false };
  }

  if (m.type === 'unlock_vault') {
    const masterKey = await ensureDekUnlocked();
    return { unlocked: masterKey !== null, hardwareBacked };
  }

  if (m.type === 'export_diagnostics') {
    return logger.exportDiagnostics();
  }
});
