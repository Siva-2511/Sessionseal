import browser from 'webextension-polyfill';
import type { SiteProtectionState } from '../types/models';

interface DashboardData {
  current: SiteProtectionState;
  protectedSites: SiteProtectionState[];
  totalSealedCookies: number;
  vaultUnlocked: boolean;
  hardwareBacked: boolean;
}

const badgeEl = document.getElementById('status-badge')!;
const originEl = document.getElementById('site-origin')!;
const hwEl = document.getElementById('hw-status')!;
const errorBoxEl = document.getElementById('error-box')!;
const errorCodeEl = document.getElementById('error-code')!;
const errorMsgEl = document.getElementById('error-msg')!;
const toggleBtn = document.getElementById('toggle-btn') as HTMLButtonElement;
const wipeBtn = document.getElementById('wipe-btn') as HTMLButtonElement;
const lockBtn = document.getElementById('lock-btn') as HTMLButtonElement;
const exportBtn = document.getElementById('export-btn') as HTMLButtonElement;
const statSitesEl = document.getElementById('stat-sites')!;
const statCookiesEl = document.getElementById('stat-cookies')!;
const sitesListEl = document.getElementById('sites-list')!;

let currentOrigin = '';
let currentStoreId = 'firefox-default';
let currentState: SiteProtectionState | null = null;
let isVaultUnlocked = false;

function renderDashboard(data: DashboardData): void {
  const state = data.current;
  currentState = state;
  isVaultUnlocked = data.vaultUnlocked;

  originEl.textContent = state.origin;
  badgeEl.className = `badge badge-${state.mode}`;
  badgeEl.textContent = state.mode.toUpperCase();
  hwEl.textContent = data.hardwareBacked
    ? 'Hardware-backed (TPM 2.0)'
    : 'Windows DPAPI (Software fallback)';

  lockBtn.textContent = data.vaultUnlocked ? '🔓 Unlocked' : '🔒 Locked';
  lockBtn.classList.toggle('locked', !data.vaultUnlocked);

  if (state.mode === 'error' && state.errorCode) {
    errorBoxEl.classList.remove('hidden');
    errorCodeEl.textContent = `${state.errorCode}: `;
    errorMsgEl.textContent = state.errorMessage ?? 'Protection error';
  } else {
    errorBoxEl.classList.add('hidden');
  }

  if (state.mode === 'sealed') {
    toggleBtn.textContent = 'Pause Sealing';
    wipeBtn.classList.remove('hidden');
  } else {
    toggleBtn.textContent = 'Protect this site';
    wipeBtn.classList.add('hidden');
  }

  statSitesEl.textContent = String(data.protectedSites.length);
  statCookiesEl.textContent = String(data.totalSealedCookies);

  sitesListEl.innerHTML = '';
  if (data.protectedSites.length === 0) {
    const li = document.createElement('li');
    li.className = 'empty-msg';
    li.textContent = 'No sites protected yet.';
    sitesListEl.appendChild(li);
  } else {
    for (const s of data.protectedSites) {
      const li = document.createElement('li');
      li.className = 'site-item';
      const label = document.createElement('span');
      label.textContent = s.origin;
      const rmBtn = document.createElement('button');
      rmBtn.className = 'site-item-remove';
      rmBtn.textContent = 'Remove';
      rmBtn.addEventListener('click', async () => {
        await browser.runtime.sendMessage({
          type: 'remove_site',
          origin: s.origin,
          cookieStoreId: s.cookieStoreId,
        });
        await refresh();
      });
      li.appendChild(label);
      li.appendChild(rmBtn);
      sitesListEl.appendChild(li);
    }
  }
}

async function refresh(): Promise<void> {
  if (!currentOrigin) return;
  const data = (await browser.runtime.sendMessage({
    type: 'get_dashboard',
    origin: currentOrigin,
    cookieStoreId: currentStoreId,
  })) as DashboardData;
  renderDashboard(data);
}

async function init(): Promise<void> {
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  const tab = tabs[0];
  if (!tab?.url || !tab.url.startsWith('http')) {
    originEl.textContent = 'Unsupported page';
    toggleBtn.disabled = true;
    return;
  }

  const url = new URL(tab.url);
  currentOrigin = url.origin;
  currentStoreId = tab.cookieStoreId ?? 'firefox-default';
  await refresh();
}

toggleBtn.addEventListener('click', async () => {
  if (!currentOrigin) return;
  const nextMode = currentState?.mode === 'sealed' ? 'off' : 'sealed';
  await browser.runtime.sendMessage({
    type: 'set_mode',
    origin: currentOrigin,
    cookieStoreId: currentStoreId,
    mode: nextMode,
  });
  await refresh();
});

wipeBtn.addEventListener('click', async () => {
  if (!currentOrigin) return;
  await browser.runtime.sendMessage({
    type: 'remove_site',
    origin: currentOrigin,
    cookieStoreId: currentStoreId,
  });
  await refresh();
});

lockBtn.addEventListener('click', async () => {
  await browser.runtime.sendMessage({
    type: isVaultUnlocked ? 'lock_vault' : 'unlock_vault',
  });
  await refresh();
});

exportBtn.addEventListener('click', async () => {
  const logs = await browser.runtime.sendMessage({ type: 'export_diagnostics' });
  const blob = new Blob([JSON.stringify(logs, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sessionseal-diagnostics-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
});

void init();
