/**
 * BugSnap MCP — MV3 Background Service Worker (ES Module)
 *
 * Designed for zero MV3 idle-freeze data loss:
 * - Persists all redacted snaps and collector settings directly in chrome.storage.local.
 * - Uses strictly minimal permissions: activeTab, storage, scripting.
 * - Runs Zero-Leak local redaction before any storage or collector egress.
 */

import { redactBugBundle, verifyZeroLeak } from './vendor/redactor.mjs';
import { validateCollectorUrl } from './vendor/schema.mjs';

const STORAGE_KEYS = {
  LAST_SNAP: 'bugsnap_last_snap',
  SETTINGS: 'bugsnap_settings'
};

const DEFAULT_SETTINGS = {
  collectorUrl: 'http://127.0.0.1:4747/api/v1/snaps',
  collectorToken: '',
  includeWatermark: true
};

async function getSettings() {
  const stored = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
  return { ...DEFAULT_SETTINGS, ...(stored[STORAGE_KEYS.SETTINGS] || {}) };
}

async function saveSettings(partial) {
  const sanitized = { ...partial };
  if (sanitized.collectorUrl !== undefined && String(sanitized.collectorUrl).trim()) {
    sanitized.collectorUrl = validateCollectorUrl(String(sanitized.collectorUrl));
  }
  const next = { ...(await getSettings()), ...sanitized };
  await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: next });
  return next;
}

function isInjectableUrl(url) {
  if (typeof url !== 'string') return false;
  return url.startsWith('http://') || url.startsWith('https://');
}

async function armAndCaptureTab(tabId, overrides = {}) {
  const tab = await chrome.tabs.get(tabId);
  if (!isInjectableUrl(tab?.url)) {
    throw new Error('Open an http:// or https:// tab to capture console & network bugs.');
  }

  // 1. Ensure lightweight MAIN-world ring buffer hook is armed on this tab
  await chrome.scripting.executeScript({
    target: { tabId },
    world: 'MAIN',
    files: ['page-hook.js']
  });

  // 2. Read raw captured ring-buffer snapshot directly via structured clone
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    world: 'MAIN',
    func: () => (typeof window.__BUGSNAP_EXPORT__ === 'function' ? window.__BUGSNAP_EXPORT__() : null)
  });

  const rawSnapshot = results?.[0]?.result;
  if (!rawSnapshot) {
    throw new Error('Could not read snapshot from active tab.');
  }

  // 3. Apply optional title/notes overrides and run 100% local Zero-Leak redaction immediately
  const combined = {
    ...rawSnapshot,
    ...(overrides.title ? { title: overrides.title } : {}),
    ...(overrides.notes ? { notes: overrides.notes } : {})
  };
  const { redacted, report } = redactBugBundle(combined);
  const check = verifyZeroLeak(redacted);
  if (!check.clean) {
    throw new Error('Local Zero-Leak verification flagged residual secret material.');
  }

  await chrome.storage.local.set({ [STORAGE_KEYS.LAST_SNAP]: redacted });
  return { snap: redacted, report };
}

async function startElementPicker(tabId) {
  const tab = await chrome.tabs.get(tabId);
  if (!isInjectableUrl(tab?.url)) {
    throw new Error('Element picker requires an active http:// or https:// tab.');
  }
  await chrome.scripting.executeScript({
    target: { tabId },
    world: 'MAIN',
    files: ['page-hook.js']
  });
  await chrome.scripting.executeScript({
    target: { tabId },
    world: 'MAIN',
    func: () => {
      if (typeof window.__BUGSNAP_START_PICKER__ === 'function') {
        window.__BUGSNAP_START_PICKER__();
      }
    }
  });
  return { started: true };
}

async function pushSnapToCollector(bundle) {
  const settings = await getSettings();
  const collectorUrl = validateCollectorUrl(String(settings.collectorUrl || ''));
  const collectorToken = String(settings.collectorToken || '').trim();

  if (!collectorToken) {
    throw new Error('Collector Auth Token is required. Run `npm run start:collector` to get your local token.');
  }

  // Defense-in-depth: always re-redact and verify right before network egress
  const { redacted } = redactBugBundle(bundle);
  const check = verifyZeroLeak(redacted);
  if (!check.clean) {
    throw new Error('Blocked transmission: Zero-Leak check failed.');
  }

  const response = await fetch(collectorUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${collectorToken}`
    },
    body: JSON.stringify(redacted)
  });

  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(body?.error || `Collector returned HTTP ${response.status}`);
  }
  return body;
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    try {
      switch (message?.type) {
        case 'GET_STATE': {
          const stored = await chrome.storage.local.get(STORAGE_KEYS.LAST_SNAP);
          const settings = await getSettings();
          sendResponse({
            ok: true,
            snap: stored[STORAGE_KEYS.LAST_SNAP] || null,
            settings
          });
          return;
        }

        case 'ARM_AND_CAPTURE': {
          const result = await armAndCaptureTab(message.tabId, message.overrides || {});
          sendResponse({ ok: true, ...result });
          return;
        }

        case 'START_PICKER': {
          const result = await startElementPicker(message.tabId);
          sendResponse({ ok: true, ...result });
          return;
        }

        case 'CLEAR_CAPTURE': {
          await chrome.storage.local.remove(STORAGE_KEYS.LAST_SNAP);
          if (message.tabId) {
            try {
              const tab = await chrome.tabs.get(message.tabId);
              if (isInjectableUrl(tab?.url)) {
                await chrome.scripting.executeScript({
                  target: { tabId: message.tabId },
                  world: 'MAIN',
                  func: () => {
                    if (typeof window.__BUGSNAP_CLEAR__ === 'function') window.__BUGSNAP_CLEAR__();
                  }
                });
              }
            } catch {
              // ignore non-injectable tab
            }
          }
          sendResponse({ ok: true });
          return;
        }

        case 'SAVE_SETTINGS': {
          const settings = await saveSettings(message.settings || {});
          sendResponse({ ok: true, settings });
          return;
        }

        case 'PUSH_TO_COLLECTOR': {
          const stored = await chrome.storage.local.get(STORAGE_KEYS.LAST_SNAP);
          const snap = message.snap || stored[STORAGE_KEYS.LAST_SNAP];
          if (!snap) {
            throw new Error('No captured bug bundle yet. Click Capture first.');
          }
          const result = await pushSnapToCollector(snap);
          sendResponse({ ok: true, result });
          return;
        }

        default:
          sendResponse({ ok: false, error: `Unknown message type: ${message?.type}` });
      }
    } catch (err) {
      sendResponse({
        ok: false,
        error: err instanceof Error ? err.message : String(err)
      });
    }
  })();

  return true;
});
