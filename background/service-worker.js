/**
 * Browser Sentry — MV3 Service Worker
 *
 * Responsibilities:
 *   - Receive SECRET_FOUND messages from content scripts, deduplicate, persist
 *   - Handle FETCH_URL requests (bypasses CORS for external script scanning)
 *   - Update extension badge on finding count changes
 *   - Trigger and cache extension audit results
 *   - Route GET_FINDINGS / GET_AUDIT requests from the popup
 *
 * Important: MV3 service workers are ephemeral. No module-level state is
 * assumed to persist between activations. All state lives in chrome.storage.local.
 */

'use strict';

import { MsgType, SeverityColor, Severity } from '../lib/constants.js';
import { addFinding, getFindings, setFindings, clearFindings, setAuditResults, getAuditResults } from '../lib/storage.js';
import { auditExtensions } from './extension-auditor.js';

// ─── Message Router ───────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const { type } = message;

  switch (type) {
    case MsgType.SECRET_FOUND:
      handleSecretFound(message, sender).then(sendResponse).catch(err => {
        console.error('[BrowserSentry SW] SECRET_FOUND error:', err);
        sendResponse({ ok: false });
      });
      return true; // Keep channel open for async response

    case MsgType.SCAN_COMPLETE:
      // No-op — future use for scan telemetry
      sendResponse({ ok: true });
      return false;

    case MsgType.FINDINGS_BATCH:
      handleFindingsBatch(message, sender).then(sendResponse).catch(() => sendResponse({ ok: false }));
      return true;

    case MsgType.FETCH_URL:
      handleFetchUrl(message.url).then(sendResponse).catch(() => sendResponse({ ok: false }));
      return true;

    case MsgType.GET_FINDINGS:
      handleGetFindings(message, sender).then(sendResponse).catch(() => sendResponse([]));
      return true;

    case MsgType.CLEAR_FINDINGS:
      handleClearFindings(message.tabId).then(sendResponse).catch(() => sendResponse({ ok: false }));
      return true;

    case MsgType.GET_AUDIT:
      handleGetAudit(message.forceRefresh).then(sendResponse).catch(err => {
        console.error('[BrowserSentry SW] GET_AUDIT error:', err);
        sendResponse({ ok: false, error: err.message });
      });
      return true;

    default:
      return false;
  }
});

// ─── Tab Lifecycle ────────────────────────────────────────────────────────────

// Clear findings and reset badge when a tab starts loading a new page
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    clearFindings(tabId).catch(() => {});
    setBadge(tabId, 0);
  }
});

// Update badge when switching tabs
chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const findings = await getFindings(tabId).catch(() => []);
  setBadge(tabId, findings.length);
});

// ─── Handlers ─────────────────────────────────────────────────────────────────

async function handleSecretFound(message, sender) {
  const { finding } = message;
  const tabId = sender.tab?.id;
  if (!tabId || !finding) return { ok: false };

  const findings = await addFinding(tabId, finding);
  setBadge(tabId, findings.length);
  return { ok: true, count: findings.length };
}

async function handleFindingsBatch(message, sender) {
  const { findings } = message;
  const tabId = sender.tab?.id;
  if (!tabId || !findings?.length) return { ok: false };

  // Single atomic read-modify-write — avoids the race condition from
  // sending N individual SECRET_FOUND messages concurrently.
  const existing = await getFindings(tabId);
  const merged = [...existing];
  for (const finding of findings) {
    const isDupe = merged.some(f =>
      f.patternId === finding.patternId &&
      f.truncatedValue === finding.truncatedValue &&
      f.sourceUrl === finding.sourceUrl
    );
    if (!isDupe) merged.push(finding);
  }
  await setFindings(tabId, merged);
  setBadge(tabId, merged.length);
  return { ok: true, count: merged.length };
}

async function handleGetFindings(message, sender) {
  const tabId = message.tabId || sender.tab?.id;
  if (!tabId) return [];
  return getFindings(tabId);
}

async function handleClearFindings(tabId) {
  await clearFindings(tabId);
  setBadge(tabId, 0);
  return { ok: true };
}

/**
 * Fetch a URL from the service worker context to bypass CORS.
 * Only fetches text content (scripts). Enforces size limit.
 */
async function handleFetchUrl(url) {
  if (!url || typeof url !== 'string') return { ok: false };

  // Security: only fetch http/https URLs
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    return { ok: false, reason: 'non-http URL' };
  }

  try {
    const response = await fetch(url, {
      method: 'GET',
      credentials: 'omit',
      cache: 'force-cache',  // Use cached version if available
    });

    if (!response.ok) return { ok: false, status: response.status };

    // Enforce 2MB limit on external script content
    const contentLength = parseInt(response.headers.get('content-length') || '0');
    if (contentLength > 2_000_000) return { ok: false, reason: 'too large' };

    const text = await response.text();
    return { ok: true, text: text.slice(0, 2_000_000) };
  } catch (err) {
    return { ok: false, reason: err.message };
  }
}

async function handleGetAudit(forceRefresh = false) {
  // Return cached results if recent (within 5 minutes) and not forced
  if (!forceRefresh) {
    const cached = await getAuditResults();
    if (cached && cached.timestamp && (Date.now() - cached.timestamp) < 300_000) {
      return cached;
    }
  }

  const results = await auditExtensions();
  await setAuditResults(results);
  return results;
}

// ─── Badge Helpers ────────────────────────────────────────────────────────────

function setBadge(tabId, count) {
  if (count > 0) {
    chrome.action.setBadgeText({ text: String(count > 99 ? '99+' : count), tabId }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ color: '#dc2626', tabId }).catch(() => {}); // red
  } else {
    chrome.action.setBadgeText({ text: '', tabId }).catch(() => {});
  }
}
