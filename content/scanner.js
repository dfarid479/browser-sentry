/**
 * SecretScanner content script.
 *
 * Scans the current page for hardcoded secrets across four surfaces:
 *   1. DOM text nodes
 *   2. Inline <script> blocks
 *   3. External scripts (fetched via service worker to bypass CORS)
 *   4. localStorage + sessionStorage
 *
 * Findings are sent to the service worker via chrome.runtime.sendMessage.
 * A MutationObserver re-scans on DOM changes (SPA route transitions).
 */

'use strict';

const DEBOUNCE_MS       = 400;
const MAX_TEXT_BYTES    = 1_000_000;  // 1 MB limit per scan surface
const MAX_SCRIPT_BYTES  = 2_000_000;  // 2 MB for external scripts
const MSG_SCAN_COMPLETE = 'SCAN_COMPLETE';
const MSG_FETCH_URL     = 'FETCH_URL';

let settings        = null;
let scannedUrls     = new Set();  // external script URLs already fetched this page load
let initialized     = false;

// ─── Initialisation ──────────────────────────────────────────────────────────

async function init() {
  if (initialized) return;
  initialized = true;

  // Wait for pattern library to finish loading
  await window.__browserSentry.patternsReady;

  // Load settings from service worker
  settings = await getSettings();

  // Check if this domain is whitelisted
  if (isDomainWhitelisted(location.hostname, settings.whitelistedDomains || [])) {
    return;
  }

  await runFullScan();

  // Watch for SPA navigation / dynamic content
  const observer = new MutationObserver(debounce(() => runFullScan(), DEBOUNCE_MS));
  observer.observe(document.documentElement, { childList: true, subtree: true });
}

// ─── Scan Orchestration ───────────────────────────────────────────────────────

async function runFullScan() {
  if (!settings) return;

  const disabled = settings.disabledPatternIds || [];
  const allFindings = [];

  if (settings.scanDomText !== false) {
    allFindings.push(...scanDomText(disabled));
  }
  if (settings.scanInlineScripts !== false) {
    allFindings.push(...scanInlineScripts(disabled));
  }
  if (settings.scanWebStorage !== false) {
    allFindings.push(...scanWebStorage(disabled));
  }
  if (settings.scanExternalScripts !== false) {
    const extFindings = await scanExternalScripts(disabled);
    allFindings.push(...extFindings);
  }
  if (settings.enableEntropyScanning !== false) {
    allFindings.push(...runEntropyScan());
  }

  // Send all findings as a single atomic batch to avoid the race condition
  // where N concurrent SECRET_FOUND messages each read the same empty array
  // from storage and overwrite each other, leaving only 1 finding stored.
  if (allFindings.length > 0) {
    chrome.runtime.sendMessage({
      type: 'FINDINGS_BATCH',
      findings: allFindings,
      tabUrl: location.href,
    }).catch(() => {});
  }

  chrome.runtime.sendMessage({ type: MSG_SCAN_COMPLETE, url: location.href })
    .catch(() => {});
}

// ─── Surface Scanners ─────────────────────────────────────────────────────────

/**
 * Scan visible DOM text nodes (skips script/style/noscript content).
 */
function scanDomText(disabledIds) {
  const walker = document.createTreeWalker(
    document.documentElement,
    NodeFilter.SHOW_TEXT,
    {
      acceptNode(node) {
        const parent = node.parentElement;
        if (!parent) return NodeFilter.FILTER_REJECT;
        const tag = parent.tagName.toUpperCase();
        if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEXTAREA'].includes(tag)) return NodeFilter.FILTER_REJECT;
        if (!node.textContent.trim()) return NodeFilter.FILTER_SKIP;
        return NodeFilter.FILTER_ACCEPT;
      }
    }
  );

  let text = '';
  let node;
  while ((node = walker.nextNode())) {
    text += node.textContent + '\n';
    if (text.length > MAX_TEXT_BYTES) break;
  }

  return window.__browserSentry.matchPatterns(text, location.href, 'dom', disabledIds);
}

/**
 * Scan inline <script> block content.
 */
function scanInlineScripts(disabledIds) {
  const findings = [];
  const scripts  = document.querySelectorAll('script:not([src])');

  for (const script of scripts) {
    const content = script.textContent;
    if (!content || content.length < 10) continue;

    const truncated = content.slice(0, MAX_TEXT_BYTES);
    const matches   = window.__browserSentry.matchPatterns(truncated, location.href, 'inline_script', disabledIds);
    findings.push(...matches);
  }

  return findings;
}

/**
 * Scan web storage (localStorage + sessionStorage).
 * Both keys and values are scanned.
 */
function scanWebStorage(disabledIds) {
  const findings = [];

  for (const store of [localStorage, sessionStorage]) {
    try {
      let text = '';
      for (let i = 0; i < store.length; i++) {
        const key = store.key(i);
        const val = store.getItem(key);
        text += `${key}=${val}\n`;
      }
      if (text) {
        findings.push(...window.__browserSentry.matchPatterns(text, location.href, 'storage', disabledIds));
      }
    } catch {
      // Storage may be blocked on some origins — silent skip
    }
  }

  return findings;
}

/**
 * Scan external scripts by asking the service worker to fetch them.
 * Service worker fetch bypasses CORS restrictions.
 */
async function scanExternalScripts(disabledIds) {
  const findings = [];
  const scriptEls = document.querySelectorAll('script[src]');

  const urlsToFetch = [];
  for (const el of scriptEls) {
    const src = el.src;
    if (!src || scannedUrls.has(src)) continue;
    // Skip data URIs and chrome-extension URLs
    if (src.startsWith('data:') || src.startsWith('chrome-extension://')) continue;
    scannedUrls.add(src);
    urlsToFetch.push(src);
  }

  // Batch fetch via service worker, max 10 external scripts per page
  const batch = urlsToFetch.slice(0, 10);
  for (const url of batch) {
    try {
      const response = await chrome.runtime.sendMessage({ type: MSG_FETCH_URL, url });
      if (!response || !response.ok || !response.text) continue;

      const content = response.text.slice(0, MAX_SCRIPT_BYTES);
      const matches = window.__browserSentry.matchPatterns(content, url, 'external_script', disabledIds);
      findings.push(...matches);
    } catch {
      // Service worker unavailable or fetch failed — skip
    }
  }

  return findings;
}

/**
 * Run entropy scan on all page script content for high-entropy tokens
 * that didn't match a named pattern.
 */
function runEntropyScan() {
  if (!window.__browserSentry.findHighEntropyTokens) return [];

  const threshold = settings.entropyThreshold || 4.5;
  const findings  = [];

  // Collect all script text
  let scriptText = '';
  for (const script of document.querySelectorAll('script:not([src])')) {
    scriptText += (script.textContent || '') + '\n';
    if (scriptText.length > MAX_TEXT_BYTES) break;
  }
  if (!scriptText) return [];

  const tokens = window.__browserSentry.findHighEntropyTokens(scriptText, 24, threshold);

  // Only report if not already caught by a named pattern
  const existingValues = new Set(
    (window.__browserSentry.patterns || []).map(p => {
      try { return new RegExp(p.regex, p.flags || '').test(scriptText) ? p.id : null; } catch { return null; }
    }).filter(Boolean)
  );

  for (const { token, entropy } of tokens) {
    // Quick check: does this token match any known pattern? If so, already reported.
    const alreadyCaught = (window.__browserSentry.patterns || []).some(p => {
      try { return new RegExp(p.regex, p.flags || '').test(token); } catch { return false; }
    });
    if (alreadyCaught) continue;

    findings.push({
      patternId:      'high_entropy',
      patternName:    `High-Entropy String (${entropy} bits)`,
      severity:       entropy >= 5.5 ? 'HIGH' : 'MEDIUM',
      mitre:          'T1552.001',
      rawLength:      token.length,
      truncatedValue: `${token.slice(0, 4)}…${token.slice(-4)}`,
      sourceUrl:      location.href,
      sourceType:     'inline_script',
      hostname:       location.hostname,
      detectedAt:     Date.now(),
      entropy,
    });
  }

  return findings;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

async function getSettings() {
  try {
    const result = await chrome.storage.local.get('settings');
    return result.settings || {};
  } catch {
    return {};
  }
}

function isDomainWhitelisted(hostname, whitelist) {
  return whitelist.some(domain => hostname === domain || hostname.endsWith('.' + domain));
}

function debounce(fn, wait) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), wait);
  };
}

// ─── Entry Point ──────────────────────────────────────────────────────────────

init().catch(err => console.error('[BrowserSentry] Scanner init failed:', err));
