/**
 * Pattern library loader and matcher for the SecretScanner content script.
 * Loads patterns.json, compiles regexes, and exposes a match() function.
 *
 * Uses a self-executing async IIFE so scanner.js can await the ready promise.
 */

'use strict';

window.__browserSentry = window.__browserSentry || {};

// Promise that resolves when patterns are loaded and compiled.
window.__browserSentry.patternsReady = (async () => {
  let rawPatterns = [];
  let knownSafe = { global_suppressions: [], domain_suppressions: {}, pattern_suppressions: {} };

  try {
    const [pRes, ksRes] = await Promise.all([
      fetch(chrome.runtime.getURL('data/patterns.json')),
      fetch(chrome.runtime.getURL('data/known-safe-patterns.json')),
    ]);
    rawPatterns = await pRes.json();
    knownSafe   = await ksRes.json();
  } catch (err) {
    console.error('[BrowserSentry] Failed to load pattern data:', err);
  }

  // Compile each pattern's regex once
  const compiled = rawPatterns.map(p => ({
    ...p,
    _regex: new RegExp(p.regex, p.flags || ''),
  }));

  window.__browserSentry.patterns      = compiled;
  window.__browserSentry.knownSafe     = knownSafe;

  return compiled;
})();

/**
 * Test a block of text against all enabled patterns.
 * Returns an array of finding objects ready to send to the service worker.
 *
 * @param {string}   text         - text to scan
 * @param {string}   sourceUrl    - URL of the page or script being scanned
 * @param {string}   sourceType   - 'dom' | 'inline_script' | 'external_script' | 'storage'
 * @param {string[]} disabledIds  - pattern IDs to skip
 * @returns {Array<object>}
 */
window.__browserSentry.matchPatterns = function matchPatterns(
  text,
  sourceUrl,
  sourceType,
  disabledIds = []
) {
  if (!window.__browserSentry.patterns || !text) return [];

  const hostname   = (() => { try { return new URL(sourceUrl).hostname; } catch { return ''; } })();
  const knownSafe  = window.__browserSentry.knownSafe;
  const domainSafe = (knownSafe.domain_suppressions || {})[hostname] || [];
  const globalSafe = knownSafe.global_suppressions || [];
  const findings   = [];

  for (const pattern of window.__browserSentry.patterns) {
    if (disabledIds.includes(pattern.id)) continue;

    const regex = new RegExp(pattern._regex.source, pattern._regex.flags.includes('g') ? pattern._regex.flags : pattern._regex.flags + 'g');
    let match;

    while ((match = regex.exec(text)) !== null) {
      // Use capture group if specified, else full match
      const rawValue = pattern.capture_group
        ? (match[pattern.capture_group] || match[0])
        : match[0];

      if (!rawValue || rawValue.length < 4) continue;

      // False positive: global suppressions
      if (globalSafe.some(s => rawValue.toUpperCase().includes(s.toUpperCase()))) continue;

      // False positive: per-domain suppressions
      if (domainSafe.includes(rawValue)) continue;

      // False positive: per-pattern suppressions
      const patternSafe = (knownSafe.pattern_suppressions || {})[pattern.id] || [];
      if (patternSafe.some(s => rawValue.includes(s))) continue;

      // False positive: pattern's own hint list
      if ((pattern.false_positive_hints || []).some(h => rawValue.toUpperCase().includes(h.toUpperCase()))) continue;

      const truncatedValue = truncateSecret(rawValue);

      findings.push({
        patternId:      pattern.id,
        patternName:    pattern.name,
        severity:       pattern.severity,
        mitre:          pattern.mitre || null,
        rawLength:      rawValue.length,
        truncatedValue,
        sourceUrl,
        sourceType,
        hostname,
        detectedAt:     Date.now(),
      });

      // Avoid runaway matches on pathological input
      if (findings.length >= 50) return findings;
    }
  }

  return findings;
};

/**
 * Mask a secret: show first 4 and last 4 characters only.
 */
function truncateSecret(value) {
  if (!value) return '****';
  if (value.length <= 8) return '****';
  return `${value.slice(0, 4)}…${value.slice(-4)}`;
}
