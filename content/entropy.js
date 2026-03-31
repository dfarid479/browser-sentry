/**
 * Shannon entropy scorer for detecting high-entropy strings that may be secrets
 * even when they don't match a known pattern.
 *
 * Loaded as the first content script so scanner.js can call it immediately.
 */

'use strict';

window.__browserSentry = window.__browserSentry || {};

/**
 * Compute Shannon entropy of a string (bits per character).
 * Random English text ~4.0 bits. Random Base64 ~6.0 bits. API keys ~5.0-5.5 bits.
 *
 * @param {string} str
 * @returns {number}
 */
window.__browserSentry.shannonEntropy = function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = Object.create(null);
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    freq[c] = (freq[c] || 0) + 1;
  }
  const len = str.length;
  let entropy = 0;
  for (const c in freq) {
    const p = freq[c] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
};

/**
 * Extract candidate high-entropy tokens from a block of text.
 * Returns tokens that meet the minimum length and are alphanumeric+symbols.
 *
 * @param {string} text
 * @param {number} minLength  - minimum token length to consider (default 20)
 * @param {number} threshold  - minimum entropy to flag (default 4.5)
 * @returns {Array<{token: string, entropy: number, index: number}>}
 */
window.__browserSentry.findHighEntropyTokens = function findHighEntropyTokens(
  text,
  minLength = 20,
  threshold = 4.5
) {
  if (!text) return [];

  // Split on whitespace, quotes, equals, colons — common delimiters around secrets
  const TOKEN_RE = /[A-Za-z0-9+/=_\-!@#$%^&*]{20,}/g;
  const results = [];
  let match;

  while ((match = TOKEN_RE.exec(text)) !== null) {
    const token = match[0];
    if (token.length < minLength) continue;

    // Skip obvious base64 image data URIs
    if (token.startsWith('data:')) continue;

    // Skip tokens that are obviously all-same-char or sequential
    if (/^(.)\1{10,}$/.test(token)) continue;

    const entropy = window.__browserSentry.shannonEntropy(token);
    if (entropy >= threshold) {
      results.push({ token, entropy: Math.round(entropy * 100) / 100, index: match.index });
    }
  }

  return results;
};
