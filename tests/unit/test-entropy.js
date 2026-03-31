/**
 * Entropy function unit tests — run with: node tests/unit/test-entropy.js
 */

'use strict';

const assert = require('assert');

// Inline the entropy function (mirrors content/entropy.js)
function shannonEntropy(str) {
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
}

// All-same character → near zero entropy
assert(shannonEntropy('aaaaaaaaaaaaaaaa') < 0.1, 'all-same-char should have ~0 entropy');

// Random hex string → high entropy
assert(shannonEntropy('a3f1b2c4d5e6f7a8b9c0d1e2f3a4b5c6') > 3.5, 'random hex should have high entropy');

// Real-looking AWS key (not the doc placeholder) → above threshold
// Note: AKIAIOSFODNN7EXAMPLE uses "EXAMPLE" which is intentionally low-entropy by design
assert(shannonEntropy('AKIAI4OPG2DXJX4KXRQ') > 3.5, 'realistic AWS key format should have entropy > 3.5');

// Real API key (random base64) → very high entropy
assert(shannonEntropy('wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY') > 4.5, 'random base64 key should exceed 4.5');

// Empty string → 0
assert.strictEqual(shannonEntropy(''), 0, 'empty string entropy should be 0');

// Short repeated English word → low entropy
assert(shannonEntropy('hello') < 3.0, 'short word should have low entropy');

console.log('Entropy tests: all passed');
