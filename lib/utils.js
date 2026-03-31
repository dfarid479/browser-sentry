/**
 * Shared utility functions.
 */

/**
 * Mask a secret value: show first 4 and last 4 chars, replace middle with ****
 * e.g. "AKIAIOSFODNN7EXAMPLE" → "AKIA…MPLE"
 */
export function maskSecret(value, head = 4, tail = 4) {
  if (!value || value.length <= head + tail) return '****';
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

/**
 * Extract the hostname from a URL, falling back to the raw string on error.
 */
export function hostnameFromUrl(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

/**
 * Debounce: returns a function that delays invoking fn until after wait ms.
 */
export function debounce(fn, wait) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), wait);
  };
}

/**
 * Format a Unix timestamp as a relative string: "2 days ago", "just now", etc.
 */
export function timeAgo(ts) {
  const seconds = Math.floor((Date.now() - ts) / 1000);
  if (seconds < 60) return 'just now';
  const intervals = [
    [31536000, 'year'],
    [2592000,  'month'],
    [86400,    'day'],
    [3600,     'hour'],
    [60,       'minute'],
  ];
  for (const [secs, label] of intervals) {
    const n = Math.floor(seconds / secs);
    if (n >= 1) return `${n} ${label}${n > 1 ? 's' : ''} ago`;
  }
  return 'just now';
}

/**
 * Safely escape HTML to prevent XSS when injecting findings into the popup DOM.
 */
export function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Format a date string from a Chrome extension's updateUrl or install time.
 * Chrome provides lastUpdateTime as seconds since epoch.
 */
export function formatDate(epochSeconds) {
  if (!epochSeconds) return 'Unknown';
  return new Date(epochSeconds * 1000).toLocaleDateString('en-US', {
    year: 'numeric', month: 'short', day: 'numeric',
  });
}

/**
 * Days since a given epoch-seconds timestamp.
 */
export function daysSince(epochSeconds) {
  if (!epochSeconds) return null;
  return Math.floor((Date.now() / 1000 - epochSeconds) / 86400);
}
