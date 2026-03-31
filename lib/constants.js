/**
 * Shared constants: severity levels, message types, permission risk tiers.
 * Single source of truth — imported by all other modules.
 */

export const Severity = Object.freeze({
  CRITICAL: 'CRITICAL',
  HIGH:     'HIGH',
  MEDIUM:   'MEDIUM',
  LOW:      'LOW',
  INFO:     'INFO',
});

export const SeverityOrder = Object.freeze({
  CRITICAL: 4,
  HIGH:     3,
  MEDIUM:   2,
  LOW:      1,
  INFO:     0,
});

export const SeverityColor = Object.freeze({
  CRITICAL: '#dc2626',
  HIGH:     '#ea580c',
  MEDIUM:   '#d97706',
  LOW:      '#2563eb',
  INFO:     '#6b7280',
});

export const RiskTier = Object.freeze({
  CRITICAL: 'CRITICAL',
  HIGH:     'HIGH',
  MEDIUM:   'MEDIUM',
  LOW:      'LOW',
});

export const RiskScore = Object.freeze({
  CRITICAL_THRESHOLD: 60,
  HIGH_THRESHOLD:     36,
  MEDIUM_THRESHOLD:   16,
});

/** Message types between content scripts, service worker, and popup. */
export const MsgType = Object.freeze({
  SECRET_FOUND:     'SECRET_FOUND',
  SCAN_COMPLETE:    'SCAN_COMPLETE',
  GET_FINDINGS:     'GET_FINDINGS',
  CLEAR_FINDINGS:   'CLEAR_FINDINGS',
  GET_AUDIT:        'GET_AUDIT',
  FETCH_URL:        'FETCH_URL',       // content script asks SW to fetch (bypasses CORS)
  FINDINGS_BATCH:   'FINDINGS_BATCH', // content script sends all findings in one atomic message
  BADGE_UPDATE:     'BADGE_UPDATE',
  SETTINGS_CHANGED: 'SETTINGS_CHANGED',
});

export const DEFAULT_SETTINGS = Object.freeze({
  entropyThreshold:       4.5,
  scanDomText:            true,
  scanInlineScripts:      true,
  scanExternalScripts:    true,
  scanWebStorage:         true,
  enableEntropyScanning:  true,
  whitelistedDomains:     [],
  disabledPatternIds:     [],
  storageVersion:         1,
});
