/**
 * Typed wrappers around chrome.storage.local.
 * All reads/writes go through here — no raw chrome.storage calls elsewhere.
 */

import { DEFAULT_SETTINGS } from './constants.js';

// ─── Findings ────────────────────────────────────────────────────────────────

export async function getFindings(tabId) {
  const key = `findings_${tabId}`;
  const result = await chrome.storage.local.get(key);
  return result[key] || [];
}

export async function setFindings(tabId, findings) {
  const key = `findings_${tabId}`;
  await chrome.storage.local.set({ [key]: findings });
}

export async function clearFindings(tabId) {
  const key = `findings_${tabId}`;
  await chrome.storage.local.remove(key);
}

/**
 * Atomically add a finding, deduplicating by (pattern id, truncated value, frame URL).
 * Returns the new findings array.
 */
export async function addFinding(tabId, finding) {
  const findings = await getFindings(tabId);
  const isDupe = findings.some(f =>
    f.patternId === finding.patternId &&
    f.truncatedValue === finding.truncatedValue &&
    f.sourceUrl === finding.sourceUrl
  );
  if (isDupe) return findings;
  findings.push(finding);
  await setFindings(tabId, findings);
  return findings;
}

// ─── Extension Audit Results ─────────────────────────────────────────────────

export async function getAuditResults() {
  const result = await chrome.storage.local.get('auditResults');
  return result.auditResults || null;
}

export async function setAuditResults(results) {
  await chrome.storage.local.set({
    auditResults: results,
    auditTimestamp: Date.now(),
  });
}

export async function getAuditTimestamp() {
  const result = await chrome.storage.local.get('auditTimestamp');
  return result.auditTimestamp || null;
}

// ─── Settings ─────────────────────────────────────────────────────────────────

export async function getSettings() {
  const result = await chrome.storage.local.get('settings');
  return { ...DEFAULT_SETTINGS, ...(result.settings || {}) };
}

export async function setSettings(partial) {
  const current = await getSettings();
  const merged = { ...current, ...partial };
  await chrome.storage.local.set({ settings: merged });
  return merged;
}
