/**
 * Options page controller — load/save settings via chrome.storage.local.
 */

'use strict';

import { getSettings, setSettings } from '../lib/storage.js';

const TOGGLES = ['scanDomText', 'scanInlineScripts', 'scanExternalScripts', 'scanWebStorage', 'enableEntropyScanning'];

document.addEventListener('DOMContentLoaded', async () => {
  const settings = await getSettings();

  for (const key of TOGGLES) {
    const el = document.getElementById(key);
    if (el) el.checked = settings[key] !== false;
  }

  const slider = document.getElementById('entropyThreshold');
  const valEl  = document.getElementById('entropyVal');
  slider.value = settings.entropyThreshold ?? 4.5;
  valEl.textContent = slider.value;
  slider.addEventListener('input', () => { valEl.textContent = slider.value; });

  const domainsEl = document.getElementById('whitelistedDomains');
  domainsEl.value = (settings.whitelistedDomains || []).join('\n');

  document.getElementById('saveBtn').addEventListener('click', async () => {
    const updates = {};
    for (const key of TOGGLES) {
      updates[key] = document.getElementById(key).checked;
    }
    updates.entropyThreshold  = parseFloat(document.getElementById('entropyThreshold').value);
    updates.whitelistedDomains = document.getElementById('whitelistedDomains').value
      .split('\n').map(s => s.trim()).filter(Boolean);

    await setSettings(updates);

    const toast = document.getElementById('toast');
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2000);
  });
});
