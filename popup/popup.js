/**
 * Browser Sentry popup controller.
 *
 * Renders findings from the secrets scanner and extension audit results.
 * All DOM manipulation uses textContent / createElement — never innerHTML
 * with untrusted data to prevent XSS from findings being reflected back.
 */

'use strict';

import { MsgType, SeverityColor } from '../lib/constants.js';
import { escapeHtml, hostnameFromUrl, timeAgo, maskSecret } from '../lib/utils.js';

// ─── State ─────────────────────────────────────────────────────────────────

let activeTab = 'secrets';
let currentTabId = null;

// ─── Init ───────────────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', async () => {
  const [chromeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabId = chromeTab?.id;

  setupTabs();
  setupActions();

  await loadSecretsPanel(chromeTab);
  await loadExtensionsPanel(false);
});

// ─── Tab Switching ──────────────────────────────────────────────────────────

function setupTabs() {
  document.getElementById('tab-secrets').addEventListener('click', () => switchTab('secrets'));
  document.getElementById('tab-extensions').addEventListener('click', () => switchTab('extensions'));
}

function switchTab(name) {
  activeTab = name;

  document.getElementById('tab-secrets').setAttribute('aria-selected', name === 'secrets');
  document.getElementById('tab-extensions').setAttribute('aria-selected', name === 'extensions');

  document.getElementById('panel-secrets').classList.toggle('hidden', name !== 'secrets');
  document.getElementById('panel-extensions').classList.toggle('hidden', name !== 'extensions');
}

// ─── Actions ────────────────────────────────────────────────────────────────

function setupActions() {
  document.getElementById('btn-settings').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
    window.close();
  });

  document.getElementById('btn-clear-secrets').addEventListener('click', async () => {
    if (!currentTabId) return;
    await chrome.runtime.sendMessage({ type: MsgType.CLEAR_FINDINGS, tabId: currentTabId });
    renderFindings([]);
  });

  document.getElementById('btn-refresh-audit').addEventListener('click', async () => {
    document.getElementById('audit-timestamp').textContent = 'Scanning…';
    document.getElementById('btn-refresh-audit').disabled = true;
    await loadExtensionsPanel(true);
    document.getElementById('btn-refresh-audit').disabled = false;
  });
}

// ─── Secrets Panel ──────────────────────────────────────────────────────────

async function loadSecretsPanel(chromeTab) {
  const url = chromeTab?.url || '';
  document.getElementById('scan-url').textContent =
    url ? hostnameFromUrl(url) : 'No active tab';

  if (!currentTabId) return;

  const findings = await chrome.runtime.sendMessage({
    type: MsgType.GET_FINDINGS,
    tabId: currentTabId,
  }).catch(() => []);

  renderFindings(findings || []);
}

function renderFindings(findings) {
  const list    = document.getElementById('secrets-list');
  const empty   = document.getElementById('secrets-empty');
  const badge   = document.getElementById('badge-secrets');

  badge.textContent = findings.length;
  badge.classList.toggle('has-findings', findings.length > 0);

  // Clear existing finding cards (keep empty state node)
  Array.from(list.children).forEach(child => {
    if (child.id !== 'secrets-empty') child.remove();
  });

  if (findings.length === 0) {
    empty.style.display = 'flex';
    return;
  }

  empty.style.display = 'none';

  // Sort by severity
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  findings.sort((a, b) => (order[a.severity] ?? 5) - (order[b.severity] ?? 5));

  for (const f of findings) {
    list.appendChild(buildFindingCard(f));
  }
}

function buildFindingCard(finding) {
  const sev   = (finding.severity || 'INFO').toUpperCase();
  const color = SeverityColor[sev] || SeverityColor.INFO;

  const card = document.createElement('div');
  card.className = 'finding-card';

  // Severity pip
  const pip = document.createElement('div');
  pip.className = `severity-pip pip-${sev.toLowerCase()}`;
  card.appendChild(pip);

  // Body
  const body = document.createElement('div');
  body.className = 'finding-body';

  // Header row
  const header = document.createElement('div');
  header.className = 'finding-header';

  const sevBadge = document.createElement('span');
  sevBadge.className = `severity-badge sev-${sev.toLowerCase()}`;
  sevBadge.textContent = sev;
  header.appendChild(sevBadge);

  const name = document.createElement('span');
  name.className = 'finding-name';
  name.textContent = finding.patternName || 'Unknown Pattern';
  header.appendChild(name);

  body.appendChild(header);

  // Masked value
  const val = document.createElement('div');
  val.className = 'finding-value';
  val.textContent = finding.truncatedValue || '****';
  body.appendChild(val);

  // Meta row
  const meta = document.createElement('div');
  meta.className = 'finding-meta';

  const src = document.createElement('span');
  src.textContent = finding.sourceType?.replace('_', ' ') || '';
  meta.appendChild(src);

  const host = document.createElement('span');
  host.textContent = finding.hostname || '';
  meta.appendChild(host);

  if (finding.mitre) {
    const mitre = document.createElement('span');
    mitre.className = 'mitre-tag';
    mitre.textContent = finding.mitre;
    meta.appendChild(mitre);
  }

  body.appendChild(meta);
  card.appendChild(body);

  return card;
}

// ─── Extensions Panel ───────────────────────────────────────────────────────

async function loadExtensionsPanel(forceRefresh) {
  const result = await chrome.runtime.sendMessage({
    type: MsgType.GET_AUDIT,
    forceRefresh,
  }).catch(() => null);

  if (!result || !result.extensions) {
    document.getElementById('audit-timestamp').textContent = 'Scan failed';
    return;
  }

  const ts = result.timestamp ? timeAgo(result.timestamp) : 'just now';
  document.getElementById('audit-timestamp').textContent = `Scanned ${ts}`;

  const badge  = document.getElementById('badge-extensions');
  const risky  = result.extensions.filter(e => e.riskTier === 'CRITICAL' || e.riskTier === 'HIGH').length;
  badge.textContent = risky;
  badge.classList.toggle('has-findings', risky > 0);

  renderExtensions(result.extensions, result.summary);
}

function renderExtensions(extensions, summary) {
  const list  = document.getElementById('extensions-list');
  const empty = document.getElementById('extensions-empty');

  Array.from(list.children).forEach(child => {
    if (child.id !== 'extensions-empty') child.remove();
  });

  if (!extensions || extensions.length === 0) {
    empty.style.display = 'flex';
    return;
  }

  empty.style.display = 'none';

  // Summary bar
  if (summary) {
    const summaryEl = buildSummaryBar(summary);
    list.appendChild(summaryEl);
  }

  for (const ext of extensions) {
    list.appendChild(buildExtCard(ext));
  }
}

function buildSummaryBar(summary) {
  const bar = document.createElement('div');
  bar.style.cssText = 'padding:8px 14px;font-size:11px;color:#8892a4;border-bottom:1px solid #2a2e42;display:flex;gap:12px;';

  const items = [
    { label: 'CRITICAL', count: summary.critical, color: '#dc2626' },
    { label: 'HIGH',     count: summary.high,     color: '#ea580c' },
    { label: 'MEDIUM',   count: summary.medium,   color: '#d97706' },
    { label: 'LOW',      count: summary.low,      color: '#2563eb' },
  ];

  for (const item of items) {
    const span = document.createElement('span');
    span.innerHTML = `<span style="color:${item.color};font-weight:700">${item.count}</span> ${item.label}`;
    bar.appendChild(span);
  }

  return bar;
}

function buildExtCard(ext) {
  const tier = (ext.riskTier || 'LOW').toUpperCase();

  const card = document.createElement('div');
  card.className = 'ext-card';
  card.addEventListener('click', () => card.classList.toggle('expanded'));

  // Header row
  const header = document.createElement('div');
  header.className = 'ext-header';

  if (ext.iconUrl) {
    const img = document.createElement('img');
    img.className = 'ext-icon';
    img.src = ext.iconUrl;
    img.alt = '';
    img.onerror = () => { img.style.display = 'none'; };
    header.appendChild(img);
  }

  const name = document.createElement('span');
  name.className = 'ext-name';
  name.textContent = ext.name;
  header.appendChild(name);

  const riskBadge = document.createElement('span');
  riskBadge.className = `risk-badge sev-${tier.toLowerCase()}`;
  riskBadge.textContent = tier;
  header.appendChild(riskBadge);

  const scoreEl = document.createElement('span');
  scoreEl.className = 'ext-score';
  scoreEl.textContent = `${ext.score}pts`;
  header.appendChild(scoreEl);

  card.appendChild(header);

  // Top risks chips
  if (ext.topRisks && ext.topRisks.length > 0) {
    const chips = document.createElement('div');
    chips.className = 'ext-top-risks';

    for (const perm of ext.topRisks.slice(0, 3)) {
      const chip = document.createElement('span');
      const permTier = getPermTier(perm, ext.flags);
      chip.className = `perm-chip ${permTier.toLowerCase()}`;
      chip.textContent = perm;
      chips.appendChild(chip);
    }

    card.appendChild(chips);
  }

  // Expandable details
  const details = document.createElement('div');
  details.className = 'ext-details';

  appendDetailRow(details, 'Version', ext.version || '—');
  appendDetailRow(details, 'MV', `Manifest V${ext.manifestVersion || '?'}`);
  appendDetailRow(details, 'Updated', ext.daysSinceUpdate !== null ? `${ext.daysSinceUpdate}d ago` : 'Unknown');
  if (ext.homepageUrl) appendDetailRow(details, 'Homepage', ext.homepageUrl);

  if (ext.flags && ext.flags.length > 0) {
    const flagHeader = document.createElement('div');
    flagHeader.style.cssText = 'font-size:11px;font-weight:600;color:#8892a4;margin-top:6px;margin-bottom:4px;';
    flagHeader.textContent = 'Risk Flags';
    details.appendChild(flagHeader);

    const flagList = document.createElement('ul');
    flagList.className = 'flag-list';

    for (const flag of ext.flags) {
      const item = document.createElement('li');
      item.className = 'flag-item';

      const perm = document.createElement('span');
      perm.className = 'flag-perm';
      perm.textContent = flag.permission;
      item.appendChild(perm);

      const reason = document.createElement('span');
      reason.className = 'flag-reason';
      reason.textContent = flag.reason;
      item.appendChild(reason);

      flagList.appendChild(item);
    }

    details.appendChild(flagList);
  }

  card.appendChild(details);
  return card;
}

function appendDetailRow(parent, label, value) {
  const row = document.createElement('div');
  row.className = 'detail-row';

  const lbl = document.createElement('span');
  lbl.className = 'detail-label';
  lbl.textContent = label;

  const val = document.createElement('span');
  val.className = 'detail-val';
  val.textContent = value;

  row.appendChild(lbl);
  row.appendChild(val);
  parent.appendChild(row);
}

function getPermTier(permName, flags) {
  if (!flags) return 'low';
  const flag = flags.find(f => f.permission === permName);
  return (flag?.tier || 'low').toLowerCase();
}
