/**
 * ExtensionAuditor — scores installed browser extensions for permission risk.
 *
 * Risk model:
 *   - Individual permission scores from permission-risks.json
 *   - Compound risk bonuses for dangerous permission combinations
 *   - Staleness penalty (no updates in 12+ months)
 *   - MV2 penalty (broader attack surface)
 *   - Anonymous publisher penalty (no homepage URL)
 *
 * Final score → risk tier:
 *   0-15: LOW | 16-35: MEDIUM | 36-60: HIGH | 60+: CRITICAL
 */

'use strict';

let riskData = null;

async function loadRiskData() {
  if (riskData) return riskData;
  const res  = await fetch(chrome.runtime.getURL('data/permission-risks.json'));
  riskData   = await res.json();
  return riskData;
}

/**
 * Audit all installed extensions and return scored results.
 * @returns {Promise<{extensions: ExtensionRisk[], timestamp: number, summary: object}>}
 */
export async function auditExtensions() {
  const risk  = await loadRiskData();
  const exts  = await chrome.management.getAll();
  const now   = Math.floor(Date.now() / 1000);

  const results = exts
    .filter(ext => ext.type === 'extension' && ext.id !== chrome.runtime.id)
    .map(ext => scoreExtension(ext, risk, now));

  results.sort((a, b) => b.score - a.score);

  const summary = {
    total:    results.length,
    critical: results.filter(e => e.riskTier === 'CRITICAL').length,
    high:     results.filter(e => e.riskTier === 'HIGH').length,
    medium:   results.filter(e => e.riskTier === 'MEDIUM').length,
    low:      results.filter(e => e.riskTier === 'LOW').length,
  };

  return { extensions: results, timestamp: Date.now(), summary };
}

/**
 * Score a single extension against the risk rubric.
 */
function scoreExtension(ext, risk, nowSeconds) {
  let score    = 0;
  const flags  = [];
  const perms  = ext.permissions || [];
  const hostPs = ext.hostPermissions || [];

  // ── Individual permission scores ──────────────────────────────────────────
  for (const perm of perms) {
    const entry = risk.permissions[perm];
    if (entry) {
      score += entry.score;
      if (entry.tier === 'CRITICAL' || entry.tier === 'HIGH') {
        flags.push({ permission: perm, tier: entry.tier, reason: entry.reason });
      }
    }
  }

  // Host permission scores
  for (const hp of hostPs) {
    const entry = risk.host_permissions[hp] || risk.host_permissions['<all_urls>'];
    if (entry && (hp === '<all_urls>' || hp === '*://*/*')) {
      score += entry.score;
      flags.push({ permission: hp, tier: entry.tier, reason: entry.reason });
    }
  }

  // ── Compound risk bonuses ─────────────────────────────────────────────────
  for (const compound of (risk.compound_risks || [])) {
    const hasAllPerms = (compound.permissions || []).every(p => perms.includes(p));
    const hasAllHosts = (compound.host_permissions || []).every(h => hostPs.includes(h));

    if (hasAllPerms && hasAllHosts) {
      score += compound.bonus_score;
      flags.push({
        permission: compound.id,
        tier:       scoreToTier(compound.bonus_score),
        reason:     compound.reason,
        compound:   true,
      });
    }
  }

  // ── Staleness penalty ─────────────────────────────────────────────────────
  const lastUpdate   = ext.installTime ? Math.floor(ext.installTime / 1000) : null;
  const daysSince    = lastUpdate ? Math.floor((nowSeconds - lastUpdate) / 86400) : null;
  const isStale      = daysSince !== null && daysSince > (risk.staleness_penalties?.days_threshold || 365);

  if (isStale) {
    score += risk.staleness_penalties?.score || 10;
    flags.push({
      permission: 'staleness',
      tier:       'MEDIUM',
      reason:     `${risk.staleness_penalties?.reason || 'No recent updates'} (${daysSince} days since last update)`,
    });
  }

  // ── MV2 penalty ───────────────────────────────────────────────────────────
  const isMv2 = ext.manifestVersion === 2 || !ext.manifestVersion;
  if (isMv2) {
    score += risk.mv2_penalty?.score || 10;
    flags.push({ permission: 'manifest_v2', tier: 'LOW', reason: risk.mv2_penalty?.reason || 'Manifest V2' });
  }

  // ── Anonymous publisher penalty ───────────────────────────────────────────
  if (!ext.homepageUrl) {
    score += risk.anonymous_publisher_penalty?.score || 5;
    flags.push({ permission: 'no_homepage', tier: 'LOW', reason: risk.anonymous_publisher_penalty?.reason || 'No publisher URL' });
  }

  const riskTier = scoreToTier(score);

  return {
    id:             ext.id,
    name:           ext.name,
    version:        ext.version,
    description:    ext.description || '',
    iconUrl:        getIconUrl(ext),
    enabled:        ext.enabled,
    homepageUrl:    ext.homepageUrl || null,
    score,
    riskTier,
    flags,
    permissions:    perms,
    hostPermissions: hostPs,
    manifestVersion: isMv2 ? 2 : 3,
    installTime:    ext.installTime || null,
    daysSinceUpdate: daysSince,
    isStale,
    topRisks:       flags
                      .filter(f => f.tier === 'CRITICAL' || f.tier === 'HIGH')
                      .slice(0, 3)
                      .map(f => f.permission),
  };
}

function scoreToTier(score) {
  if (score >= 60) return 'CRITICAL';
  if (score >= 36) return 'HIGH';
  if (score >= 16) return 'MEDIUM';
  return 'LOW';
}

function getIconUrl(ext) {
  const icons = ext.icons || [];
  if (!icons.length) return null;
  const icon = icons.find(i => i.size >= 32) || icons[icons.length - 1];
  return icon?.url || null;
}
