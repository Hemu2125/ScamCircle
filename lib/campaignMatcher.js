import { createFingerprint, fingerprintKey } from './fingerprint.js';
import { getDemoIncidents, isDuplicateReport } from './repository.js';

function overlap(left = [], right = []) { const a = new Set(left); const b = new Set(right); const union = new Set([...a, ...b]); return union.size ? [...a].filter((item) => b.has(item)).length / union.size : 0; }
function ageDays(createdAt, now) { return Math.max(0, (now - new Date(createdAt)) / 86400000); }
function temporalWeight(createdAt, now) { return Math.max(0.12, Math.exp(-ageDays(createdAt, now) / 90)); }

/** Returns a deterministic 0..1 semantic fingerprint similarity score. */
export function fingerprintSimilarity(candidate, incident) {
  const a = createFingerprint(candidate); const b = createFingerprint(incident.fingerprint || incident);
  return Number((
    (a.scamCategory && a.scamCategory === b.scamCategory ? 0.20 : 0) +
    (a.impersonationTarget && a.impersonationTarget === b.impersonationTarget ? 0.20 : 0) +
    overlap(a.requestedActions, b.requestedActions) * 0.20 + overlap(a.targetAssets, b.targetAssets) * 0.10 +
    (a.urgency === b.urgency ? 0.04 : 0) + overlap(a.threats, b.threats) * 0.12 + overlap(a.techniques, b.techniques) * 0.14
  ).toFixed(3));
}

/**
 * Correlates one privacy-safe fingerprint with distinct synthetic/demo reports.
 * It requires multiple recent matches before naming a campaign.
 */
export function matchCampaign(candidate, { incidents = getDemoIncidents(), now = new Date() } = {}) {
  const fingerprint = createFingerprint(candidate);
  const candidateKey = fingerprintKey(fingerprint);
  const matched = []; const seen = new Set(); const seenReportSignatures = new Set();
  for (const incident of incidents) {
    const reportSignature = `${fingerprintKey(incident.fingerprint || incident)}|${incident.createdAt}`;
    if (isDuplicateReport({ fingerprint }, incident, now) || seen.has(incident.id) || seenReportSignatures.has(reportSignature)) continue;
    seen.add(incident.id);
    seenReportSignatures.add(reportSignature);
    const baseScore = fingerprintSimilarity(fingerprint, incident);
    const score = Number((baseScore * temporalWeight(incident.createdAt, now)).toFixed(3));
    if (score >= 0.28) matched.push({ ...incident, baseScore, score, ageDays: ageDays(incident.createdAt, now) });
  }
  matched.sort((a, b) => b.score - a.score);
  const strong = matched.filter((item) => item.score >= 0.55);
  const recentStrong = strong.filter((item) => item.ageDays <= 45);
  let campaignStatus = 'NO_CAMPAIGN';
  if (recentStrong.length >= 10 && new Set(recentStrong.map((item) => item.createdAt.slice(0, 7))).size >= 2) campaignStatus = 'HIGH_CONFIDENCE_CAMPAIGN';
  else if (recentStrong.length >= 3) campaignStatus = 'LIKELY_CAMPAIGN';
  else if (recentStrong.length >= 2) campaignStatus = 'EMERGING_PATTERN';
  const primary = matched[0];
  const confidence = campaignStatus === 'HIGH_CONFIDENCE_CAMPAIGN' ? 'HIGH' : campaignStatus === 'LIKELY_CAMPAIGN' ? 'HIGH' : campaignStatus === 'EMERGING_PATTERN' ? 'MEDIUM' : 'LOW';
  return {
    campaignStatus, campaignId: campaignStatus === 'NO_CAMPAIGN' ? null : `demo-${fingerprint.scamCategory || 'pattern'}`,
    campaignName: campaignStatus === 'NO_CAMPAIGN' ? null : `${fingerprint.impersonationTarget || 'Unknown'} ${fingerprint.scamCategory || 'social engineering'} pattern`,
    similarityScore: primary?.score || 0, matchingReportCount: matched.length, confidence,
    attackPattern: { fingerprint, recentStrongMatches: recentStrong.length, matchingIncidentIds: matched.map((item) => item.id), dataLabel: 'Synthetic/demo campaign data' }
  };
}
