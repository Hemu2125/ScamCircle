export const RISK_WEIGHTS = Object.freeze({
  otp_request: 34, password_request: 30, credential_request: 30, remote_access_request: 32, payment_transfer_request: 28, suspicious_link: 24, unusual_payment_method: 22,
  authority_impersonation: 16, urgency: 14, threat: 16, fear: 12, account_suspension_claim: 16,
  user_initiated_contact: -16, independently_verified: -28, no_sensitive_request: -14, normal_support_workflow: -12
});
const STRONG = new Set(['otp_request', 'password_request', 'credential_request', 'remote_access_request', 'payment_transfer_request', 'suspicious_link', 'unusual_payment_method']);
const MODERATE = new Set(['authority_impersonation', 'urgency', 'threat', 'fear', 'account_suspension_claim']);
const LEGITIMACY = new Set(['user_initiated_contact', 'independently_verified', 'no_sensitive_request', 'normal_support_workflow']);
const aliases = { otp: 'otp_request', password: 'password_request', credentials: 'credential_request', credential: 'credential_request', remote_access: 'remote_access_request', payment_request: 'payment_transfer_request', transfer: 'payment_transfer_request', link: 'suspicious_link', malicious_link: 'suspicious_link', threat_or_penalty: 'threat', account_suspension: 'account_suspension_claim' };
function normalize(value) { return aliases[String(value || '').toLowerCase().replaceAll(' ', '_')] || String(value || '').toLowerCase().replaceAll(' ', '_'); }
function humanize(value) { return value.replaceAll('_', ' '); }

/** Collects known deterministic signals from AI observations and user-verified context. */
export function collectRiskSignals({ assessment = {}, fingerprint = {}, context = {} } = {}) {
  const signals = new Set();
  (assessment.signals || []).filter((signal) => signal.present).forEach((signal) => signals.add(normalize(signal.type)));
  [...(fingerprint.requestedActions || []), ...(fingerprint.targetAssets || []), ...(fingerprint.techniques || [])].forEach((value) => signals.add(normalize(value)));
  if (fingerprint.urgency) signals.add('urgency');
  if ((fingerprint.threats || []).length) signals.add('threat');
  Object.entries(context).filter(([, present]) => present).forEach(([name]) => signals.add(normalize(name)));
  return [...signals].filter((signal) => RISK_WEIGHTS[signal] !== undefined);
}

/** Calculates a transparent risk result without accepting an LLM-provided risk score. */
export function evaluateRisk(input = {}) {
  const signals = collectRiskSignals(input);
  const positive = signals.filter((signal) => !LEGITIMACY.has(signal));
  const strong = positive.filter((signal) => STRONG.has(signal));
  const moderate = positive.filter((signal) => MODERATE.has(signal));
  const score = Math.max(0, Math.min(100, signals.reduce((total, signal) => total + RISK_WEIGHTS[signal], 0)));
  let level = 'UNCERTAIN';
  if (positive.length) { if (score >= 65 && (strong.length >= 1 || moderate.length >= 3)) level = 'HIGH_RISK'; else if (score >= 25) level = 'SUSPICIOUS'; else level = 'LOW'; } else if (signals.some((signal) => LEGITIMACY.has(signal))) level = 'LOW';
  const confidence = !positive.length ? 'LOW' : strong.length >= 2 || (strong.length && moderate.length >= 2) ? 'HIGH' : positive.length >= 2 ? 'MEDIUM' : 'LOW';
  const reasons = signals.map((signal) => `${RISK_WEIGHTS[signal] > 0 ? '+' : ''}${RISK_WEIGHTS[signal]}: ${humanize(signal)}`);
  if (level === 'UNCERTAIN') reasons.push('Insufficient observable evidence for a stronger classification.');
  return { score, level, confidence, reasons };
}

export function assessRisk(signals = {}, campaign) {
  const result = evaluateRisk({ assessment: { signals: (signals.tactics || []).map((type) => ({ type, present: true })) }, fingerprint: { techniques: signals.tactics || [] } });
  if (campaign?.campaignStatus === 'LIKELY_CAMPAIGN' || campaign?.campaignStatus === 'HIGH_CONFIDENCE_CAMPAIGN') result.reasons.push('Related privacy-safe campaign pattern observed.');
  return { ...result, classification: result.level };
}
