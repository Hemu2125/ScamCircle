import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateRisk } from '../lib/riskEngine.js';
import { matchCampaign } from '../lib/campaignMatcher.js';
import { syntheticIncidents } from '../data/incidents.js';

const now = new Date('2026-08-15T12:00:00Z');
const bankOtp = { scamCategory: 'bank_account_takeover', impersonationTarget: 'bank', requestedActions: ['otp_request'], targetAssets: ['bank_account'], urgency: true, threats: ['account suspension'], techniques: ['authority_impersonation', 'urgency'] };

test('generic bank interaction remains uncertain', () => assert.equal(evaluateRisk({ fingerprint: { impersonationTarget: 'bank' } }).level, 'UNCERTAIN'));
test('a report with no security information remains uncertain', () => assert.equal(evaluateRisk({}).level, 'UNCERTAIN'));
test('OTP plus suspension threat is high risk', () => assert.equal(evaluateRisk({ fingerprint: bankOtp }).level, 'HIGH_RISK'));
test('independently verified normal support is low', () => assert.equal(evaluateRisk({ context: { user_initiated_contact: true, independently_verified: true, no_sensitive_request: true, normal_support_workflow: true } }).level, 'LOW'));
test('no match produces no campaign', () => assert.equal(matchCampaign({ scamCategory: 'other', impersonationTarget: 'museum', requestedActions: [], targetAssets: [], urgency: false, threats: [], techniques: [] }, { now }).campaignStatus, 'NO_CAMPAIGN'));
test('weak match is not promoted to campaign', () => assert.equal(matchCampaign({ scamCategory: 'bank_account_takeover', impersonationTarget: null, requestedActions: [], targetAssets: [], urgency: false, threats: [], techniques: [] }, { now }).campaignStatus, 'NO_CAMPAIGN'));
test('multiple strong matches form a likely campaign', () => assert.equal(matchCampaign(bankOtp, { now }).campaignStatus, 'LIKELY_CAMPAIGN'));
test('duplicate report does not count as an independent match', () => assert.equal(matchCampaign(bankOtp, { incidents: [{ id: 'same', createdAt: '2026-08-15T11:00:00Z', fingerprint: bankOtp }], now }).matchingReportCount, 0));
test('old report has lower temporal similarity', () => { const current = matchCampaign(bankOtp, { incidents: syntheticIncidents.filter((item) => item.id === 'bank-otp-01'), now }); const old = matchCampaign(bankOtp, { incidents: syntheticIncidents.filter((item) => item.id === 'bank-otp-stale'), now }); assert.ok(current.similarityScore > old.similarityScore); });
test('unrelated incident does not match a bank pattern', () => assert.equal(matchCampaign(bankOtp, { incidents: syntheticIncidents.filter((item) => item.id === 'unrelated-01'), now }).matchingReportCount, 0));
test('a single matching report does not create a campaign', () => {
  const incident = { id: 'one', createdAt: '2026-08-13T09:00:00Z', fingerprint: bankOtp };
  const result = matchCampaign(bankOtp, { incidents: [incident], now });
  assert.equal(result.campaignStatus, 'NO_CAMPAIGN'); assert.equal(result.matchingReportCount, 1);
});
test('fake bank OTP demo fingerprint is high risk and finds synthetic community evidence', () => {
  const risk = evaluateRisk({ fingerprint: bankOtp }); const campaign = matchCampaign(bankOtp, { now });
  assert.equal(risk.level, 'HIGH_RISK'); assert.equal(bankOtp.impersonationTarget, 'bank'); assert.ok(bankOtp.requestedActions.includes('otp_request')); assert.equal(bankOtp.urgency, true); assert.ok(bankOtp.threats.includes('account suspension')); assert.notEqual(campaign.campaignStatus, 'NO_CAMPAIGN'); assert.ok(campaign.matchingReportCount >= 3);
});
test('two strong reports are emerging and ten strong reports are high confidence', () => {
  const records = Array.from({ length: 10 }, (_, index) => ({ id: `campaign-${index}`, createdAt: `2026-${index < 5 ? '08' : '07'}-${String(5 + (index % 5)).padStart(2, '0')}T09:00:00Z`, fingerprint: bankOtp }));
  assert.equal(matchCampaign(bankOtp, { incidents: records.slice(0, 2), now }).campaignStatus, 'EMERGING_PATTERN');
  assert.equal(matchCampaign(bankOtp, { incidents: records, now }).campaignStatus, 'HIGH_CONFIDENCE_CAMPAIGN');
});
test('identical timestamped duplicate records do not inflate a campaign', () => {
  const original = { id: 'original', createdAt: '2026-08-03T09:00:00Z', fingerprint: bankOtp };
  const duplicate = { ...original, id: 'duplicate' };
  assert.equal(matchCampaign(bankOtp, { incidents: [original, duplicate], now }).matchingReportCount, 1);
});
test('courier payment and gift-card request is at least suspicious', () => {
  const risk = evaluateRisk({ fingerprint: { scamCategory: 'delivery_fee', impersonationTarget: 'courier', requestedActions: ['payment_transfer_request', 'unusual_payment_method'], targetAssets: ['payment_card'], urgency: true, threats: [], techniques: ['authority_impersonation'] } });
  assert.ok(['SUSPICIOUS', 'HIGH_RISK'].includes(risk.level));
});
