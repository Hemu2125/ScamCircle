import test from 'node:test';
import assert from 'node:assert/strict';
import { demoScenarios } from '../data/demoScenarios.js';
import { SYNTHETIC_REFERENCE_NOW } from '../data/campaigns.js';
import { syntheticIncidents } from '../data/incidents.js';
import { evaluateRisk } from '../lib/riskEngine.js';
import { matchCampaign } from '../lib/campaignMatcher.js';

const now = new Date(SYNTHETIC_REFERENCE_NOW);

test('synthetic incident dataset has required coverage and no real-world source label', () => {
  assert.ok(syntheticIncidents.length >= 25 && syntheticIncidents.length <= 32);
  assert.ok(syntheticIncidents.every((incident) => incident.source === 'SYNTHETIC_DEMO'));
  assert.ok(syntheticIncidents.some((incident) => incident.id === 'bank-otp-duplicate'));
  assert.ok(syntheticIncidents.some((incident) => incident.id === 'bank-otp-stale'));
});
test('offline demo scenarios reproduce deterministic risk and campaign expectations', () => {
  for (const scenario of demoScenarios) {
    const risk = evaluateRisk({ fingerprint: scenario.fingerprint, context: scenario.context });
    const campaign = matchCampaign(scenario.fingerprint, { now });
    assert.equal(risk.level, scenario.expectedRiskLevel, scenario.title);
    assert.equal(campaign.campaignStatus, scenario.expectedCampaignBehavior, scenario.title);
  }
});
test('seeded campaign fixtures produce all deterministic campaign states', () => {
  const sample = (id) => syntheticIncidents.find((incident) => incident.id === id).fingerprint;
  assert.equal(matchCampaign(sample('unrelated-01'), { now }).campaignStatus, 'NO_CAMPAIGN');
  assert.equal(matchCampaign(sample('job-01'), { now }).campaignStatus, 'EMERGING_PATTERN');
  assert.equal(matchCampaign(sample('bank-otp-01'), { now }).campaignStatus, 'LIKELY_CAMPAIGN');
  assert.equal(matchCampaign(sample('investment-01'), { now }).campaignStatus, 'HIGH_CONFIDENCE_CAMPAIGN');
});
