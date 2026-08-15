// Synthetic/demo campaign metadata only. Never treat these as real-world intelligence.
export const SYNTHETIC_REFERENCE_NOW = '2026-08-15T12:00:00Z';
export const syntheticCampaigns = [
  { id: 'demo-bank-otp', name: 'Synthetic bank OTP pattern', category: 'bank_account_takeover', expectedStatus: 'LIKELY_CAMPAIGN', description: 'Seven independent synthetic bank OTP reports.' },
  { id: 'demo-courier-fee', name: 'Synthetic courier customs-fee pattern', category: 'delivery_fee', expectedStatus: 'LIKELY_CAMPAIGN', description: 'Four independent synthetic customs-fee reports.' },
  { id: 'demo-job-fee', name: 'Synthetic job fee pattern', category: 'job_offer', expectedStatus: 'EMERGING_PATTERN', description: 'Two independent synthetic recruitment-fee reports.' },
  { id: 'demo-investment', name: 'Synthetic investment deposit pattern', category: 'investment', expectedStatus: 'HIGH_CONFIDENCE_CAMPAIGN', description: 'Ten independent synthetic reports across two recent months.' }
];
