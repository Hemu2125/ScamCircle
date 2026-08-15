import { syntheticIncidents } from '../data/incidents.js';
import { fingerprintKey } from './fingerprint.js';
/** Returns distinct synthetic/demo records. This MVP deliberately has no persistence. */
export function getDemoIncidents() { const seen = new Set(); return syntheticIncidents.filter((incident) => { const key = `${incident.id}|${fingerprintKey(incident.fingerprint)}|${incident.createdAt}`; if (seen.has(key)) return false; seen.add(key); return true; }); }
/** Identical fingerprint submitted in a short window is not counted as an independent report. */
export function isDuplicateReport(candidate, existing, now = new Date()) { const candidateKey = fingerprintKey(candidate.fingerprint || candidate); const ageHours = Math.abs(now - new Date(existing.createdAt)) / 36e5; return candidateKey === fingerprintKey(existing.fingerprint || existing) && ageHours <= 24; }
