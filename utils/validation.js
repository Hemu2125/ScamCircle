import { z } from 'zod';

export const analysisRequestSchema = z.object({ transcript: z.string().trim().min(12, 'Please provide a fuller description.').max(5000, 'Description is too long.') }).strict();

const signalSchema = z.object({ type: z.string().min(1).max(80), present: z.boolean(), evidence: z.string().max(320) }).strict();
export const extractionSchema = z.object({
  assessment: z.object({ scamCategory: z.string().max(80).nullable(), confidence: z.enum(['LOW', 'MEDIUM', 'HIGH']), signals: z.array(signalSchema).max(20) }).strict(),
  fingerprint: z.object({ impersonationTarget: z.string().max(120).nullable(), requestedActions: z.array(z.string().max(120)).max(12), targetAssets: z.array(z.string().max(120)).max(12), urgency: z.boolean(), threats: z.array(z.string().max(160)).max(12), techniques: z.array(z.string().max(120)).max(12) }).strict(),
  userGuidance: z.object({ doNot: z.array(z.string().max(180)).max(6), do: z.array(z.string().max(180)).max(6) }).strict(),
  voiceResponse: z.string().max(420)
}).strict();

export const extractionJsonSchema = {
  type: 'object', additionalProperties: false, required: ['assessment', 'fingerprint', 'userGuidance', 'voiceResponse'], properties: {
    assessment: { type: 'object', additionalProperties: false, required: ['scamCategory', 'confidence', 'signals'], properties: { scamCategory: { type: ['string', 'null'] }, confidence: { type: 'string', enum: ['LOW', 'MEDIUM', 'HIGH'] }, signals: { type: 'array', maxItems: 20, items: { type: 'object', additionalProperties: false, required: ['type', 'present', 'evidence'], properties: { type: { type: 'string' }, present: { type: 'boolean' }, evidence: { type: 'string' } } } } } },
    fingerprint: { type: 'object', additionalProperties: false, required: ['impersonationTarget', 'requestedActions', 'targetAssets', 'urgency', 'threats', 'techniques'], properties: { impersonationTarget: { type: ['string', 'null'] }, requestedActions: { type: 'array', items: { type: 'string' } }, targetAssets: { type: 'array', items: { type: 'string' } }, urgency: { type: 'boolean' }, threats: { type: 'array', items: { type: 'string' } }, techniques: { type: 'array', items: { type: 'string' } } } },
    userGuidance: { type: 'object', additionalProperties: false, required: ['doNot', 'do'], properties: { doNot: { type: 'array', items: { type: 'string' } }, do: { type: 'array', items: { type: 'string' } } } }, voiceResponse: { type: 'string' }
  }
};
