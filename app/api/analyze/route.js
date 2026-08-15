import { NextResponse } from 'next/server';
import { extractSignals, sanitizeTranscript } from '@/lib/ai';
import { evaluateRisk } from '@/lib/riskEngine';
import { matchCampaign } from '@/lib/campaignMatcher';
import { analysisRequestSchema } from '@/utils/validation';

export const runtime = 'nodejs';
function errorResponse(message, status, code) { return NextResponse.json({ error: { code, message } }, { status }); }

/** Validates, redacts, then extracts observable signals. No raw transcript is persisted. */
export async function POST(request) {
  try {
    const { transcript } = analysisRequestSchema.parse(await request.json());
    const privacy = sanitizeTranscript(transcript);
    const extraction = await extractSignals(privacy.sanitizedTranscript);
    const risk = evaluateRisk(extraction);
    const campaign = matchCampaign(extraction.fingerprint);
    return NextResponse.json({ ...extraction, risk, campaign, privacy: { entities: privacy.entities }, sanitizedTranscript: privacy.sanitizedTranscript });
  } catch (error) {
    if (error?.code === 'AI_RATE_LIMITED') return errorResponse('Analysis is busy right now. Please wait a moment and try again.', 429, 'AI_RATE_LIMITED');
    if (error?.code === 'AI_UNAVAILABLE') return errorResponse('Analysis is temporarily unavailable. Please try again after server configuration is complete.', 503, 'AI_UNAVAILABLE');
    if (error?.code === 'AI_TIMEOUT') return errorResponse('Analysis took too long. Please try again.', 504, 'AI_TIMEOUT');
    if (error?.code === 'MALFORMED_AI_RESPONSE') return errorResponse('Analysis returned an invalid result. Please try again.', 502, 'INVALID_AI_RESPONSE');
    if (error?.name === 'ZodError' || error instanceof SyntaxError) return errorResponse('Please provide a valid incident description.', 400, 'INVALID_REQUEST');
    return errorResponse('Analysis is temporarily unavailable. Please try again.', 502, 'AI_ERROR');
  }
}
