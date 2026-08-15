# ScamCircle

ScamCircle is a production-oriented hackathon MVP for voice-first, privacy-preserving social-engineering intelligence. It accepts a spoken or typed report, redacts common PII before AI processing, extracts observable signals, calculates a deterministic risk assessment, correlates a privacy-safe fingerprint with synthetic demo incidents, and creates a shareable safety alert.

## Safety model

- OpenAI extracts observable signals only; it does not make the final risk decision.
- The deterministic risk engine returns `LOW`, `SUSPICIOUS`, `HIGH_RISK`, or `UNCERTAIN` with explainable reasons.
- Raw audio is never persisted. Direct identifiers are redacted before model processing and are excluded from community intelligence and sharing.
- All bundled incident and campaign data is explicitly synthetic/demo-only.

## Run locally

```bash
npm install
npm test
npm run lint
npm run build
npm run dev
```

Set `OPENAI_API_KEY` on the server for live extraction. The built-in demo scenarios work without it.

## Limits

This is not a production-ready fraud decision system. It uses heuristic PII detection and synthetic campaign data; real deployment needs authenticated users, durable aggregate storage, rate limiting, monitoring, and a privacy/compliance review.
