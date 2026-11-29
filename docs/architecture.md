# RootLens Architecture

## Current MVP

The investigation pipeline is separated from the HTTP and UI layers:

- `backend/app/api/routes` exposes health, account authentication, and versioned investigation endpoints.
- `backend/app/config` contains upload limits, CORS origins, session lifetime, and local data location.
- `backend/app/services/ingestion.py` validates extensions, decodes, parses, and normalizes log, text, CSV, JSON, and JSON Lines files.
- `backend/app/services/investigation.py` applies rule-based detections, repeated-event grouping, timestamp/component/category correlation, evidence-linked candidate ranking, explanations, and recommendations.
- `backend/app/services/auth.py` stores salted password hashes and hashed expiring bearer sessions in SQLite.
- `backend/app/services/history.py` stores account-scoped analysis results in a local SQLite database.
- `backend/app/services/reports.py` produces JSON and PDF reports using the Python standard library.
- `frontend/src/services/api.ts` owns typed authenticated API calls; `frontend/src/App.tsx` coordinates sign-in, overview, browser-side analysis, and account persistence.
- `frontend/src/lib/localAnalysis.ts` parses logs in the browser, creates evidence-backed findings, timeline buckets, and timestamp-ordered correlation leads.
- `frontend/src/components/InvestigationWorkspace.tsx` presents the investigation story, interactive event flows, findings, and filtered raw evidence.

`frontend/vite.config.ts` proxies `/api/v1` requests to the local FastAPI service.
Analysis and history are local to the machine. Uploaded content is analyzed in
the browser and posted to the local API for account-scoped history; stored
results include original log lines to preserve evidence traceability.

## Investigation boundaries

Detection is based on explicit rule patterns and rule-specific context. Correlation
requires events within five minutes and either a shared service/host or a
recognized relationship between rule categories. Correlation indicates
relationship, not causation. Root-cause candidates include their evidence and
scoring rationale; scores are ranking signals, not probabilities. Recovery text
is surfaced as context and does not erase the observed event.

## Not included in V1

There is no remote/cloud storage, password recovery, MFA, rate limiting, custom
rule editor, or production multi-user deployment configuration. Production
deployment requires these controls and operational review.
