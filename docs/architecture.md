# RootLens Architecture

## Current MVP

The investigation pipeline is separated from the HTTP and UI layers:

- `backend/app/api/routes` exposes health and versioned investigation endpoints.
- `backend/app/config` contains upload limits, CORS origins, and local data location.
- `backend/app/services/ingestion.py` validates extensions, decodes, parses, and normalizes log, text, CSV, JSON, and JSON Lines files.
- `backend/app/services/investigation.py` applies rule-based detections, repeated-event grouping, timestamp/component/category correlation, evidence-linked candidate ranking, explanations, and recommendations.
- `backend/app/services/history.py` stores analysis results in a local SQLite database.
- `backend/app/services/reports.py` produces JSON and PDF reports using the Python standard library.
- `frontend/src/services/api.ts` owns typed API calls; `frontend/src/App.tsx` renders upload validation, investigation history, analysis findings, evidence, timeline, and exports from API responses.

`frontend/vite.config.ts` proxies `/api/v1` requests to the local FastAPI service.
Analysis and history are local to the machine. Stored results include original
log lines to preserve evidence traceability.

## Investigation boundaries

Detection is based on explicit rule patterns and rule-specific context. Correlation
requires events within five minutes and either a shared service/host or a
recognized relationship between rule categories. Correlation indicates
relationship, not causation. Root-cause candidates include their evidence and
scoring rationale; scores are ranking signals, not probabilities. Recovery text
is surfaced as context and does not erase the observed event.

## Not included in V1

There is no authentication or authorization, remote/cloud storage, comparison
workflow, custom rule editor, or multi-user deployment configuration. Production
deployment requires these controls and operational review.
