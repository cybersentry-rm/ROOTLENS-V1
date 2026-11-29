# API and Analysis Contract

All routes use the `/api/v1` prefix. Upload `files` as repeated multipart fields.
Register or sign in before calling investigation routes. Use the returned bearer
token in the `Authorization` header. Investigation data is isolated by account.

The analysis request returns and saves one investigation containing:

- File names, byte counts, parsed counts, and non-fatal parser warnings.
- Normalized events with source file, line number, message, and original line.
- Rule-based findings with severity, first/last occurrence, component, evidence,
  related events, and any nearby recovery context.
- Candidate explanations with score, confidence label, evidence IDs, and
  reasoning. Scores rank candidates and are not probabilities.
- Correlation groups, recommendations, technical/simple explanations, and a
  conclusion that distinguishes observations from hypotheses.

Supported common fields are timestamp, level/severity, hostname, service,
process ID, event ID, and message. For unrecognized text formats, each non-empty
line is retained as an event with fields inferred only when recognized.

Invalid extensions, empty inputs, malformed structured input, and size-limit
violations return an HTTP error with a `detail.code` and a user-facing
`detail.message`. JSON Lines can contain malformed lines; valid objects are
processed and skipped lines are reported as warnings. A JSON or CSV file with
no parseable records is rejected.

## Endpoints

- `POST /auth/register`: create an account (`email`, `password`; minimum 12
  characters).
- `POST /auth/login`: authenticate and receive a bearer session token.
- `GET /auth/me`: return the current account; requires authentication.
- `POST /auth/logout`: revoke the current session.
- `POST /investigations/validate`: parses and returns a preview without saving.
- `POST /investigations`: parses, analyzes, and stores the investigation.
- `GET /investigations?limit=50`: lists recent saved investigations.
- `GET /investigations/{id}`: returns the saved analysis.
- `GET /investigations/{id}/events`: returns normalized events in time order.
- `GET /investigations/{id}/correlations`: returns correlation groups.
- `GET /investigations/{id}/recommendations`: returns finding-linked actions.
- `GET /investigations/{id}/findings/{finding_id}?mode=technical|simple`:
  returns one finding with the selected explanation.
- `GET /investigations/{id}/report?format=json|pdf`: downloads the report.
- `DELETE /investigations/{id}`: removes the saved history record.

Correlation uses a five-minute window plus a shared service/host or a configured
relationship between detected categories. Events without parseable timestamps
cannot establish temporal correlation. Nearby healthy/recovery messages are
shown as context, not as evidence that an earlier failure did not occur.
Browser-side multi-event chains use a 15-minute window and require comparable
timestamps and a direct identity or same-host match. Flow-step selection
cross-filters the findings and raw evidence to the events supporting that step.
