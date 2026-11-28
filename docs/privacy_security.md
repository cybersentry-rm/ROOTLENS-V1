# Privacy and Security

## Implemented controls

- The API accepts only `.log`, `.txt`, `.csv`, and `.json` names and limits uploads
  to 10 files, 10 MiB each, and 25 MiB total by default.
- Upload content is read in bounded chunks and parsed in memory; uploaded files
  are not executed or written to a user-provided path.
- File names are reduced to safe basenames before appearing in results.
- Raw log content is not written to application logs. Parse errors return bounded,
  user-facing messages.
- Analysis results and evidence are stored only in a local SQLite database under
  `%LOCALAPPDATA%\RootLens` by default (configurable with `DATA_DIR`). Original
  lines are retained in the saved analysis to support evidence traceability.
- Users can remove individual investigations from local history through the UI
  or `DELETE /api/v1/investigations/{id}`.
- Uploaded data is not transmitted to external AI services or third parties.

## Limitations and operator responsibilities

The API has no authentication or authorization and is intended for local
development bound to loopback. Do not expose it to an untrusted network without
adding access controls, deployment hardening, and a retention policy.
Investigations persist until deleted; deleting a row is logical application
deletion, not a guarantee of forensic media erasure. RootLens does not currently
mask secrets in saved evidence or reports, so treat exported reports as
sensitive. Avoid uploading logs you are not authorized to process.
