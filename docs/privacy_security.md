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
- Account passwords are stored as salted scrypt hashes; bearer session tokens
  are stored as SHA-256 hashes and expire after the configured session TTL.
- Investigation API endpoints require a valid session and scope reads, writes,
  and deletion to the authenticated account.
- Users can remove individual investigations with
  `DELETE /api/v1/investigations/{id}`.
- Uploaded data is not transmitted to external AI services or third parties.

## Limitations and operator responsibilities

Authentication is intended for local workspace privacy and does not provide
rate limiting, MFA, password recovery, or production deployment hardening. Do
not expose the API to an untrusted network without a security review and
additional operational controls. Investigations persist until deleted; deleting
a row is logical application deletion, not a guarantee of forensic media
erasure. RootLens does not currently mask secrets in saved evidence or server
reports, so treat the database and exported reports as sensitive. Avoid
uploading logs you are not authorized to process.
