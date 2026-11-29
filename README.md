# RootLens V1

RootLens is a local-first log investigation MVP from CYEROM. It normalizes uploaded
logs, applies transparent rule-based detections, correlates events, and presents
evidence-backed cause hypotheses and issue-specific next steps.

## Requirements

- Python 3.12 (the backend declares `>=3.12,<3.13`)
- Node.js and npm

## Run locally on Windows

Create the backend virtual environment and install its development dependencies
from the repository root:

```powershell
py -3.12 -m venv .venv
Set-Location backend
..\.venv\Scripts\python.exe -m pip install -r requirements.txt
..\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

In another terminal:

```powershell
Set-Location frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

Open <http://127.0.0.1:5173>. Vite proxies `/api/v1` to the FastAPI server.
Interactive API documentation is at <http://127.0.0.1:8000/docs>.

## API overview

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/health` | Health check |
| `POST` | `/api/v1/auth/register` | Create an account with a password |
| `POST` | `/api/v1/auth/login` | Sign in and receive a bearer token |
| `GET` | `/api/v1/auth/me` | Read the signed-in account |
| `POST` | `/api/v1/auth/logout` | Revoke the current session |
| `POST` | `/api/v1/investigations/validate` | Validate files and preview parsed events |
| `POST` | `/api/v1/investigations` | Analyze and save one or more files |
| `GET` | `/api/v1/investigations` | List recent investigations |
| `GET` | `/api/v1/investigations/{id}` | Reopen an investigation |
| `GET` | `/api/v1/investigations/{id}/events` | Read its normalized event timeline |
| `GET` | `/api/v1/investigations/{id}/correlations` | Read correlated event groups |
| `GET` | `/api/v1/investigations/{id}/recommendations` | Read finding-linked actions |
| `GET` | `/api/v1/investigations/{id}/findings/{finding_id}` | Read finding detail (`mode=technical` or `simple`) |
| `GET` | `/api/v1/investigations/{id}/report` | Download a JSON or PDF report (`format=json` or `pdf`) |
| `DELETE` | `/api/v1/investigations/{id}` | Remove an investigation from local history |

Supported extensions: `.log`, `.txt`, `.csv`, and `.json` (including JSON Lines).
The defaults allow up to 10 files, 10 MiB per file, and 25 MiB per request.
These limits can be changed with `MAX_UPLOAD_FILES`,
`MAX_UPLOAD_SIZE_BYTES`, and `MAX_REQUEST_SIZE_BYTES`.

## Local data and investigation limits

By default, the SQLite history database is stored under
`%LOCALAPPDATA%\RootLens\investigations.sqlite3` (Windows). Set `DATA_DIR` to
choose another local directory. User accounts, password hashes, sessions, and
account-scoped investigations share this database. Passwords are salted and
hashed; session tokens are stored as hashes. Saved analysis includes original
log lines as evidence; delete investigations from the API when they are no
longer needed. Uploaded content is not sent to an external analysis service.

Detection rules identify patterns, not confirmed causes. Correlation requires
timestamps plus a shared component or a recognized category relationship within
five minutes in the API, while the browser-side authentication and resource
chains require directly matching identities and timestamp order. Temporal
proximity is not proof of causation. Candidate scores are transparent ranking
signals, not calibrated probabilities. Authentication is intended for local
workspace privacy, not as a substitute for production deployment hardening.
Keep the development API bound to localhost.

## Tests and checks

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m pytest -q
..\.venv\Scripts\ruff.exe check app tests
Set-Location ..\frontend
npm test
npm run build
npm run lint
```

See [docs/architecture.md](docs/architecture.md),
[docs/privacy_security.md](docs/privacy_security.md), and
[docs/api.md](docs/api.md) for further details.
