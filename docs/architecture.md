# RootLens Architecture

## Phase 1

RootLens will keep log investigation logic independent from presentation code:

- `backend/app/api/routes` exposes versioned HTTP endpoints.
- `backend/app/config` owns application configuration.
- Frontend services and components will call only documented backend APIs.
- Browser-side persistence is reserved for the planned IndexedDB investigation store.

For V1, log content will remain local to the user's machine. The foundation does not implement cloud storage, external log transmission, authentication, or remote retention.
