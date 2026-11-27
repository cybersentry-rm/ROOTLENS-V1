# RootLens V1

RootLens is a local-first log intelligence and root cause investigation platform.

**Product owner:** CYEROM  
**Founder:** Reegan Aakish C  
**Co-founder:** Ebinesh K

## Phase 1 Foundation

The initial implementation provides:

- An isolated React, TypeScript, Vite and Tailwind frontend.
- A modular FastAPI backend.
- A public `/api/v1/health` endpoint.
- A frontend health-status page.
- A development proxy from the frontend to the backend.

The existing workspace's SADA network-monitor application is preserved and is not modified as part of this foundation.

## Install dependencies

```powershell
cd H:\GEE_BEE\Vinod\project3\naiss_nms
python -m venv rootlens\.venv
rootlens\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r rootlens\backend\requirements.txt

cd rootlens\frontend
npm install
npm install lucide-react recharts tailwindcss @tailwindcss/vite
npm install -D vitest jsdom @testing-library/react @testing-library/jest-dom
```

## Run the applications

Backend:

```powershell
cd H:\GEE_BEE\Vinod\project3\naiss_nms
rootlens\.venv\Scripts\Activate.ps1
cd rootlens\backend
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Frontend:

```powershell
cd H:\GEE_BEE\Vinod\project3\naiss_nms\rootlens\frontend
npm run dev
```

Open `http://localhost:5173`. API documentation is available at `http://127.0.0.1:8000/docs`.

## Test

```powershell
cd H:\GEE_BEE\Vinod\project3\naiss_nms\rootlens\backend
pytest

cd ..\frontend
npm run build
npm run lint
```
