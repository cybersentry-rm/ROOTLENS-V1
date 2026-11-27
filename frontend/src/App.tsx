import { useEffect, useState } from 'react'
import { Activity, ShieldCheck } from 'lucide-react'

function App() {
  const [backendStatus, setBackendStatus] = useState<'checking' | 'connected' | 'offline'>(
    'checking',
  )

  useEffect(() => {
    const controller = new AbortController()

    fetch('/api/v1/health', { signal: controller.signal })
      .then((response) => {
        if (!response.ok) throw new Error('Backend health check failed')
        return response.json()
      })
      .then((data: { status?: string }) => {
        setBackendStatus(data.status === 'ok' ? 'connected' : 'offline')
      })
      .catch((error: unknown) => {
        if (error instanceof DOMException && error.name === 'AbortError') return
        setBackendStatus('offline')
      })

    return () => controller.abort()
  }, [])

  return (
    <main className="min-h-screen bg-slate-100 text-slate-900">
      <section className="mx-auto flex min-h-screen max-w-3xl items-center px-6">
        <div className="w-full rounded-xl border border-slate-200 bg-white p-8 shadow-sm">
          <div className="mb-8 flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-blue-950 text-white">
              <Activity size={24} aria-hidden="true" />
            </div>
            <div>
              <p className="text-sm font-semibold uppercase tracking-widest text-blue-800">CYEROM</p>
              <h1 className="text-2xl font-bold">RootLens</h1>
            </div>
          </div>

          <p className="max-w-xl text-slate-600">
            Understand what happened. Discover why. Follow the evidence.
          </p>

          <div className="mt-8 flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 p-4">
            <div className="flex items-center gap-3">
              <ShieldCheck size={20} className="text-slate-500" aria-hidden="true" />
              <div>
                <p className="text-sm font-semibold">Backend connection</p>
                <p className="text-sm text-slate-500">FastAPI health endpoint</p>
              </div>
            </div>
            <span
              className={
                backendStatus === 'connected'
                  ? 'rounded-full bg-emerald-100 px-3 py-1 text-sm font-semibold text-emerald-800'
                  : backendStatus === 'offline'
                    ? 'rounded-full bg-red-100 px-3 py-1 text-sm font-semibold text-red-800'
                    : 'rounded-full bg-slate-200 px-3 py-1 text-sm font-semibold text-slate-700'
              }
            >
              {backendStatus === 'checking'
                ? 'Checking'
                : backendStatus === 'connected'
                  ? 'Connected'
                  : 'Offline'}
            </span>
          </div>
        </div>
      </section>
    </main>
  )
}

export default App
