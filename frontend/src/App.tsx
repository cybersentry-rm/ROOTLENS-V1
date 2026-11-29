import { useEffect, useState } from 'react'
import { Activity, LogOut, ShieldCheck } from 'lucide-react'

import { AuthScreen } from './components/AuthScreen'
import { InvestigationWorkspace } from './components/InvestigationWorkspace'
import { LandingScreen } from './components/LandingScreen'
import { OverviewScreen } from './components/OverviewScreen'
import { incidentSamples, type IncidentSample } from './data/samples'
import {
  analyzeFiles as persistInvestigation,
  getCurrentUser,
  login,
  logout,
  register,
  setAuthToken,
  type AuthUser,
} from './services/api'
import {
  analyzeFilesLocally,
  analyzeTextInputs,
  createTextSource,
  type AnalysisResult,
  type ParseProgress,
} from './lib/localAnalysis'

type BusyState = 'analysis' | 'baseline' | null
type AuthState = 'loading' | 'anonymous' | 'authenticated'

function App() {
  const [authState, setAuthState] = useState<AuthState>(
    () => (sessionStorage.getItem('rootlens-token') ? 'loading' : 'anonymous'),
  )
  const [user, setUser] = useState<AuthUser | null>(null)
  const [authBusy, setAuthBusy] = useState(false)
  const [authError, setAuthError] = useState<string | null>(null)
  const [overviewOpen, setOverviewOpen] = useState(true)
  const [storageNotice, setStorageNotice] = useState<string | null>(null)
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null)
  const [baseline, setBaseline] = useState<AnalysisResult | null>(null)
  const [diffMode, setDiffMode] = useState(false)
  const [busy, setBusy] = useState<BusyState>(null)
  const [progress, setProgress] = useState<ParseProgress | null>(null)
  const [baselineError, setBaselineError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const token = sessionStorage.getItem('rootlens-token')
    if (!token) return
    setAuthToken(token)
    getCurrentUser()
      .then((currentUser) => {
        setUser(currentUser)
        setAuthState('authenticated')
      })
      .catch(() => {
        setAuthToken(null)
        setAuthState('anonymous')
      })
  }, [])

  async function submitAuth(email: string, password: string, createAccount: boolean) {
    setAuthBusy(true)
    setAuthError(null)
    try {
      if (createAccount) await register(email, password)
      const session = await login(email, password)
      setAuthToken(session.access_token)
      setUser(session.user)
      setOverviewOpen(true)
      setAuthState('authenticated')
    } catch (reason) {
      setAuthError(reason instanceof Error ? reason.message : 'Could not sign in.')
    } finally {
      setAuthBusy(false)
    }
  }

  async function signOut() {
    let revokeError: string | null = null
    try {
      await logout()
    } catch (reason) {
      revokeError = reason instanceof Error ? reason.message : 'The server session could not be revoked.'
    }
    setAuthToken(null)
    setUser(null)
    setAnalysis(null)
    setAuthError(
      revokeError
        ? `Signed out on this device, but the server session could not be revoked: ${revokeError}`
        : null,
    )
    setAuthState('anonymous')
  }

  async function saveToAccount(files: File[]): Promise<string | null> {
    const supported = files.every((file) => /\.(log|txt|json|csv)$/i.test(file.name))
    if (!supported) {
      return 'Compressed archives are analyzed locally and are not saved to account history.'
    }
    try {
      await persistInvestigation(files)
      return null
    } catch (reason) {
      const message = reason instanceof Error ? reason.message : 'The server could not save this investigation.'
      return `Analysis completed locally but was not saved to account history: ${message}`
    }
  }

  async function runFiles(files: File[]) {
    setError(null)
    setBusy('analysis')
    setProgress(null)
    try {
      const result = await analyzeFilesLocally(files, setProgress)
      const saveNotice = await saveToAccount(files)
      setAnalysis(result)
      setStorageNotice(saveNotice)
      setOverviewOpen(false)
      setBaseline(null)
      setDiffMode(false)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Local analysis failed.')
    } finally {
      setBusy(null)
      setProgress(null)
    }
  }

  async function runPastedText(text: string) {
    setError(null)
    setBusy('analysis')
    setProgress(null)
    try {
      const source = createTextSource('pasted-logs.txt', text)
      const result = await analyzeTextInputs([source], setProgress)
      const saveNotice = await saveToAccount([new File([text], 'pasted-logs.txt', { type: 'text/plain' })])
      setAnalysis(result)
      setStorageNotice(saveNotice)
      setOverviewOpen(false)
      setBaseline(null)
      setDiffMode(false)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Local analysis failed.')
    } finally {
      setBusy(null)
      setProgress(null)
    }
  }

  async function runSample(sample: IncidentSample) {
    setError(null)
    setBusy('analysis')
    setProgress(null)
    try {
      const inputs = sample.files.map((file) => createTextSource(file.name, file.text))
      const result = await analyzeTextInputs(inputs, setProgress)
      const saveNotice = await saveToAccount(sample.files.map((file) => new File([file.text], file.name)))
      setAnalysis(result)
      setStorageNotice(saveNotice)
      setOverviewOpen(false)
      setBaseline(null)
      setDiffMode(false)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Sample analysis failed.')
    } finally {
      setBusy(null)
      setProgress(null)
    }
  }

  async function runBaseline(files: File[]) {
    setBaselineError(null)
    setBusy('baseline')
    setProgress(null)
    try {
      const result = await analyzeFilesLocally(files, setProgress)
      setBaseline(result)
      setDiffMode(true)
    } catch (reason) {
      setBaselineError(reason instanceof Error ? reason.message : 'Baseline analysis failed.')
    } finally {
      setBusy(null)
      setProgress(null)
    }
  }

  function startNewFile() {
    setAnalysis(null)
    setBaseline(null)
    setDiffMode(false)
    setProgress(null)
    setBusy(null)
    setError(null)
    setBaselineError(null)
    setStorageNotice(null)
    setOverviewOpen(false)
  }

  function openOverview() {
    setAnalysis(null)
    setBaseline(null)
    setDiffMode(false)
    setProgress(null)
    setBusy(null)
    setError(null)
    setOverviewOpen(true)
  }

  const currentSample = incidentSamples.find((sample) =>
    analysis?.files.some((file) => sample.files.some((source) => source.name === file.name)),
  )

  return (
    <div className="app-shell">
      {authState === 'loading' ? (
        <main className="auth-loading"><span className="spinner" /> Restoring secure session…</main>
      ) : authState === 'anonymous' ? (
        <AuthScreen busy={authBusy} error={authError} onSubmit={(email, password, create) => void submitAuth(email, password, create)} />
      ) : (
        <>
          <header className="app-topbar">
            <button type="button" className="brand-lockup" onClick={openOverview} aria-label="RootLens overview">
              <span className="brand-mark"><Activity size={17} /></span>
              <span className="brand-name">Root<span>Lens</span></span>
              <i className="brand-divider" />
              <span className="brand-company">INSPECTOR</span>
            </button>
            <div className="topbar-actions">
              <div className="privacy-pill">
                <ShieldCheck size={15} />
                <span>Private workspace <b>·</b> local-first analysis</span>
              </div>
              {!overviewOpen && <button type="button" className="toolbar-button overview-nav" onClick={openOverview}>Overview</button>}
              <span className="user-email">{user?.email}</span>
              <button type="button" className="toolbar-button signout-button" onClick={() => void signOut()} aria-label="Sign out">
                <LogOut size={14} /> Sign out
              </button>
            </div>
          </header>

          {storageNotice && analysis && <div role="status" className="storage-notice">{storageNotice}</div>}
          {analysis ? (
            <InvestigationWorkspace
              analysis={analysis}
              baseline={baseline}
              diffMode={diffMode}
              baselineBusy={busy === 'baseline'}
              baselineProgress={busy === 'baseline' ? progress : null}
              baselineError={baselineError}
              onNewFile={startNewFile}
              onAnalyzeBaseline={(files) => void runBaseline(files)}
              onToggleDiff={() => setDiffMode((value) => !value)}
              onDismissBaselineError={() => setBaselineError(null)}
            />
          ) : overviewOpen ? (
            <OverviewScreen onStartInvestigation={startNewFile} />
          ) : (
            <LandingScreen
              busy={busy === 'analysis'}
              progress={busy === 'analysis' ? progress : null}
              error={error}
              onAnalyzeFiles={(files) => void runFiles(files)}
              onAnalyzeText={(text) => void runPastedText(text)}
              onSample={(sample) => void runSample(sample)}
            />
          )}
        </>
      )}

      <span className="sr-only" aria-live="polite">
        {busy === 'analysis'
          ? 'Analyzing logs locally'
          : busy === 'baseline'
            ? 'Analyzing baseline locally'
            : currentSample
              ? `Loaded sample ${currentSample.title}`
              : analysis
                ? 'Investigation results are ready'
                : authState === 'authenticated'
                  ? 'Inspector overview'
                  : 'Sign in to RootLens Inspector'}
      </span>
    </div>
  )
}

export default App
