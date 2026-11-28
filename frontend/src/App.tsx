import { useState } from 'react'
import { Activity, ShieldCheck } from 'lucide-react'

import { InvestigationWorkspace } from './components/InvestigationWorkspace'
import { LandingScreen } from './components/LandingScreen'
import { incidentSamples, type IncidentSample } from './data/samples'
import {
  analyzeFilesLocally,
  analyzeTextInputs,
  createTextSource,
  type AnalysisResult,
  type ParseProgress,
} from './lib/localAnalysis'

type BusyState = 'analysis' | 'baseline' | null

function App() {
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null)
  const [baseline, setBaseline] = useState<AnalysisResult | null>(null)
  const [diffMode, setDiffMode] = useState(false)
  const [busy, setBusy] = useState<BusyState>(null)
  const [progress, setProgress] = useState<ParseProgress | null>(null)
  const [baselineError, setBaselineError] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  async function runFiles(files: File[]) {
    setError(null)
    setBusy('analysis')
    setProgress(null)
    try {
      const result = await analyzeFilesLocally(files, setProgress)
      setAnalysis(result)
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
      setAnalysis(result)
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
      setAnalysis(result)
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
  }

  const currentSample = incidentSamples.find((sample) =>
    analysis?.files.some((file) => sample.files.some((source) => source.name === file.name)),
  )

  return (
    <div className="app-shell">
      <header className="app-topbar">
        <button type="button" className="brand-lockup" onClick={analysis ? startNewFile : undefined} aria-label="RootLens home">
          <span className="brand-mark"><Activity size={17} /></span>
          <span className="brand-name">Root<span>Lens</span></span>
          <i className="brand-divider" />
          <span className="brand-company">CYEROM</span>
        </button>
        <div className="privacy-pill">
          <ShieldCheck size={15} />
          <span>100% Local Browser Engine <b>—</b> Zero Data Leaves Your Device</span>
        </div>
      </header>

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

      <span className="sr-only" aria-live="polite">
        {busy === 'analysis'
          ? 'Analyzing logs locally'
          : busy === 'baseline'
            ? 'Analyzing baseline locally'
            : currentSample
              ? `Loaded sample ${currentSample.title}`
              : analysis
                ? 'Investigation results are ready'
                : 'Ready to analyze local logs'}
      </span>
    </div>
  )
}

export default App
