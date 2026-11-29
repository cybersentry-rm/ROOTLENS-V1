import { useRef, useState, type DragEvent } from 'react'
import {
  ArrowUpFromLine,
  FileArchive,
  FileText,
  LockKeyhole,
  ServerCrash,
  ShieldCheck,
  TerminalSquare,
  Upload,
  Zap,
} from 'lucide-react'

import { incidentSamples, type IncidentSample } from '../data/samples'
import type { ParseProgress } from '../lib/localAnalysis'

interface LandingScreenProps {
  busy: boolean
  progress: ParseProgress | null
  error: string | null
  onAnalyzeFiles: (files: File[]) => void
  onAnalyzeText: (text: string) => void
  onSample: (sample: IncidentSample) => void
}

const extensionHint = '.log · .txt · .json · .csv · .gz · .zip'

export function LandingScreen({
  busy,
  progress,
  error,
  onAnalyzeFiles,
  onAnalyzeText,
  onSample,
}: LandingScreenProps) {
  const [activeTab, setActiveTab] = useState<'upload' | 'paste'>('upload')
  const [files, setFiles] = useState<File[]>([])
  const [pasteText, setPasteText] = useState('')
  const [dragging, setDragging] = useState(false)
  const picker = useRef<HTMLInputElement>(null)

  function selectFiles(nextFiles: FileList | File[]) {
    const selected = Array.from(nextFiles)
    setFiles(selected)
  }

  function dropFiles(event: DragEvent<HTMLDivElement>) {
    event.preventDefault()
    setDragging(false)
    if (event.dataTransfer.files.length > 0) selectFiles(event.dataTransfer.files)
  }

  return (
    <main className="landing-wrap">
      <section className="landing-hero">
        <div className="hero-eyebrow"><span /> LOCAL INCIDENT WORKBENCH</div>
        <h1>Drop logs.<br /><span>Follow the evidence.</span></h1>
        <p className="hero-copy">
          Turn noisy system, identity, network, and application logs into a focused investigation —
          right here in your browser.
        </p>
      </section>

      <section className="ingest-card panel">
        <div className="ingest-heading">
          <div>
            <h2>Start an investigation</h2>
              <p>Source logs are parsed in this browser. Supported investigations are saved to your private account history.</p>
          </div>
          <div className="local-engine-mark"><LockKeyhole size={15} /> LOCAL ENGINE</div>
        </div>
        <div className="ingest-tabs" role="tablist" aria-label="Log input method">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'upload'}
            className={activeTab === 'upload' ? 'ingest-tab active' : 'ingest-tab'}
            onClick={() => setActiveTab('upload')}
          >
            <Upload size={15} /> Upload log file
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'paste'}
            className={activeTab === 'paste' ? 'ingest-tab active' : 'ingest-tab'}
            onClick={() => setActiveTab('paste')}
          >
            <TerminalSquare size={15} /> Paste raw logs
          </button>
        </div>

        {activeTab === 'upload' ? (
          <div
            className={dragging ? 'dropzone dragging' : 'dropzone'}
            onDragOver={(event) => {
              event.preventDefault()
              setDragging(true)
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={dropFiles}
          >
            <input
              ref={picker}
              type="file"
              multiple
              accept=".log,.txt,.json,.csv,.gz,.zip"
              className="sr-only"
              onChange={(event) => {
                if (event.target.files) selectFiles(event.target.files)
              }}
            />
            <div className="drop-icon"><ArrowUpFromLine size={22} /></div>
            <h3>{files.length ? `${files.length} file${files.length === 1 ? '' : 's'} ready` : 'Drop logs to begin'}</h3>
            <p>Drag files here, or <button type="button" className="inline-link" onClick={() => picker.current?.click()}>browse your device</button></p>
            <div className="file-format-row">
              <span><FileText size={13} /> {extensionHint}</span>
              <span><FileArchive size={13} /> compressed archives supported</span>
            </div>
            <p className="performance-note"><Zap size={13} /> Chunked local parsing · handles 50,000+ lines in under 1.5s on typical devices</p>
            {files.length > 0 && (
              <div className="selected-files">
                {files.map((file) => (
                  <div className="selected-file" key={`${file.name}-${file.lastModified}`}>
                    <span className="file-name"><FileText size={14} />{file.name}</span>
                    <span>{formatBytes(file.size)}</span>
                  </div>
                ))}
                <button type="button" className="primary-button analyze-button" onClick={() => onAnalyzeFiles(files)} disabled={busy}>
                  {busy ? 'Analyzing locally…' : 'Analyze logs'} <ArrowUpFromLine size={15} />
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="paste-panel">
            <label htmlFor="raw-log-input" className="sr-only">Paste raw log lines</label>
            <textarea
              id="raw-log-input"
              className="terminal-input"
              spellCheck={false}
              placeholder={'2026-11-28T08:13:02Z edge-auth-01 sshd[18142]: Failed password for root from 198.51.100.27 port 51021 ssh2\\n2026-11-28T08:14:02Z edge-auth-01 sshd[18188]: Accepted password for deploy from 198.51.100.27 port 51051 ssh2'}
              value={pasteText}
              onChange={(event) => setPasteText(event.target.value)}
            />
            <div className="paste-footer">
              <span>{pasteText ? `${pasteText.split(/\r?\n/).length.toLocaleString()} lines` : 'Paste from a trusted source; content stays in memory.'}</span>
              <button
                type="button"
                className="primary-button"
                onClick={() => onAnalyzeText(pasteText)}
                disabled={busy || !pasteText.trim()}
              >
                {busy ? 'Analyzing locally…' : 'Analyze logs'} <ArrowUpFromLine size={15} />
              </button>
            </div>
          </div>
        )}

        {error && <div role="alert" className="error-banner">{error}</div>}
        {busy && progress && <ParseProgressView progress={progress} />}
      </section>

      <section className="sample-section">
        <div className="section-title-row">
          <div>
            <p className="section-kicker">INTERACTIVE PLAYGROUND</p>
            <h2>Explore a sample incident</h2>
          </div>
          <span className="sample-local-label"><ShieldCheck size={14} /> Samples run locally</span>
        </div>
        <div className="sample-grid">
          {incidentSamples.map((sample, index) => {
            const Icon = index === 0 ? LockKeyhole : index === 1 ? ShieldCheck : ServerCrash
            return (
              <button
                type="button"
                className={`sample-card sample-${sample.accent}`}
                key={sample.id}
                onClick={() => onSample(sample)}
                disabled={busy}
              >
                <div className="sample-card-top">
                  <span className="sample-icon"><Icon size={17} /></span>
                  <span className="sample-label">{sample.label}</span>
                  <ArrowUpFromLine size={15} className="sample-arrow" />
                </div>
                <h3>{sample.title}</h3>
                <p>{sample.subtitle}</p>
                <span className="sample-action">Load sample incident <span>→</span></span>
              </button>
            )
          })}
        </div>
      </section>

      <footer className="landing-footer">
        <span><span className="footer-dot" /> Browser-side analysis · account-secured investigation history</span>
        <span>ROOTLENS INSPECTOR <b>·</b> CYEROM</span>
      </footer>
    </main>
  )
}

function ParseProgressView({ progress }: { progress: ParseProgress }) {
  const percentage = progress.totalLines
    ? Math.min(100, Math.round((progress.linesParsed / progress.totalLines) * 100))
    : progress.stage === 'correlating'
      ? 92
      : 12
  return (
    <div className="progress-card" aria-live="polite">
      <div className="progress-copy">
        <span><span className="spinner" />{progress.stage === 'correlating' ? 'Correlating event sequences' : 'Parsing locally'}</span>
        <span className="mono">{progress.linesParsed.toLocaleString()} / {progress.totalLines.toLocaleString()} lines</span>
      </div>
      <div className="progress-track"><span style={{ width: `${percentage}%` }} /></div>
      <div className="progress-meta">
        <span>FORMAT <b>{progress.detectedFormat || 'detecting…'}</b></span>
        <span>ELAPSED <b>{Math.round(progress.elapsedMs)} ms</b></span>
      </div>
    </div>
  )
}

function formatBytes(bytes: number): string {
  return bytes < 1024 * 1024
    ? `${(bytes / 1024).toFixed(1)} KiB`
    : `${(bytes / (1024 * 1024)).toFixed(2)} MiB`
}
