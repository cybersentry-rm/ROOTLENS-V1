import { useRef, useState, type DragEvent } from 'react'
import { Check, FileSearch, FolderOpen, ShieldCheck, X } from 'lucide-react'

import type { AnalysisResult, ParseProgress } from '../lib/localAnalysis'

interface BaselineDialogProps {
  baseline: AnalysisResult | null
  busy: boolean
  progress: ParseProgress | null
  diffMode: boolean
  error: string | null
  onClose: () => void
  onAnalyze: (files: File[]) => void
  onToggleDiff: () => void
}

export function BaselineDialog({
  baseline,
  busy,
  progress,
  diffMode,
  error,
  onClose,
  onAnalyze,
  onToggleDiff,
}: BaselineDialogProps) {
  const [files, setFiles] = useState<File[]>([])
  const [dragging, setDragging] = useState(false)
  const picker = useRef<HTMLInputElement>(null)

  function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault()
    setDragging(false)
    if (event.dataTransfer.files.length > 0) setFiles(Array.from(event.dataTransfer.files))
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !busy) onClose()
      }}
    >
      <section
        className="baseline-dialog panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="baseline-title"
      >
        <div className="dialog-heading">
          <div className="dialog-icon"><FileSearch size={19} /></div>
          <div>
            <p className="section-kicker">LOCAL DIFFERENTIAL ANALYSIS</p>
            <h2 id="baseline-title">Compare with a healthy baseline</h2>
          </div>
          <button type="button" className="icon-button dialog-close" onClick={onClose} disabled={busy} aria-label="Close baseline comparison">
            <X size={18} />
          </button>
        </div>
        <p className="dialog-copy">
          Select a known-good log set. RootLens compares finding signatures and occurrence counts
          entirely in this browser; baseline files are not uploaded or saved.
        </p>

        <input
          ref={picker}
          type="file"
          multiple
          accept=".log,.txt,.json,.csv,.gz,.zip"
          className="sr-only"
          onChange={(event) => {
            if (event.target.files) setFiles(Array.from(event.target.files))
          }}
        />
        <div
          className={dragging ? 'baseline-drop dragging' : 'baseline-drop'}
          onDragOver={(event) => {
            event.preventDefault()
            setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={onDrop}
        >
          <FolderOpen size={19} />
          <span>{files.length ? files.map((file) => file.name).join(', ') : 'Drop baseline logs here'}</span>
          <button type="button" className="text-button" onClick={() => picker.current?.click()}>Browse</button>
        </div>

        <div className="dialog-actions">
          <button
            type="button"
            className="secondary-button"
            disabled={!files.length || busy}
            onClick={() => onAnalyze(files)}
          >
            {busy ? 'Comparing locally…' : 'Analyze baseline'}
          </button>
          {baseline && (
            <button type="button" className={diffMode ? 'primary-button diff-active' : 'primary-button'} onClick={onToggleDiff}>
              {diffMode ? <Check size={15} /> : <ShieldCheck size={15} />}
              {diffMode ? 'Diff mode active' : 'Enable diff mode'}
            </button>
          )}
        </div>

        {error && <div role="alert" className="error-banner">{error}</div>}
        {busy && progress && (
          <div className="progress-card compact-progress" aria-live="polite">
            <div className="progress-copy">
              <span><span className="spinner" />Comparing on this device</span>
              <span className="mono">{progress.linesParsed.toLocaleString()} / {progress.totalLines.toLocaleString()}</span>
            </div>
            <div className="progress-track"><span style={{ width: `${progress.totalLines ? Math.min(100, (progress.linesParsed / progress.totalLines) * 100) : 14}%` }} /></div>
          </div>
        )}
        {baseline && (
          <div className="baseline-loaded">
            <Check size={15} />
            <span>Baseline ready · {baseline.findings.length} finding signatures · {baseline.totalLines.toLocaleString()} lines</span>
            <span className="local-tag">MEMORY ONLY</span>
          </div>
        )}
      </section>
    </div>
  )
}
