import { useMemo, useState } from 'react'
import { Check, Clipboard, ChevronDown, ChevronUp } from 'lucide-react'

import {
  formatTimestamp,
  maskSecrets,
  type LogEvent,
  type RcaFinding,
} from '../lib/localAnalysis'

interface RcaCardProps {
  finding: RcaFinding
  events: LogEvent[]
  masking: boolean
  utc: boolean
  ipLabels: Map<string, string>
  baselineState?: 'new' | 'increased' | 'same'
}

export function RcaCard({
  finding,
  events,
  masking,
  utc,
  ipLabels,
  baselineState,
}: RcaCardProps) {
  const [expanded, setExpanded] = useState(false)
  const [copied, setCopied] = useState(false)
  const evidenceEvents = useMemo(
    () => finding.evidence.map((line) => events.find((event) => event.id === line.eventId)).filter((event): event is LogEvent => Boolean(event)),
    [events, finding.evidence],
  )
  const contextEvents = useMemo(() => {
    if (!expanded) return evidenceEvents
    const records = evidenceEvents.flatMap((selected) =>
      events.filter(
        (event) =>
          event.file === selected.file &&
          event.lineNumber >= selected.lineNumber - 5 &&
          event.lineNumber <= selected.lineNumber + 5,
      ),
    )
    return [...new Map(records.map((event) => [event.id, event])).values()]
      .sort((a, b) => a.file.localeCompare(b.file) || a.lineNumber - b.lineNumber)
  }, [events, evidenceEvents, expanded])

  async function copyRemediation() {
    try {
      await navigator.clipboard.writeText(finding.remediation)
    } catch {
      const input = document.createElement('textarea')
      input.value = finding.remediation
      input.setAttribute('readonly', '')
      input.style.position = 'fixed'
      input.style.opacity = '0'
      document.body.appendChild(input)
      input.select()
      document.execCommand('copy')
      input.remove()
    }
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1600)
  }

  const whoText = finding.who
    ? masking
      ? maskSecrets(finding.who, ipLabels)
      : finding.who
    : 'N/A — System Event'

  return (
    <article className={`rca-card ${finding.severity}`}>
      <header className="rca-card-header">
        <div className="rca-card-title-row">
          <div className="rca-badges">
            <span className={`severity-badge ${finding.severity}`}>{finding.severity}</span>
            <span className={`category-tag ${finding.category}`}>{categoryName(finding.category)}</span>
            {baselineState && baselineState !== 'same' && (
              <span className={`diff-badge ${baselineState}`}>
                {baselineState === 'new' ? 'NEW VS BASELINE' : 'INCREASED VS BASELINE'}
              </span>
            )}
          </div>
          <span className="occurrence-pill">{finding.count.toLocaleString()}× collapsed</span>
        </div>
        <h3>{finding.title}</h3>
        <p className="finding-summary">{finding.summary}</p>
        <div className="time-strip">
          <span>FIRST <b>{formatTimestamp(finding.firstSeen, utc)}</b></span>
          <span className="time-arrow">→</span>
          <span>PEAK <b>{formatTimestamp(finding.peak, utc)}</b></span>
          <span className="time-arrow">→</span>
          <span>LAST <b>{formatTimestamp(finding.lastSeen, utc)}</b></span>
          <span className="duration-pill">{finding.duration}</span>
        </div>
      </header>

      <div className="correlation-grid">
        <Point label="01 / WHAT HAPPENED" value={finding.summary} />
        <Point
          label="02 / WHEN"
          value={`${formatTimestamp(finding.firstSeen, utc)} — ${formatTimestamp(finding.lastSeen, utc)}`}
          subvalue={`Peak burst: ${formatTimestamp(finding.peak, utc)} · ${finding.duration}`}
        />
        <Point
          label="03 / WHERE"
          value={[finding.hostname, finding.service, finding.endpoint, finding.port && `port ${finding.port}`]
            .filter(Boolean)
            .join(' · ') || 'N/A — Component not present in logs'}
        />
        <Point
          label="04 / WHO"
          value={whoText}
          subvalue={finding.whoConfidence}
          confidence={finding.whoConfidence}
        />
        <Point label="05 / SUCCEEDED?" outcome={finding.outcome} />
        <Point label="06 / RESULT & IMPACT" value={finding.impact} />
      </div>

      <div className="evidence-drawer">
        <button
          type="button"
          className="drawer-toggle"
          aria-expanded={expanded}
          onClick={() => setExpanded((value) => !value)}
        >
          <span>RAW EVIDENCE <b>{finding.evidence.length} representative lines</b></span>
          <span>{expanded ? 'Collapse context' : 'Expand ±5 context lines'} {expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}</span>
        </button>
        <div className="evidence-lines">
          {contextEvents.map((event) => {
            const isPrimary = finding.eventIds.includes(event.id)
            const line = masking ? maskSecrets(event.raw, ipLabels) : event.raw
            return (
              <div className={isPrimary ? 'evidence-line primary-evidence' : 'evidence-line context-evidence'} key={event.id}>
                <span className="evidence-line-no">{event.lineNumber.toString().padStart(4, '0')}</span>
                <span className="evidence-raw">{line}</span>
              </div>
            )
          })}
        </div>
      </div>

      <footer className="remediation-bar">
        <span className="remediation-label">INVESTIGATION NEXT STEP</span>
        <code>{finding.remediation}</code>
        <button type="button" className={copied ? 'copy-button copied' : 'copy-button'} onClick={() => void copyRemediation()}>
          {copied ? <Check size={14} /> : <Clipboard size={14} />}
          {copied ? 'Copied!' : 'Copy'}
        </button>
      </footer>
    </article>
  )
}

function Point({
  label,
  value,
  subvalue,
  confidence,
  outcome,
}: {
  label: string
  value?: string
  subvalue?: string
  confidence?: string
  outcome?: string
}) {
  return (
    <div className="point-cell">
      <span className="point-label">{label}</span>
      {outcome ? (
        <span className={`outcome-pill ${outcome.toLowerCase().replace(/\s+/g, '-')}`}>{outcome}</span>
      ) : (
        <p>{value}</p>
      )}
      {subvalue && (
        <span className={confidence ? `confidence-pill ${confidence.toLowerCase().replace(/[^a-z]+/g, '-')}` : 'point-subvalue'}>
          {subvalue}
        </span>
      )}
    </div>
  )
}

function categoryName(category: RcaFinding['category']): string {
  switch (category) {
    case 'auth':
      return 'AUTH / ACCESS'
    case 'network':
      return 'NETWORK'
    case 'system':
      return 'SYSTEM / RESOURCE'
    default:
      return 'APP / DATABASE'
  }
}
