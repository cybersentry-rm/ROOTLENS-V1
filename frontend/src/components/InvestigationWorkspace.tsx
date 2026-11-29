import { useMemo, useRef, useState } from 'react'
import {
  ArrowDownToLine,
  ChevronDown,
  Clock3,
  FileArchive,
  FileJson2,
  FileSpreadsheet,
  FileText,
  GitCompareArrows,
  LockKeyhole,
  Plus,
  ShieldCheck,
} from 'lucide-react'

import { BaselineDialog } from './BaselineDialog'
import { RawLogExplorer } from './RawLogExplorer'
import { RcaCard } from './RcaCard'
import { downloadReport, type ExportFormat } from '../lib/exportReport'
import {
  formatTimestamp,
  type AnalysisResult,
  type CategoryKey,
  type FindingSeverity,
  type ParseProgress,
  type RcaFinding,
} from '../lib/localAnalysis'

interface InvestigationWorkspaceProps {
  analysis: AnalysisResult
  baseline: AnalysisResult | null
  diffMode: boolean
  baselineBusy: boolean
  baselineProgress: ParseProgress | null
  baselineError: string | null
  onNewFile: () => void
  onAnalyzeBaseline: (files: File[]) => void
  onToggleDiff: () => void
  onDismissBaselineError: () => void
}

type CategoryFilter = CategoryKey | 'all'
type SeverityFilter = Set<FindingSeverity>

const categoryFilters: Array<{ id: CategoryFilter; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'auth', label: 'Authentication & Access' },
  { id: 'network', label: 'Network & Firewall' },
  { id: 'system', label: 'System & Resource' },
  { id: 'application', label: 'Application & Database' },
]
const severities: FindingSeverity[] = ['critical', 'high', 'medium', 'low']
const severityColors: Record<FindingSeverity, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#22d3ee',
}
const exportOptions: Array<{ format: ExportFormat; label: string; icon: typeof FileText }> = [
  { format: 'html', label: 'Standalone HTML', icon: FileText },
  { format: 'json', label: 'JSON report', icon: FileJson2 },
  { format: 'csv', label: 'Findings CSV', icon: FileSpreadsheet },
  { format: 'markdown', label: 'Jira / Slack Markdown', icon: FileArchive },
]

export function InvestigationWorkspace({
  analysis,
  baseline,
  diffMode,
  baselineBusy,
  baselineProgress,
  baselineError,
  onNewFile,
  onAnalyzeBaseline,
  onToggleDiff,
  onDismissBaselineError,
}: InvestigationWorkspaceProps) {
  const [masking, setMasking] = useState(true)
  const [utc, setUtc] = useState(true)
  const [selectedCategory, setSelectedCategory] = useState<CategoryFilter>('all')
  const [selectedSeverities, setSelectedSeverities] = useState<SeverityFilter>(
    () => new Set(severities),
  )
  const [selectedBucket, setSelectedBucket] = useState<string | null>(null)
  const [selectedFlow, setSelectedFlow] = useState<{ chainId: string; stepIndex: number; eventIds: string[] } | null>(null)
  const [baselineOpen, setBaselineOpen] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)
  const [explorerOpen, setExplorerOpen] = useState(true)
  const [ipLabels] = useState(() => new Map<string, string>())
  const exportMenu = useRef<HTMLDivElement>(null)
  const explorerSection = useRef<HTMLDivElement>(null)

  const allSeveritiesSelected = selectedSeverities.size === severities.length
  const visibleEvents = useMemo(
    () =>
      analysis.events.filter((event) => {
        if (selectedBucket && event.bucketId !== selectedBucket) return false
        if (selectedFlow && !selectedFlow.eventIds.includes(event.id)) return false
        if (selectedCategory !== 'all' && event.category !== selectedCategory) return false
        return allSeveritiesSelected || (event.severity !== 'info' && selectedSeverities.has(event.severity))
      }),
    [allSeveritiesSelected, analysis.events, selectedBucket, selectedCategory, selectedFlow, selectedSeverities],
  )
  const visibleFindings = useMemo(
    () =>
      analysis.findings.filter((finding) => {
        if (selectedCategory !== 'all' && finding.category !== selectedCategory) return false
        if (!selectedSeverities.has(finding.severity)) return false
        if (selectedBucket && !finding.bucketIds.includes(selectedBucket)) return false
        if (selectedFlow && !finding.eventIds.some((eventId) => selectedFlow.eventIds.includes(eventId))) return false
        if (diffMode && baseline && diffStatus(finding, baseline) === 'same') return false
        return true
      }),
    [analysis.findings, baseline, diffMode, selectedBucket, selectedCategory, selectedFlow, selectedSeverities],
  )
  const visibleChains = useMemo(() => {
    const eventIds = new Set(visibleEvents.map((event) => event.id))
    return analysis.chains.filter(
      (chain) =>
        selectedSeverities.has(chain.severity) &&
        chain.eventIds.some((eventId) => eventIds.has(eventId)),
    )
  }, [analysis.chains, selectedSeverities, visibleEvents])
  const categoryCounts = useMemo(() => {
    const result = new Map<CategoryFilter, number>([['all', analysis.findings.length]])
    for (const category of ['auth', 'network', 'system', 'application'] as const) {
      result.set(category, analysis.findings.filter((finding) => finding.category === category).length)
    }
    return result
  }, [analysis.findings])

  const maxBucketCount = Math.max(1, ...analysis.buckets.map((bucket) => bucket.eventCount))
  const exportFilename = analysis.files.map((file) => file.name).join(', ')
  const timedEvents = analysis.events.filter((event) => event.timestampMs !== null)
  const timeRangeMs = timedEvents.length > 1
    ? Math.max(...timedEvents.map((event) => event.timestampMs ?? 0)) -
      Math.min(...timedEvents.map((event) => event.timestampMs ?? 0))
    : 0
  const leadFinding = analysis.findings[0]
  const leadChain = analysis.chains[0]

  function toggleSeverity(severity: FindingSeverity) {
    setSelectedSeverities((current) => {
      const next = new Set(current)
      if (next.has(severity)) next.delete(severity)
      else next.add(severity)
      return next
    })
  }

  function exportFile(format: ExportFormat) {
    downloadReport(analysis, format, masking, ipLabels)
    setExportOpen(false)
  }

  function inspectFlowStep(chainId: string, stepIndex: number, eventIds: string[]) {
    setSelectedFlow((current) =>
      current?.chainId === chainId && current.stepIndex === stepIndex
        ? null
        : { chainId, stepIndex, eventIds },
    )
    setExplorerOpen(true)
    window.requestAnimationFrame(() =>
      explorerSection.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }),
    )
  }

  return (
    <div className="workspace">
      <div className="workspace-toolbar">
        <div className="metadata-group">
          <div className="metadata-file">
            <span className="metadata-icon"><FileText size={15} /></span>
            <span className="metadata-name" title={exportFilename}>{exportFilename}</span>
          </div>
          <span className="schema-badge">{analysis.detectedSchema}</span>
          <span className="metadata-stat">{analysis.totalLines.toLocaleString()} lines</span>
          <span className="metadata-separator">•</span>
          <span className="metadata-stat">{(analysis.parseTimeMs / 1000).toFixed(2)}s parse</span>
        </div>
        <div className="control-group">
          <button
            type="button"
            className={masking ? 'control-toggle privacy-on' : 'control-toggle'}
            aria-pressed={masking}
            onClick={() => setMasking((value) => !value)}
            title={masking ? 'Sensitive values are masked in the UI and exports' : 'Sensitive values are visible in the UI and exports'}
          >
            <LockKeyhole size={14} />
            <span>MASK</span>
            <b>{masking ? 'ON' : 'OFF'}</b>
          </button>
          {masking && <span className="masked-mode-label">MASKED_IP_1 MODE</span>}
          <div className="segmented-control" aria-label="Time display timezone">
            <button type="button" className={utc ? 'active' : ''} onClick={() => setUtc(true)}>UTC</button>
            <button type="button" className={!utc ? 'active' : ''} onClick={() => setUtc(false)}>Local</button>
          </div>
          <button type="button" className="toolbar-button compare-button" onClick={() => setBaselineOpen(true)}>
            <GitCompareArrows size={15} /> Compare baseline
          </button>
          {baseline && (
            <button type="button" className={diffMode ? 'diff-mode-pill active' : 'diff-mode-pill'} onClick={onToggleDiff}>
              {diffMode ? 'DIFF MODE ON' : 'DIFF MODE OFF'}
            </button>
          )}
          <div className="export-menu-wrap" ref={exportMenu}>
            <button type="button" className="toolbar-button export-button" onClick={() => setExportOpen((value) => !value)} aria-expanded={exportOpen}>
              <ArrowDownToLine size={15} /> Export <ChevronDown size={13} />
            </button>
            {exportOpen && (
              <div className="export-menu">
                <p>EXPORT INVESTIGATION</p>
                {exportOptions.map(({ format, label, icon: Icon }) => (
                  <button type="button" key={format} onClick={() => exportFile(format)}>
                    <Icon size={15} />{label}
                  </button>
                ))}
                <div className="export-note">
                  <ShieldCheck size={13} /> {masking ? 'Secret masking is respected' : 'Masking is OFF — raw values included'}
                </div>
              </div>
            )}
          </div>
          <button type="button" className="toolbar-button new-file-button" onClick={onNewFile}>
            <Plus size={15} /> New file
          </button>
        </div>
      </div>

      <section className="kpi-grid" aria-label="Executive incident summary">
        <article className="kpi-card">
          <div className="kpi-label">SYSTEM HEALTH SCORE <span className="info-dot">i</span></div>
          <div className="health-kpi">
            <div className={`health-ring ${analysis.healthScore < 40 ? 'danger' : analysis.healthScore < 70 ? 'warning' : ''}`} style={{ background: `conic-gradient(var(--health-color) ${analysis.healthScore * 3.6}deg, #1d293b 0deg)` }}>
              <span>{analysis.healthScore}</span>
            </div>
            <div>
              <b className={`health-label ${analysis.healthLabel.toLowerCase()}`}>{analysis.healthLabel}</b>
              <span className="kpi-subtext">{analysis.totalEvents.toLocaleString()} events evaluated</span>
            </div>
          </div>
        </article>
        <article className="kpi-card">
          <div className="kpi-label">CRITICAL & ERROR COUNT <span className="severity-mini">HIGH SIGNAL</span></div>
          <div className="count-kpi">
            <strong>{analysis.errorCount.toLocaleString()}</strong>
            <span className="rate-badge">{analysis.errorRate.toFixed(2)}% error rate</span>
          </div>
          <span className="kpi-subtext">High and critical events in this dataset</span>
        </article>
        <article className="kpi-card">
          <div className="kpi-label">NOISE REDUCTION RATIO</div>
          <div className="noise-kpi">
            <strong>{analysis.noiseReduction.toFixed(2)}<small>%</small></strong>
            <span className="noise-count">{analysis.totalLines.toLocaleString()} lines <i>→</i> {analysis.findings.length} RCA cards</span>
          </div>
          <div className="noise-track"><span style={{ width: `${analysis.noiseReduction}%` }} /></div>
        </article>
        <article className="kpi-card peak-kpi">
          <div className="kpi-label">PEAK INCIDENT WINDOW <Clock3 size={13} /></div>
          <strong className="peak-value">{analysis.peakWindow}</strong>
          <span className="kpi-subtext">Highest severity-weighted event bucket</span>
        </article>
      </section>

      <section className="investigation-story panel" aria-label="Investigation summary">
        <div className="story-heading">
          <div>
            <div className="section-kicker">INVESTIGATOR SUMMARY</div>
            <h2>{leadChain ? 'Correlated event flow' : leadFinding ? 'Strongest detected signal' : 'No configured detection pattern matched'}</h2>
          </div>
          <span className="story-caveat">Rule-based evidence · not proof of cause</span>
        </div>
        {leadChain ? (
          <>
            <h3>{leadChain.title}</h3>
            <p>{leadChain.description}</p>
            <div className="story-meta">
              <span>{leadChain.eventIds.length} supporting events</span>
              <span>{leadChain.windowLabel}</span>
              <span>Click a flow step below to inspect its raw evidence</span>
            </div>
          </>
        ) : leadFinding ? (
          <>
            <h3>{leadFinding.title}</h3>
            <p>{leadFinding.summary} {leadFinding.impact}</p>
            <div className="story-meta">
              <span>{leadFinding.count.toLocaleString()} matching events</span>
              <span>{formatTimestamp(leadFinding.firstSeen, utc)} → {formatTimestamp(leadFinding.lastSeen, utc)}</span>
              <span>This is an investigation lead; verify it against the surrounding evidence</span>
            </div>
          </>
        ) : (
          <>
            <p>No configured rule matched this dataset. That does not establish that the systems were healthy; check the time range, source coverage, and any domain-specific signals.</p>
            <div className="story-meta"><span>{analysis.totalEvents.toLocaleString()} parsed events reviewed</span></div>
          </>
        )}
      </section>

      <section className="timeline-panel panel">
        <div className="timeline-heading">
          <div>
            <div className="section-kicker">TEMPORAL CORRELATION</div>
            <h2>Event spike timeline</h2>
            <p>Severity-weighted buckets · click a bar to cross-filter findings and raw logs</p>
          </div>
          {selectedBucket && (
            <button type="button" className="clear-filter" onClick={() => setSelectedBucket(null)}>
              Clear time filter <span>×</span>
            </button>
          )}
        </div>
        <div className="chart-area" role="group" aria-label="Event counts over time">
          <div className="chart-y-labels"><span>HIGH</span><span>EVENTS</span><span>LOW</span></div>
          <div className="chart-bars">
            {analysis.buckets.map((bucket) => {
              const height = Math.max(4, (bucket.eventCount / maxBucketCount) * 100)
              const visible = bucket.eventCount || 0
              const infoCount = Math.max(0, visible - Object.values(bucket.severityCounts).reduce((sum, count) => sum + count, 0))
              return (
                <button
                  type="button"
                  className={selectedBucket === bucket.id ? 'chart-column selected' : 'chart-column'}
                  key={bucket.id}
                  onClick={() => setSelectedBucket((current) => current === bucket.id ? null : bucket.id)}
                  aria-label={`${bucket.label}, ${bucket.eventCount} events. Filter this time window.`}
                  title={`${bucket.eventCount} events · ${bucket.label}`}
                >
                  <span className="bar-count">{bucket.eventCount || ''}</span>
                  <span className="bar-stack" style={{ height: `${height}%` }}>
                    {infoCount > 0 && <i style={{ height: `${(infoCount / visible) * 100}%`, background: '#334155' }} />}
                    {(['low', 'medium', 'high', 'critical'] as const).map((severity) => {
                      const count = bucket.severityCounts[severity]
                      return count > 0 ? <i key={severity} style={{ height: `${(count / visible) * 100}%`, background: severityColors[severity] }} /> : null
                    })}
                  </span>
                  <span className="bar-label">{formatBucketLabel(bucket.startMs, utc, timeRangeMs >= 24 * 60 * 60_000)}</span>
                </button>
              )
            })}
          </div>
        </div>
        <div className="chart-legend">
          {severities.map((severity) => (
            <span key={severity}><i style={{ background: severityColors[severity] }} />{capitalize(severity)}</span>
          ))}
          <span><i className="info-legend" />Info / normal</span>
        </div>
      </section>

      <section className="filter-panel">
        <div className="category-tabs" role="tablist" aria-label="Filter findings by category">
          {categoryFilters.map((filter) => (
            <button
              type="button"
              role="tab"
              aria-selected={selectedCategory === filter.id}
              key={filter.id}
              className={selectedCategory === filter.id ? 'category-tab active' : 'category-tab'}
              onClick={() => setSelectedCategory(filter.id)}
            >
              {filter.label}<span>{categoryCounts.get(filter.id) ?? 0}</span>
            </button>
          ))}
        </div>
        <div className="severity-filters" aria-label="Filter by severity">
          <span className="filter-label">SEVERITY</span>
          {severities.map((severity) => (
            <button
              type="button"
              key={severity}
              aria-pressed={selectedSeverities.has(severity)}
              className={selectedSeverities.has(severity) ? `severity-filter active ${severity}` : `severity-filter ${severity}`}
              onClick={() => toggleSeverity(severity)}
            >
              <i />{capitalize(severity)}
            </button>
          ))}
          {diffMode && <span className="diff-active-note">Showing new and increased findings</span>}
        </div>
      </section>

      <section className="rca-feed">
        <div className="feed-heading">
          <div>
            <div className="section-kicker">INVESTIGATION FEED</div>
            <h2>Root cause analysis <span>{visibleFindings.length}</span></h2>
          </div>
          <span className="rank-note">RANKED BY SEVERITY & EVENT IMPACT</span>
        </div>

        {visibleChains.length > 0 && (
          <div className="chain-stack">
            {visibleChains.map((chain) => (
              <article className="chain-alert" key={chain.id}>
                <div className="chain-alert-top">
                  <span className="chain-icon"><ShieldCheck size={16} /></span>
                  <span className="chain-badge">{chain.badge}</span>
                  <span className={`severity-badge ${chain.severity}`}>{chain.severity}</span>
                  <span className="chain-window">{chain.windowLabel}</span>
                </div>
                <h3>{chain.title}</h3>
                <p>{chain.description}</p>
                <div className="chain-flow">
                  {chain.steps.map((step, index) => (
                    <span className="chain-step-wrap" key={`${chain.id}-${step.label}`}>
                      {index > 0 && <b className="chain-arrow">→</b>}
                      <button
                        type="button"
                        className={`${index === chain.steps.length - 1 ? 'chain-step final' : 'chain-step'}${selectedFlow?.chainId === chain.id && selectedFlow.stepIndex === index ? ' selected' : ''}`}
                        aria-pressed={selectedFlow?.chainId === chain.id && selectedFlow.stepIndex === index}
                        onClick={() => inspectFlowStep(chain.id, index, step.eventIds)}
                      >
                        {step.label}
                      </button>
                    </span>
                  ))}
                </div>
                <div className="chain-evidence">
                  {chain.eventIds.length} supporting events · {new Set(chain.eventIds.map((id) => analysis.events.find((event) => event.id === id)?.file)).size} source file(s)
                  {selectedFlow?.chainId === chain.id && (
                    <button type="button" className="clear-flow-filter" onClick={() => setSelectedFlow(null)}>
                      Show full investigation
                    </button>
                  )}
                </div>
              </article>
            ))}
          </div>
        )}

        {visibleFindings.length === 0 ? (
          <div className="no-findings panel">
            <ShieldCheck size={25} />
            <h3>{diffMode ? 'No new or increased findings' : 'No findings in this filter'}</h3>
            <p>{diffMode ? 'The current dataset has no finding signature above the selected baseline.' : 'Try a different category, severity, or time window.'}</p>
          </div>
        ) : (
          <div className="rca-list">
            {visibleFindings.map((finding) => (
              <RcaCard
                key={finding.id}
                finding={finding}
                events={analysis.events}
                masking={masking}
                utc={utc}
                ipLabels={ipLabels}
                baselineState={baseline ? diffStatus(finding, baseline) : undefined}
              />
            ))}
          </div>
        )}
      </section>

      <div className="explorer-toggle-row">
        <div>
          <div className="section-kicker">LOCAL EVIDENCE INDEX</div>
          <h2>Raw log explorer <span>{visibleEvents.length.toLocaleString()} lines</span></h2>
        </div>
        <button type="button" className="toolbar-button" onClick={() => setExplorerOpen((value) => !value)}>
          {explorerOpen ? 'Hide explorer' : 'Open explorer'}
        </button>
      </div>
      {explorerOpen && (
        <div ref={explorerSection} className="flow-evidence-target">
          <RawLogExplorer
            events={visibleEvents}
            allEvents={analysis.events}
            masking={masking}
            utc={utc}
            ipLabels={ipLabels}
          />
        </div>
      )}

      <footer className="workspace-footer">
        <span><ShieldCheck size={14} /> Parsed and correlated in this browser tab. Findings are saved to your account.</span>
        <span>{formatTimestamp(analysis.analyzedAt, utc)} <b>·</b> {analysis.id}</span>
      </footer>

      {baselineOpen && (
        <BaselineDialog
          baseline={baseline}
          busy={baselineBusy}
          progress={baselineProgress}
          diffMode={diffMode}
          error={baselineError}
          onClose={() => {
            setBaselineOpen(false)
            onDismissBaselineError()
          }}
          onAnalyze={onAnalyzeBaseline}
          onToggleDiff={onToggleDiff}
        />
      )}
    </div>
  )
}

function diffStatus(finding: RcaFinding, baseline: AnalysisResult): 'new' | 'increased' | 'same' {
  const match = baseline.findings.find((item) => item.signature === finding.signature)
  if (!match) return 'new'
  return finding.count > match.count ? 'increased' : 'same'
}

function capitalize(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1)
}

function formatBucketLabel(timestampMs: number, utc: boolean, includeDate: boolean): string {
  const options: Intl.DateTimeFormatOptions = {
    hour: '2-digit',
    minute: '2-digit',
    ...(includeDate ? { month: 'short', day: 'numeric' } : {}),
    ...(utc ? { timeZone: 'UTC' } : {}),
  }
  return new Intl.DateTimeFormat(undefined, options).format(new Date(timestampMs))
}
