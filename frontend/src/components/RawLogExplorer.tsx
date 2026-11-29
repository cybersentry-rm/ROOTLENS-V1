import { useMemo, useRef, useState, type UIEvent } from 'react'
import { CaseSensitive, ChevronDown, ChevronUp, Search } from 'lucide-react'

import { maskSecrets, type LogEvent } from '../lib/localAnalysis'

interface RawLogExplorerProps {
  events: LogEvent[]
  allEvents: LogEvent[]
  masking: boolean
  utc: boolean
  ipLabels: Map<string, string>
}

const rowHeight = 32
const overscan = 8

export function RawLogExplorer({
  events,
  allEvents,
  masking,
  utc,
  ipLabels,
}: RawLogExplorerProps) {
  const [query, setQuery] = useState('')
  const [regexMode, setRegexMode] = useState(false)
  const [caseSensitive, setCaseSensitive] = useState(false)
  const [scrollTop, setScrollTop] = useState(0)
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const viewportRef = useRef<HTMLDivElement>(null)

  const compiled = useMemo(() => {
    if (!query) return { expression: null, error: '' }
    try {
      const source = regexMode ? query : query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      return {
        expression: new RegExp(source, caseSensitive ? '' : 'i'),
        error: '',
      }
    } catch (error) {
      return {
        expression: null,
        error: error instanceof Error ? error.message : 'Invalid search pattern.',
      }
    }
  }, [caseSensitive, query, regexMode])

  const orderedEvents = useMemo(
    () =>
      [...events].sort((left, right) => {
        if (left.timestampMs !== null && right.timestampMs !== null) {
          return left.timestampMs - right.timestampMs ||
            left.file.localeCompare(right.file) ||
            left.lineNumber - right.lineNumber
        }
        if (left.timestampMs !== null) return -1
        if (right.timestampMs !== null) return 1
        return left.file.localeCompare(right.file) || left.lineNumber - right.lineNumber
      }),
    [events],
  )

  const searchedEvents = useMemo(() => {
    if (!query || !compiled.expression) return query && compiled.error ? [] : orderedEvents
    return orderedEvents.filter((event) => compiled.expression?.test(event.raw) ?? false)
  }, [compiled, orderedEvents, query])

  const rows = useMemo(() => {
    if (!expandedId) return searchedEvents
    const selected = allEvents.find((event) => event.id === expandedId)
    if (!selected) return searchedEvents
    const lower = selected.lineNumber - 5
    const upper = selected.lineNumber + 5
    const context = allEvents.filter(
      (event) => event.file === selected.file && event.lineNumber >= lower && event.lineNumber <= upper,
    )
    return [...new Map([...searchedEvents, ...context].map((event) => [event.id, event])).values()]
      .sort((a, b) => a.file.localeCompare(b.file) || a.lineNumber - b.lineNumber)
  }, [allEvents, expandedId, searchedEvents])

  const start = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan)
  const visible = rows.slice(start, start + 40 + overscan * 2)
  const topSpacer = start * rowHeight
  const bottomSpacer = Math.max(0, (rows.length - start - visible.length) * rowHeight)

  function onScroll(event: UIEvent<HTMLDivElement>) {
    setScrollTop(event.currentTarget.scrollTop)
  }

  return (
    <section className="log-explorer panel">
      <div className="explorer-heading">
        <div>
          <div className="section-kicker">EVIDENCE VIEWER</div>
          <h2>Raw log explorer</h2>
          <p>Virtualized locally · {events.length.toLocaleString()} filtered lines</p>
        </div>
        <div className="explorer-tools">
          <label className="log-search">
            <Search size={15} />
            <input
              aria-label="Search raw logs"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Find in logs…"
            />
            <span className="match-count">
              {query && !compiled.error ? searchedEvents.length.toLocaleString() : ''}
            </span>
          </label>
          <button
            type="button"
            className={regexMode ? 'tool-toggle selected' : 'tool-toggle'}
            aria-pressed={regexMode}
            title="Toggle regular expression search"
            onClick={() => setRegexMode((value) => !value)}
          >
            .*
          </button>
          <button
            type="button"
            className={caseSensitive ? 'tool-toggle selected' : 'tool-toggle'}
            aria-pressed={caseSensitive}
            title="Toggle case-sensitive search"
            onClick={() => setCaseSensitive((value) => !value)}
          >
            <CaseSensitive size={16} />
          </button>
        </div>
      </div>
      {compiled.error && query && <p className="search-error">Invalid regular expression: {compiled.error}</p>}
      {!compiled.error && searchedEvents.length === 0 && query && (
        <p className="empty-search">No matching lines in the current filters.</p>
      )}
      <div className="terminal-frame">
        <div className="terminal-titlebar">
          <span><i className="terminal-dot red" /><i className="terminal-dot amber" /><i className="terminal-dot green" /></span>
          <span>LOCAL SOURCE · {masking ? 'MASKED VIEW' : 'UNMASKED VIEW'}</span>
          <span>{utc ? 'UTC' : 'LOCAL TIME'}</span>
        </div>
        <div
          ref={viewportRef}
          className="terminal-viewport"
          onScroll={onScroll}
          role="region"
          aria-label="Virtualized raw log lines"
        >
          <div style={{ height: topSpacer }} />
          {visible.map((event) => {
            const isExpanded = expandedId === event.id
            const expandedEvent = expandedId
              ? allEvents.find((item) => item.id === expandedId)
              : undefined
            const isContext =
              Boolean(expandedEvent) &&
              event.file === expandedEvent?.file &&
              Math.abs(event.lineNumber - (expandedEvent?.lineNumber ?? 0)) <= 5
            const line = masking ? maskSecrets(event.raw, ipLabels) : event.raw
            return (
              <div className={isExpanded ? 'log-row expanded' : isContext ? 'log-row context-row' : 'log-row'} key={event.id}>
                <button
                  type="button"
                  className="log-line-button"
                  onClick={() => setExpandedId(isExpanded ? null : event.id)}
                  aria-expanded={isExpanded}
                  title="Toggle surrounding context lines"
                >
                  <span className="line-number">{event.lineNumber.toString().padStart(5, '0')}</span>
                  <span className={`severity-mark severity-${event.severity}`} />
                  <span className="raw-line">{highlightLine(line)}</span>
                  <span className="context-control">
                    {isExpanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                    {isExpanded ? '−5' : '±5'}
                  </span>
                </button>
              </div>
            )
          })}
          <div style={{ height: bottomSpacer }} />
        </div>
        <div className="terminal-footer">
          <span>{rows.length.toLocaleString()} visible records</span>
          <span>Click a line to expand ±5 context lines</span>
        </div>
      </div>
    </section>
  )
}

function highlightLine(line: string) {
  const tokens = line.split(
    /(<MASKED_[A-Z]+(?:_\d+)?>|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\b(?:CRITICAL|FATAL|ERROR|ERR|WARN(?:ING)?|INFO|DEBUG)\b)/gi,
  )
  return tokens.map((token, index) => {
    if (/^<MASKED_/.test(token)) return <span className="log-token masked" key={`${token}-${index}`}>{token}</span>
    if (/^\d{4}-\d{2}-\d{2}/.test(token)) return <span className="log-token timestamp" key={`${token}-${index}`}>{token}</span>
    if (/^(?:CRITICAL|FATAL|ERROR|ERR)$/i.test(token)) return <span className="log-token critical" key={`${token}-${index}`}>{token}</span>
    if (/^WARN/i.test(token)) return <span className="log-token warning" key={`${token}-${index}`}>{token}</span>
    return token
  })
}
