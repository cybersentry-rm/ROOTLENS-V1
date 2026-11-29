import { useEffect, useState } from 'react'
import { Activity, ArrowRight, Clock3, FileSearch, ShieldCheck } from 'lucide-react'

import { listInvestigations, type HistoryItem } from '../services/api'

interface OverviewScreenProps {
  onStartInvestigation: () => void
}

export function OverviewScreen({ onStartInvestigation }: OverviewScreenProps) {
  const [history, setHistory] = useState<HistoryItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    listInvestigations()
      .then((response) => {
        if (active) setHistory(response.investigations)
      })
      .catch((reason: unknown) => {
        if (active) setError(reason instanceof Error ? reason.message : 'Could not load investigations.')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [])

  const eventCount = history.reduce((total, item) => total + item.summary.total_events, 0)
  const findingCount = history.reduce((total, item) => total + item.summary.total_findings, 0)
  const criticalCount = history.reduce(
    (total, item) => total + item.summary.severity_counts.critical,
    0,
  )

  return (
    <main className="overview-wrap">
      <section className="overview-hero">
        <div>
          <div className="hero-eyebrow"><span /> INSPECTOR WORKSPACE</div>
          <h1>See the whole incident.<br /><span>Find the actual cause.</span></h1>
          <p>Correlate events across systems, follow the evidence through time, and give your team an RCA they can verify.</p>
        </div>
        <button type="button" className="primary-button overview-start" onClick={onStartInvestigation}>
          <FileSearch size={17} /> Start an investigation <ArrowRight size={16} />
        </button>
      </section>

      <section className="overview-stats" aria-label="Investigation overview">
        <article className="kpi-card"><div className="kpi-label">SAVED INVESTIGATIONS</div><strong>{loading ? '—' : history.length}</strong><span className="kpi-subtext">Private to your account</span></article>
        <article className="kpi-card"><div className="kpi-label">EVENTS CORRELATED</div><strong>{loading ? '—' : eventCount.toLocaleString()}</strong><span className="kpi-subtext">Across saved investigations</span></article>
        <article className="kpi-card"><div className="kpi-label">RCA FINDINGS</div><strong>{loading ? '—' : findingCount.toLocaleString()}</strong><span className="kpi-subtext">Evidence-linked hypotheses</span></article>
        <article className="kpi-card"><div className="kpi-label">CRITICAL SIGNALS</div><strong className="overview-critical">{loading ? '—' : criticalCount.toLocaleString()}</strong><span className="kpi-subtext">Across saved investigations</span></article>
      </section>

      <section className="overview-content panel">
        <div className="overview-section-heading">
          <div><div className="section-kicker">INVESTIGATION HISTORY</div><h2>Recent analyses</h2></div>
          <span><ShieldCheck size={14} /> Account-secured</span>
        </div>
        {error && <div className="error-banner" role="alert">{error}</div>}
        {!loading && !error && history.length === 0 && (
          <div className="overview-empty">
            <Activity size={24} />
            <h3>Your next investigation starts here</h3>
            <p>Upload or paste logs to build a correlated timeline and evidence-backed root-cause analysis.</p>
            <button type="button" className="toolbar-button" onClick={onStartInvestigation}>Open Inspector</button>
          </div>
        )}
        {history.length > 0 && (
          <div className="history-list">
            {history.slice(0, 8).map((item) => (
              <article className="history-row" key={item.investigation_id}>
                <span className="history-icon"><Activity size={16} /></span>
                <div className="history-main">
                  <strong>{item.files.map((file) => file.filename).join(', ')}</strong>
                  <span>{item.conclusion}</span>
                  <small><Clock3 size={12} /> {new Date(item.analyzed_at).toLocaleString()}</small>
                </div>
                <div className="history-counts">
                  <span>{item.summary.total_events.toLocaleString()} events</span>
                  <span>{item.summary.total_findings} findings</span>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
      <footer className="landing-footer">
        <span><span className="footer-dot" /> Evidence first · transparent hypotheses · private account history</span>
        <span>ROOTLENS INSPECTOR <b>·</b> CYEROM</span>
      </footer>
    </main>
  )
}
