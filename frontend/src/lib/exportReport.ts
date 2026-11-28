import { maskSecrets, type AnalysisResult, type RcaFinding } from './localAnalysis'

export type ExportFormat = 'html' | 'json' | 'csv' | 'markdown'

function maskedAnalysis(analysis: AnalysisResult, masking: boolean, ipLabels: Map<string, string>) {
  const mask = (value: string | null) => (value && masking ? maskSecrets(value, ipLabels) : value)
  return {
    ...analysis,
    files: analysis.files.map((file) => ({ ...file })),
    events: analysis.events.map((event) => ({
      ...event,
      raw: mask(event.raw) ?? event.raw,
      message: mask(event.message) ?? event.message,
      sourceIp: mask(event.sourceIp),
      username: mask(event.username),
    })),
    findings: analysis.findings.map((finding) => ({
      ...finding,
      who: mask(finding.who),
      evidence: finding.evidence.map((line) => ({ ...line, raw: mask(line.raw) ?? line.raw })),
    })),
  }
}

function quoteCsv(value: unknown): string {
  const text = value == null ? '' : String(value)
  return `"${text.replace(/"/g, '""')}"`
}

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function findingMarkdown(finding: RcaFinding): string {
  return [
    `## [${finding.severity.toUpperCase()}] ${finding.title}`,
    '',
    `- **Occurrences:** ${finding.count}`,
    `- **When:** ${finding.firstSeen ?? 'Unknown'} → ${finding.lastSeen ?? 'Unknown'}`,
    `- **Where:** ${finding.hostname ?? finding.service ?? 'Unknown'}`,
    `- **Who:** ${finding.who ?? 'N/A — system event'} (${finding.whoConfidence})`,
    `- **Outcome:** ${finding.outcome}`,
    `- **Impact:** ${finding.impact}`,
    `- **Next step:** \`${finding.remediation.replace(/`/g, '\\`')}\``,
    '',
    '### Evidence',
    ...finding.evidence.map((line) => `- \`${line.file}:${line.lineNumber}\` — \`${line.raw.replace(/`/g, '\\`')}\``),
  ].join('\n')
}

function buildHtml(analysis: ReturnType<typeof maskedAnalysis>): string {
  const findings = analysis.findings.map((finding) => `
    <article class="finding">
      <div class="eyebrow">${escapeHtml(finding.severity)} · ${escapeHtml(finding.category)}</div>
      <h2>${escapeHtml(finding.title)} <small>× ${finding.count}</small></h2>
      <p>${escapeHtml(finding.summary)}</p>
      <dl>
        <dt>When</dt><dd>${escapeHtml(finding.firstSeen ?? 'Unknown')} → ${escapeHtml(finding.lastSeen ?? 'Unknown')}</dd>
        <dt>Where</dt><dd>${escapeHtml(finding.hostname ?? finding.service ?? 'Unknown')}</dd>
        <dt>Who</dt><dd>${escapeHtml(finding.who ?? 'N/A — system event')} · ${escapeHtml(finding.whoConfidence)}</dd>
        <dt>Outcome</dt><dd>${escapeHtml(finding.outcome)}</dd>
        <dt>Impact</dt><dd>${escapeHtml(finding.impact)}</dd>
        <dt>Remediation</dt><dd><code>${escapeHtml(finding.remediation)}</code></dd>
      </dl>
      <h3>Raw evidence</h3>
      ${finding.evidence.map((line) => `<pre>${escapeHtml(line.file)}:${line.lineNumber}  ${escapeHtml(line.raw)}</pre>`).join('')}
    </article>`).join('')

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>RootLens investigation ${escapeHtml(analysis.id)}</title>
<style>
body{margin:0;background:#070b14;color:#e2e8f0;font:14px/1.6 Inter,Segoe UI,sans-serif}
main{max-width:1060px;margin:0 auto;padding:32px 22px 64px}
header,.finding{background:#0d1424;border:1px solid rgba(148,163,184,.16);border-radius:14px;padding:22px}
header{margin-bottom:20px}.brand{color:#06b6d4;font-weight:800;letter-spacing:.16em;font-size:11px}
h1{margin:8px 0 4px;font-size:26px}h2{font-size:18px;margin:4px 0}h3{font-size:12px;color:#67e8f9;text-transform:uppercase;letter-spacing:.08em}
.meta,.eyebrow{color:#94a3b8;font-size:11px}.eyebrow{text-transform:uppercase;letter-spacing:.12em;color:#67e8f9}
.finding{margin:12px 0}.finding small{color:#94a3b8}dl{display:grid;grid-template-columns:110px 1fr;gap:4px 12px}
dt{color:#94a3b8}dd{margin:0}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#05080f;border-radius:8px;padding:12px;color:#cbd5e1;font:12px/1.55 ui-monospace,Consolas,monospace}
code{font:12px ui-monospace,Consolas,monospace;color:#a5f3fc}.note{color:#94a3b8;border-top:1px solid rgba(148,163,184,.16);padding-top:16px;margin-top:22px}
</style></head><body><main>
<header><div class="brand">CYEROM · ROOTLENS</div><h1>Investigation report</h1>
<div class="meta">${escapeHtml(analysis.analyzedAt)} · ${analysis.totalLines.toLocaleString()} lines · ${analysis.findings.length} RCA cards</div>
<p>${escapeHtml(analysis.healthLabel)} · Health score ${analysis.healthScore}/100 · Peak window ${escapeHtml(analysis.peakWindow)}</p>
<p>Files: ${escapeHtml(analysis.files.map((file) => file.name).join(', '))}</p></header>
${findings || '<article class="finding"><h2>No configured detection rules matched.</h2></article>'}
<p class="note">RootLens findings are rule-based observations. Correlation is not proof of causation. Exported evidence follows the current secret-masking setting.</p>
</main></body></html>`
}

export function downloadReport(
  analysis: AnalysisResult,
  format: ExportFormat,
  masking: boolean,
  ipLabels: Map<string, string>,
): void {
  const safe = maskedAnalysis(analysis, masking, ipLabels)
  let content: string
  let mimeType: string
  let extension: string
  if (format === 'json') {
    content = JSON.stringify(safe, null, 2)
    mimeType = 'application/json;charset=utf-8'
    extension = 'json'
  } else if (format === 'csv') {
    const header = ['Severity', 'Category', 'Finding', 'Count', 'First seen', 'Peak', 'Last seen', 'Where', 'Who', 'Outcome', 'Impact', 'Remediation', 'Evidence']
    const rows = safe.findings.map((finding) => [
      finding.severity,
      finding.category,
      finding.title,
      finding.count,
      finding.firstSeen,
      finding.peak,
      finding.lastSeen,
      finding.hostname ?? finding.service,
      finding.who,
      finding.outcome,
      finding.impact,
      finding.remediation,
      finding.evidence.map((item) => `${item.file}:${item.lineNumber} ${item.raw}`).join(' | '),
    ])
    content = [header, ...rows].map((row) => row.map(quoteCsv).join(',')).join('\r\n')
    mimeType = 'text/csv;charset=utf-8'
    extension = 'csv'
  } else if (format === 'markdown') {
    content = [
      `# RootLens investigation ${safe.id}`,
      '',
      `**${safe.totalLines.toLocaleString()} lines** · **${safe.findings.length} RCA cards** · Health score **${safe.healthScore}/100**`,
      '',
      `Peak incident window: \`${safe.peakWindow}\``,
      '',
      ...safe.findings.map(findingMarkdown),
      '',
      '> Correlation is not proof of causation. Candidate explanations are investigation leads.',
    ].join('\n')
    mimeType = 'text/markdown;charset=utf-8'
    extension = 'md'
  } else {
    content = buildHtml(safe)
    mimeType = 'text/html;charset=utf-8'
    extension = 'html'
  }
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `rootlens-${safe.id}.${extension}`
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
