export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type ExplanationMode = 'technical' | 'simple'

export interface LogEvent {
  event_id: string
  timestamp: string | null
  level: string | null
  hostname: string | null
  service: string | null
  process_id: string | null
  source: string
  line_number: number
  event_code: string | null
  message: string
  original_line: string
}

export interface Evidence {
  event_id: string
  timestamp: string | null
  source: string
  line_number: number
  message: string
  original_line: string
}

export interface Recommendation {
  title: string
  reason: string
  evidence_event_ids: string[]
}

export interface RootCauseCandidate {
  candidate: string
  score: number
  confidence: string
  evidence_event_ids: string[]
  reasoning: string[]
}

export interface Finding {
  finding_id: string
  rule_id: string
  title: string
  category: string
  severity: Severity
  description: string
  first_occurrence: string | null
  last_occurrence: string | null
  affected_component: string
  event_count: number
  primary_event_id: string
  supporting_evidence: Evidence[]
  related_events: Evidence[]
  correlation_ids: string[]
  contributing_factors: Array<{
    event_id: string
    category: string
    message: string
    timestamp: string | null
  }>
  unknown_information: string[]
  contradictory_evidence: Array<{ event_id: string; message: string; note: string }>
  root_cause_candidates: RootCauseCandidate[]
  probable_root_cause: string
  evidence_strength: string
  conclusion: string
  explanation: Record<ExplanationMode, string>
  recommendations: Recommendation[]
}

export interface InvestigationSummary {
  total_files: number
  total_events: number
  total_findings: number
  severity_counts: Record<Severity, number>
  most_affected_components: Array<{ component: string; finding_count: number }>
}

export interface Investigation {
  investigation_id: string
  analyzed_at: string
  files: Array<{ filename: string; size_bytes: number; event_count: number; warnings: string[] }>
  summary: InvestigationSummary
  findings: Finding[]
  events: LogEvent[]
  correlations: Array<{
    correlation_id: string
    event_ids: string[]
    categories: string[]
    reasoning: string[]
    causal_claim: false
  }>
  conclusion: string
}

export interface HistoryItem {
  investigation_id: string
  analyzed_at: string
  files: Investigation['files']
  summary: InvestigationSummary
  conclusion: string
}

export interface ValidationResult {
  valid: boolean
  files: Investigation['files']
  event_count: number
  preview: LogEvent[]
}

export interface AuthUser {
  user_id: string
  email: string
}

let authToken: string | null = null

export function setAuthToken(token: string | null): void {
  authToken = token
  if (token) sessionStorage.setItem('rootlens-token', token)
  else sessionStorage.removeItem('rootlens-token')
}

function authorizationHeaders(): Headers {
  const headers = new Headers()
  if (authToken) headers.set('Authorization', `Bearer ${authToken}`)
  return headers
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers)
  authorizationHeaders().forEach((value, key) => headers.set(key, value))
  const response = await fetch(`/api/v1${path}`, { ...init, headers })
  if (!response.ok) {
    let message = `Request failed (${response.status})`
    try {
      const body = (await response.json()) as {
        detail?: string | { message?: string }
      }
      if (typeof body.detail === 'string') message = body.detail
      else if (body.detail?.message) message = body.detail.message
    } catch {
      message = `Request failed (${response.status})`
    }
    throw new Error(message)
  }
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

function formData(files: File[]): FormData {
  const data = new FormData()
  files.forEach((file) => data.append('files', file))
  return data
}

export function checkHealth(signal?: AbortSignal): Promise<{ status: string; service: string }> {
  return request('/health', { signal })
}

export function register(email: string, password: string): Promise<AuthUser> {
  return request('/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
}

export function login(email: string, password: string): Promise<{ user: AuthUser; access_token: string }> {
  return request('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
}

export function getCurrentUser(): Promise<AuthUser> {
  return request('/auth/me')
}

export function logout(): Promise<void> {
  return request('/auth/logout', { method: 'POST' })
}

export function validateFiles(files: File[]): Promise<ValidationResult> {
  return request('/investigations/validate', { method: 'POST', body: formData(files) })
}

export function analyzeFiles(files: File[]): Promise<Investigation> {
  return request('/investigations', { method: 'POST', body: formData(files) })
}

export function listInvestigations(): Promise<{ investigations: HistoryItem[]; count: number }> {
  return request('/investigations')
}

export function getInvestigation(id: string): Promise<Investigation> {
  return request(`/investigations/${encodeURIComponent(id)}`)
}

export function deleteInvestigation(id: string): Promise<void> {
  return request(`/investigations/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

export async function downloadReport(id: string, format: 'json' | 'pdf'): Promise<void> {
  const response = await fetch(
    `/api/v1/investigations/${encodeURIComponent(id)}/report?format=${format}`,
    { headers: authorizationHeaders() },
  )
  if (!response.ok) {
    let message = `Report download failed (${response.status})`
    try {
      const body = (await response.json()) as { detail?: string | { message?: string } }
      if (typeof body.detail === 'string') message = body.detail
      else if (body.detail?.message) message = body.detail.message
    } catch {
      message = `Report download failed (${response.status})`
    }
    throw new Error(message)
  }
  const blob = await response.blob()
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `rootlens-${id}.${format}`
  anchor.click()
  URL.revokeObjectURL(url)
}
