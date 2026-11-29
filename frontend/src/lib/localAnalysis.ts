import { gunzipSync, unzipSync } from 'fflate'

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingSeverity = Exclude<Severity, 'info'>
export type CategoryKey = 'auth' | 'network' | 'system' | 'application'

export interface TextInput {
  name: string
  text: string
}

export interface FileMetadata {
  name: string
  detectedSchema: string
  lineCount: number
  sizeBytes: number
}

export interface LogEvent {
  id: string
  file: string
  lineNumber: number
  raw: string
  message: string
  timestamp: string | null
  timestampMs: number | null
  severity: Severity
  category: CategoryKey
  ruleId: string
  eventCode: string | null
  hostname: string | null
  service: string | null
  sourceIp: string | null
  username: string | null
  endpoint: string | null
  port: string | null
  outcome: 'failed' | 'succeeded' | 'blocked' | 'unknown'
  bucketId: string
}

export interface EvidenceLine {
  eventId: string
  file: string
  lineNumber: number
  raw: string
}

export interface RcaFinding {
  id: string
  signature: string
  ruleId: string
  category: CategoryKey
  severity: FindingSeverity
  title: string
  summary: string
  count: number
  firstSeen: string | null
  peak: string | null
  lastSeen: string | null
  duration: string
  hostname: string | null
  service: string | null
  endpoint: string | null
  port: string | null
  who: string | null
  whoConfidence: 'Direct Match' | 'Correlated Chain' | 'N/A — System Event'
  outcome: 'Failed' | 'Succeeded' | 'Blocked' | 'Chain Alert' | 'Unknown'
  impact: string
  evidence: EvidenceLine[]
  eventIds: string[]
  bucketIds: string[]
  remediation: string
}

export interface ChainAlert {
  id: string
  title: string
  badge: string
  severity: 'critical' | 'high'
  description: string
  steps: Array<{ label: string; eventIds: string[] }>
  windowLabel: string
  eventIds: string[]
}

export interface TimeBucket {
  id: string
  label: string
  startMs: number
  endMs: number
  eventCount: number
  severityCounts: Record<FindingSeverity, number>
}

export interface AnalysisResult {
  id: string
  files: FileMetadata[]
  totalLines: number
  totalEvents: number
  parseTimeMs: number
  detectedSchema: string
  healthScore: number
  healthLabel: string
  errorCount: number
  errorRate: number
  noiseReduction: number
  peakWindow: string
  findings: RcaFinding[]
  chains: ChainAlert[]
  events: LogEvent[]
  buckets: TimeBucket[]
  analyzedAt: string
}

export interface ParseProgress {
  stage: 'reading' | 'parsing' | 'correlating' | 'complete'
  linesParsed: number
  totalLines: number
  detectedFormat: string
  elapsedMs: number
}

interface RawRecord {
  file: string
  lineNumber: number
  raw: string
  values?: Record<string, string>
}

interface RuleMatch {
  ruleId: string
  title: string
  category: CategoryKey
  severity: FindingSeverity
  outcome: LogEvent['outcome']
  summary: string
  impact: string
  remediation: string
  isFinding: boolean
}

interface TextSource extends TextInput {
  sizeBytes: number
}

const MAX_COMPRESSED_BYTES = 50 * 1024 * 1024
const MAX_EXPANDED_BYTES = 100 * 1024 * 1024
const MAX_ARCHIVE_ENTRIES = 100
const ALLOWED_TEXT_EXTENSIONS = new Set(['.log', '.txt', '.json', '.csv'])
const severityWeight: Record<FindingSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
}

const monthNumbers: Record<string, string> = {
  jan: '01',
  feb: '02',
  mar: '03',
  apr: '04',
  may: '05',
  jun: '06',
  jul: '07',
  aug: '08',
  sep: '09',
  oct: '10',
  nov: '11',
  dec: '12',
}

export class LocalAnalysisError extends Error {}

function extensionOf(name: string): string {
  const index = name.lastIndexOf('.')
  return index < 0 ? '' : name.slice(index).toLowerCase()
}

function basename(name: string): string {
  return name.replace(/\\/g, '/').split('/').filter(Boolean).pop() || 'log.txt'
}

function yieldToBrowser(): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, 0))
}

function decodeText(data: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(data).replace(/^\uFEFF/, '')
}

function checkCompressedSize(file: File): void {
  if (file.size > MAX_COMPRESSED_BYTES) {
    throw new LocalAnalysisError(`${file.name} is larger than the 50 MiB compressed-file limit.`)
  }
}

function unzipEntryMetadata(data: Uint8Array): Array<{ name: string; size: number }> {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength)
  const searchStart = Math.max(0, data.byteLength - 65_557)
  let endOffset = -1
  for (let offset = data.byteLength - 22; offset >= searchStart; offset -= 1) {
    if (view.getUint32(offset, true) === 0x06054b50) {
      endOffset = offset
      break
    }
  }
  if (endOffset < 0) throw new LocalAnalysisError('The ZIP archive directory is missing or corrupted.')

  const count = view.getUint16(endOffset + 10, true)
  const centralSize = view.getUint32(endOffset + 12, true)
  let offset = view.getUint32(endOffset + 16, true)
  if (count > MAX_ARCHIVE_ENTRIES || offset + centralSize > data.byteLength) {
    throw new LocalAnalysisError('The ZIP archive has an invalid or unsupported directory.')
  }

  const decoder = new TextDecoder()
  const entries: Array<{ name: string; size: number }> = []
  let expandedSize = 0
  for (let index = 0; index < count; index += 1) {
    if (view.getUint32(offset, true) !== 0x02014b50) {
      throw new LocalAnalysisError('The ZIP archive contains an invalid entry.')
    }
    const flags = view.getUint16(offset + 8, true)
    if (flags & 1) throw new LocalAnalysisError('Encrypted ZIP entries are not supported.')
    const expanded = view.getUint32(offset + 24, true)
    const nameLength = view.getUint16(offset + 28, true)
    const extraLength = view.getUint16(offset + 30, true)
    const commentLength = view.getUint16(offset + 32, true)
    const name = decoder.decode(data.subarray(offset + 46, offset + 46 + nameLength))
    if (expanded > MAX_EXPANDED_BYTES) {
      throw new LocalAnalysisError('A ZIP entry exceeds the 100 MiB expanded-file limit.')
    }
    expandedSize += expanded
    if (expandedSize > MAX_EXPANDED_BYTES) {
      throw new LocalAnalysisError('The ZIP archive exceeds the 100 MiB expanded-size limit.')
    }
    if (!name.endsWith('/')) entries.push({ name, size: expanded })
    offset += 46 + nameLength + extraLength + commentLength
  }
  return entries
}

async function loadFile(file: File): Promise<TextSource[]> {
  const name = basename(file.name)
  const extension = extensionOf(name)
  if (!['.log', '.txt', '.json', '.csv', '.gz', '.zip'].includes(extension)) {
    throw new LocalAnalysisError(`${name}: use a .log, .txt, .json, .csv, .gz or .zip file.`)
  }
  checkCompressedSize(file)
  const bytes = new Uint8Array(await file.arrayBuffer())
  if (extension === '.gz') {
    if (bytes.length < 18) throw new LocalAnalysisError(`${name}: the gzip file is incomplete.`)
    const expectedSize = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(
      bytes.byteLength - 4,
      true,
    )
    if (expectedSize > MAX_EXPANDED_BYTES) {
      throw new LocalAnalysisError(`${name}: expanded content exceeds the 100 MiB limit.`)
    }
    try {
      const expanded = gunzipSync(bytes)
      if (expanded.byteLength > MAX_EXPANDED_BYTES) {
        throw new LocalAnalysisError(`${name}: expanded content exceeds the 100 MiB limit.`)
      }
      const innerName = name.slice(0, -3) || 'compressed.log'
      return [{ name: innerName, text: decodeText(expanded), sizeBytes: expanded.byteLength }]
    } catch (error) {
      if (error instanceof LocalAnalysisError) throw error
      throw new LocalAnalysisError(`${name}: gzip content could not be decoded.`)
    }
  }
  if (extension === '.zip') {
    const entryMetadata = unzipEntryMetadata(bytes)
    let extracted: Record<string, Uint8Array>
    try {
      extracted = unzipSync(bytes)
    } catch {
      throw new LocalAnalysisError(`${name}: ZIP content could not be decoded.`)
    }
    const supported = Object.entries(extracted).filter(
      ([entryName]) => ALLOWED_TEXT_EXTENSIONS.has(extensionOf(entryName)),
    )
    if (supported.length === 0) {
      throw new LocalAnalysisError(`${name}: no .log, .txt, .json or .csv entries were found in the archive.`)
    }
    let totalExpanded = 0
    return supported.map(([entryName, content]) => {
      const entrySize = entryMetadata.find((entry) => entry.name === entryName)?.size ?? content.byteLength
      totalExpanded += content.byteLength
      if (entrySize > MAX_EXPANDED_BYTES || totalExpanded > MAX_EXPANDED_BYTES) {
        throw new LocalAnalysisError(`${name}: ZIP content exceeds the 100 MiB expanded-size limit.`)
      }
      return {
        name: `${name} / ${basename(entryName)}`,
        text: decodeText(content),
        sizeBytes: content.byteLength,
      }
    })
  }
  return [{ name, text: decodeText(bytes), sizeBytes: bytes.byteLength }]
}

function normalizedKey(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]/g, '')
}

function fieldValue(values: Record<string, string> | undefined, aliases: string[]): string | null {
  if (!values) return null
  const normalized = new Map(Object.entries(values).map(([key, value]) => [normalizedKey(key), value]))
  for (const alias of aliases) {
    const value = normalized.get(normalizedKey(alias))
    if (value?.trim()) return value.trim()
  }
  return null
}

function parseCsv(text: string, file: string): RawRecord[] {
  const physicalLines = text.split(/\r?\n/)
  const rows: Array<{ values: string[]; raw: string; lineNumber: number }> = []
  let values: string[] = []
  let field = ''
  let inQuotes = false
  let currentRaw: string[] = []
  let rowStart = 1

  physicalLines.forEach((line, lineIndex) => {
    currentRaw.push(line)
    for (let index = 0; index < line.length; index += 1) {
      const character = line[index]
      if (character === '"') {
        if (inQuotes && line[index + 1] === '"') {
          field += '"'
          index += 1
        } else {
          inQuotes = !inQuotes
        }
      } else if (character === ',' && !inQuotes) {
        values.push(field)
        field = ''
      } else {
        field += character
      }
    }
    if (inQuotes) {
      field += '\n'
      return
    }
    values.push(field)
    rows.push({ values, raw: currentRaw.join('\n'), lineNumber: rowStart })
    values = []
    field = ''
    currentRaw = []
    rowStart = lineIndex + 2
  })

  if (inQuotes) throw new LocalAnalysisError(`${file}: CSV contains an unterminated quoted field.`)
  if (rows.length < 2) throw new LocalAnalysisError(`${file}: CSV needs a header and at least one data row.`)
  const headers = rows[0].values.map((header) => header.trim())
  return rows.slice(1).map((row) => ({
    file,
    lineNumber: row.lineNumber,
    raw: row.raw,
    values: Object.fromEntries(headers.map((header, index) => [header, row.values[index] ?? ''])),
  }))
}

function parseJson(text: string, file: string): RawRecord[] {
  let entries: unknown[]
  try {
    const parsed: unknown = JSON.parse(text)
    if (Array.isArray(parsed)) entries = parsed
    else if (parsed && typeof parsed === 'object') {
      const document = parsed as Record<string, unknown>
      const nested = document.events ?? document.logs
      entries = Array.isArray(nested) ? nested : [document]
    } else {
      throw new LocalAnalysisError(`${file}: JSON must contain an object or an array of objects.`)
    }
  } catch (error) {
    if (error instanceof LocalAnalysisError) throw error
    const valid: RawRecord[] = []
    for (const [index, line] of text.split(/\r?\n/).entries()) {
      if (!line.trim()) continue
      try {
        const record: unknown = JSON.parse(line)
        if (record && typeof record === 'object' && !Array.isArray(record)) {
          valid.push({
            file,
            lineNumber: index + 1,
            raw: line,
            values: Object.fromEntries(
              Object.entries(record as Record<string, unknown>).map(([key, value]) => [
                key,
                value == null ? '' : String(value),
              ]),
            ),
          })
        }
      } catch {
        continue
      }
    }
    if (valid.length === 0) throw new LocalAnalysisError(`${file}: JSON/JSONL could not be parsed.`)
    return valid
  }
  return entries.flatMap((entry, index) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return []
    const values = Object.fromEntries(
      Object.entries(entry as Record<string, unknown>).map(([key, value]) => [
        key,
        value == null ? '' : typeof value === 'object' ? JSON.stringify(value) : String(value),
      ]),
    )
    return [{ file, lineNumber: index + 1, raw: JSON.stringify(entry), values }]
  })
}

function detectSchema(file: string, text: string): string {
  const extension = extensionOf(file.split(' / ').pop() ?? file)
  const firstLine = text.split(/\r?\n/, 1)[0]?.toLowerCase() ?? ''
  if (extension === '.csv' && /event.?id|timecreated|targetusername/.test(firstLine)) {
    return 'Windows Security CSV'
  }
  if (extension === '.csv') return 'CSV'
  if (extension === '.json') return 'JSON / JSONL'
  if (/sshd|failed password|accepted password/.test(text.slice(0, 20_000).toLowerCase())) {
    return 'Linux auth.log'
  }
  if (/http\/1\.[01]"\s+\d{3}/i.test(text)) return 'Nginx / HTTP access'
  if (/^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s/m.test(text)) return 'Syslog'
  return 'Plain text log'
}

function parseRecords(source: TextSource): { records: RawRecord[]; schema: string; lineCount: number } {
  const lineCount = source.text.split(/\r?\n/).length - (source.text.endsWith('\n') ? 1 : 0)
  if (!source.text.trim()) throw new LocalAnalysisError(`${source.name}: file is empty.`)
  const extension = extensionOf(source.name.split(' / ').pop() ?? source.name)
  let records: RawRecord[]
  if (extension === '.csv') records = parseCsv(source.text, source.name)
  else if (extension === '.json') records = parseJson(source.text, source.name)
  else {
    records = source.text
      .split(/\r?\n/)
      .flatMap((raw, index) =>
        raw.trim() ? [{ file: source.name, lineNumber: index + 1, raw }] : [],
      )
  }
  if (records.length === 0) throw new LocalAnalysisError(`${source.name}: no log entries were found.`)
  return { records, schema: detectSchema(source.name, source.text), lineCount }
}

function timestampFrom(record: RawRecord): { value: string | null; ms: number | null } {
  const fieldTime = fieldValue(record.values, [
    'timestamp',
    'time',
    '@timestamp',
    'date',
    'datetime',
    'timecreated',
  ])
  let candidate = fieldTime
  if (!candidate) {
    candidate =
      record.raw.match(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/i)?.[0] ??
      null
  }
  if (!candidate) return { value: null, ms: null }
  let normalized = candidate.trim()
  if (/^\d{4}-\d{2}-\d{2} \d/.test(normalized)) normalized = normalized.replace(' ', 'T')
  const syslog = normalized.match(/^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})$/)
  if (syslog) {
    const month = monthNumbers[syslog[1].toLowerCase()]
    if (month) {
      const year = new Date().getUTCFullYear()
      normalized = `${year}-${month}-${syslog[2].padStart(2, '0')}T${syslog[3]}Z`
    }
  }
  const ms = Date.parse(normalized)
  return Number.isNaN(ms) ? { value: candidate, ms: null } : { value: normalized, ms }
}

function classify(message: string, eventCode: string | null): RuleMatch | null {
  const lower = `${eventCode ?? ''} ${message}`.toLowerCase()
  if (eventCode === '4625' || /\b(failed password|authentication failure|failed login|invalid credentials|logon failure)\b/.test(lower)) {
    return {
      ruleId: 'auth-failure',
      title: 'Repeated authentication failures',
      category: 'auth',
      severity: 'medium',
      outcome: 'failed',
      summary: 'An account could not authenticate successfully.',
      impact: 'Repeated failures can indicate a misconfigured client, account lockout risk, or attempted credential abuse.',
      remediation: 'Review approved authentication logs and verify the account and source before changing access controls.',
      isFinding: true,
    }
  }
  if (eventCode === '4624' || /\b(accepted password|successful logon|authentication success|login successful)\b/.test(lower)) {
    return {
      ruleId: 'auth-success',
      title: 'Successful authentication',
      category: 'auth',
      severity: 'low',
      outcome: 'succeeded',
      summary: 'A user authenticated successfully.',
      impact: 'Review as context when it follows repeated failures or an unexpected source.',
      remediation: 'Confirm the account, source, and timing are expected for this environment.',
      isFinding: false,
    }
  }
  if (eventCode === '4672' || /\b(privilege escalation|special privileges assigned|sudo:|administrator privileges)\b/.test(lower)) {
    return {
      ruleId: 'privilege-use',
      title: 'Elevated privileges used',
      category: 'auth',
      severity: 'high',
      outcome: 'succeeded',
      summary: 'The event records elevated or special privileges.',
      impact: 'Unexpected privileged activity may increase the scope of an account compromise.',
      remediation: 'Verify the user, change request, and privileged session through approved audit records.',
      isFinding: true,
    }
  }
  if (/\b(?:504|502|503)\b/.test(lower) && (/http|gateway|upstream|status/.test(lower) || /"\s*(?:504|502|503)\s/.test(message))) {
    return {
      ruleId: 'http-5xx',
      title: 'HTTP gateway or service errors',
      category: 'application',
      severity: 'high',
      outcome: 'failed',
      summary: 'The service returned an HTTP 5xx response.',
      impact: 'Requests may have failed or experienced elevated latency.',
      remediation: 'Check upstream health and recent service logs before applying a configuration change.',
      isFinding: true,
    }
  }
  if (/\b(out of memory|oom.?killer|killed process|memory cgroup out of memory|cannot allocate memory)\b/.test(lower)) {
    return {
      ruleId: 'resource-oom',
      title: 'Memory pressure or process termination',
      category: 'system',
      severity: 'critical',
      outcome: 'failed',
      summary: 'The operating system or runtime reported memory exhaustion.',
      impact: 'A process may have been terminated, interrupting requests or background work.',
      remediation: 'Inspect host memory and OOM-killer records around the event before changing limits.',
      isFinding: true,
    }
  }
  if (/\b(no space left on device|disk full|filesystem full|disk space exhausted)\b/.test(lower)) {
    return {
      ruleId: 'disk-capacity',
      title: 'Disk capacity exhausted',
      category: 'system',
      severity: 'critical',
      outcome: 'failed',
      summary: 'A write or filesystem operation may have failed because space ran out.',
      impact: 'Logs, databases, and services may be unable to persist new data.',
      remediation: 'Check filesystem usage and log rotation; remove only verified disposable data.',
      isFinding: true,
    }
  }
  if (/\b(database|postgres(?:ql)?|mysql|mongodb|redis)\b.{0,80}\b(connection refused|timed? ?out|unavailable|pool exhausted)\b/i.test(message)) {
    return {
      ruleId: 'database-failure',
      title: 'Database connection failures',
      category: 'application',
      severity: 'high',
      outcome: 'failed',
      summary: 'An application could not reach or obtain a database connection.',
      impact: 'Queries or requests depending on the database may fail.',
      remediation: 'Check database health, connection pool saturation, and network reachability.',
      isFinding: true,
    }
  }
  if (/\b(network is unreachable|host is unreachable|connection reset by peer|no route to host|dns lookup failed|connection timed? ?out)\b/.test(lower)) {
    return {
      ruleId: 'network-failure',
      title: 'Network or remote connection failures',
      category: 'network',
      severity: 'high',
      outcome: 'failed',
      summary: 'A connection or name-resolution operation did not complete.',
      impact: 'Dependent services may be unreachable or slower than expected.',
      remediation: 'Verify DNS and endpoint reachability, then compare the same interval with network-device logs.',
      isFinding: true,
    }
  }
  if (/\b(permission denied|access denied|operation not permitted|forbidden)\b/.test(lower)) {
    return {
      ruleId: 'permission-error',
      title: 'Permission denied',
      category: 'system',
      severity: 'medium',
      outcome: 'blocked',
      summary: 'An operation was blocked by an access-control check.',
      impact: 'The requested operation did not complete for this identity.',
      remediation: 'Verify the service identity and grant only the minimum permission required.',
      isFinding: true,
    }
  }
  if (/\b(?:cpu|processor)\b.{0,30}\b(?:9\d|100)\s*%/.test(lower) || /\b(out of memory|heap space|memory allocation failed)\b/.test(lower)) {
    return {
      ruleId: lower.includes('cpu') || lower.includes('processor') ? 'cpu-pressure' : 'memory-pressure',
      title: lower.includes('cpu') || lower.includes('processor') ? 'High CPU utilization' : 'Memory pressure',
      category: 'system',
      severity: 'medium',
      outcome: 'failed',
      summary: 'A resource-pressure signal was recorded.',
      impact: 'Sustained resource pressure may increase latency or cause work to fail.',
      remediation: 'Correlate the event with host metrics and workload before resizing or terminating processes.',
      isFinding: true,
    }
  }
  if (/\b(service failed to start|failed to start service|service unavailable|health check failed)\b/.test(lower)) {
    return {
      ruleId: 'service-failure',
      title: 'Service startup or health-check failure',
      category: 'application',
      severity: 'high',
      outcome: 'failed',
      summary: 'A service did not start or pass a health check.',
      impact: 'Requests routed to this component may fail.',
      remediation: 'Inspect startup logs and dependency health before restarting the service.',
      isFinding: true,
    }
  }
  if (/\b(error|critical|fatal|exception|panic|segmentation fault)\b/.test(lower)) {
    return {
      ruleId: 'generic-error',
      title: 'Application error event',
      category: 'application',
      severity: /\b(critical|fatal|panic|segmentation fault)\b/.test(lower) ? 'critical' : 'medium',
      outcome: 'failed',
      summary: 'An error or exception was recorded.',
      impact: 'The affected operation may have failed; surrounding events help determine scope.',
      remediation: 'Inspect the surrounding events and the component’s own diagnostics.',
      isFinding: true,
    }
  }
  return null
}

function eventSeverity(raw: string, rule: RuleMatch | null): Severity {
  if (rule) return rule.severity
  if (/\b(fatal|critical|panic)\b/i.test(raw)) return 'critical'
  if (/\b(error|err)\b/i.test(raw) || /\b5\d\d\b/.test(raw)) return 'high'
  if (/\b(warn|warning)\b/i.test(raw)) return 'medium'
  return 'info'
}

function signatureText(message: string): string {
  return message
    .replace(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g, '<TIME>')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '<IP>')
    .replace(/\b\d+\b/g, '<N>')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase()
}

function extractTimestamp(raw: string): string | null {
  const iso = raw.match(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/i)
  if (iso) return iso[0].replace(' ', 'T')
  const apache = raw.match(/\[(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})/)
  if (apache) {
    const month = monthNumbers[apache[2].toLowerCase()]
    return month ? `${apache[3]}-${month}-${apache[1]}T${apache[4]}Z` : null
  }
  return null
}

function buildEvent(record: RawRecord): LogEvent {
  const values = record.values
  const message =
    fieldValue(values, ['message', 'msg', 'description', 'event', 'log']) ??
    (values ? Object.values(values).join(' ') : record.raw)
  const eventCode = fieldValue(values, ['eventid', 'event id', 'event_code', 'code'])
  const match = classify(`${message} ${record.raw}`, eventCode)
  const { value: fieldTimestamp, ms: fieldMs } = timestampFrom(record)
  const timestamp = fieldTimestamp ?? extractTimestamp(record.raw)
  const timestampMs = fieldMs ?? (timestamp ? Date.parse(timestamp) : Number.NaN)
  const ip =
    fieldValue(values, ['ipaddress', 'sourceip', 'clientip', 'remoteaddress', 'srcip']) ??
    record.raw.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)?.[0] ??
    null
  const username =
    fieldValue(values, [
      'targetusername',
      'subjectusername',
      'username',
      'user',
      'accountname',
      'account',
    ]) ??
    record.raw.match(/\b(?:for (?:invalid user )?|user(?:name)?[=: ]+|account(?:name)?[=: ]+)([\w.@$-]+)/i)?.[1] ??
    null
  const syslog = record.raw.match(
    /^(?:\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+([\w.-]+)\s+([\w./-]+)(?:\[(\d+)\])?:/,
  )
  const hostname =
    fieldValue(values, ['hostname', 'host', 'computer', 'server', 'node']) ?? syslog?.[1] ?? null
  const service = fieldValue(values, ['service', 'application', 'app', 'logger', 'component']) ?? syslog?.[2] ?? null
  const endpoint =
    record.raw.match(/"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^ ?"]+)/i)?.[1] ??
    fieldValue(values, ['request', 'endpoint', 'url', 'path'])
  const port =
    fieldValue(values, ['port', 'destinationport', 'destport']) ??
    record.raw.match(/\bport[=: ]+(\d{1,5})\b/i)?.[1] ??
    null
  const stable = `${record.file}:${record.lineNumber}:${record.raw}`

  return {
    id: `evt-${hash(stable)}`,
    file: record.file,
    lineNumber: record.lineNumber,
    raw: record.raw,
    message,
    timestamp: timestamp ?? null,
    timestampMs: Number.isFinite(timestampMs) ? timestampMs : null,
    severity: eventSeverity(record.raw, match),
    category: match?.category ?? 'application',
    ruleId: match?.ruleId ?? 'normal',
    eventCode,
    hostname,
    service,
    sourceIp: ip,
    username,
    endpoint: endpoint ?? null,
    port,
    outcome: match?.outcome ?? 'unknown',
    bucketId: '',
  }
}

function hash(value: string): string {
  let result = 2166136261
  for (let index = 0; index < value.length; index += 1) {
    result ^= value.charCodeAt(index)
    result = Math.imul(result, 16777619)
  }
  return (result >>> 0).toString(16).padStart(8, '0')
}

function eventGroupKey(event: LogEvent): string {
  if (event.category === 'auth') return event.sourceIp ?? event.username ?? event.hostname ?? event.file
  if (event.ruleId === 'http-5xx') return `${event.hostname ?? event.file}:${event.endpoint ?? 'gateway'}`
  return event.hostname ?? event.service ?? signatureText(event.message)
}

function formatDuration(milliseconds: number): string {
  if (milliseconds <= 0) return '<1s'
  const seconds = Math.round(milliseconds / 1000)
  if (seconds < 60) return `${seconds}s`
  const minutes = Math.floor(seconds / 60)
  const remainder = seconds % 60
  return remainder ? `${minutes}m ${remainder}s` : `${minutes}m`
}

function createFindings(events: LogEvent[]): RcaFinding[] {
  const matched = events.filter((event) => event.ruleId !== 'normal' && event.ruleId !== 'auth-success')
  const groups = new Map<string, { rule: RuleMatch; events: LogEvent[] }>()
  for (const event of matched) {
    const rule = classify(`${event.message} ${event.raw}`, event.eventCode)
    if (!rule) continue
    const key = `${rule.ruleId}|${eventGroupKey(event)}|${signatureText(event.message)}`
    const group = groups.get(key)
    if (group) group.events.push(event)
    else groups.set(key, { rule, events: [event] })
  }

  return [...groups.entries()].map(([signature, group]) => {
    const grouped = group.events
    const dated = grouped.filter((event) => event.timestampMs !== null)
    const ordered = [...grouped].sort((a, b) => a.lineNumber - b.lineNumber)
    const byTime = [...dated].sort((a, b) => (a.timestampMs ?? 0) - (b.timestampMs ?? 0))
    const first = byTime[0] ?? ordered[0]
    const last = byTime[byTime.length - 1] ?? ordered[ordered.length - 1]
    const minuteCounts = new Map<number, number>()
    for (const event of grouped) {
      if (event.timestampMs === null) continue
      const minute = Math.floor(event.timestampMs / 60_000)
      minuteCounts.set(minute, (minuteCounts.get(minute) ?? 0) + 1)
    }
    const peakMinute = [...minuteCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0]
    const peakEvent =
      (peakMinute === undefined
        ? null
        : byTime.find((event) => Math.floor((event.timestampMs ?? 0) / 60_000) === peakMinute)) ?? first
    const severity: FindingSeverity =
      group.rule.ruleId === 'auth-failure' && grouped.length >= 5
        ? 'high'
        : group.rule.severity
    const evidenceEvents = [...new Map([first, peakEvent, last].map((event) => [event.id, event])).values()]
    const actor = grouped.find((event) => event.sourceIp || event.username)
    const whoConfidence: RcaFinding['whoConfidence'] = actor
      ? 'Direct Match'
      : 'N/A — System Event'
    const outcome: RcaFinding['outcome'] =
      grouped.some((event) => event.outcome === 'succeeded') &&
      grouped.some((event) => event.outcome === 'failed')
        ? 'Chain Alert'
        : grouped.some((event) => event.outcome === 'blocked')
          ? 'Blocked'
          : grouped.some((event) => event.outcome === 'failed')
            ? 'Failed'
            : grouped.some((event) => event.outcome === 'succeeded')
              ? 'Succeeded'
              : 'Unknown'
    const durationMs =
      first.timestampMs !== null && last.timestampMs !== null
        ? last.timestampMs - first.timestampMs
        : 0
    const eventIds = new Set(grouped.map((event) => event.id))
    return {
      id: `rca-${hash(signature)}`,
      signature,
      ruleId: group.rule.ruleId,
      category: group.rule.category,
      severity,
      title: group.rule.title,
      summary: group.rule.summary,
      count: grouped.length,
      firstSeen: first.timestamp,
      peak: peakEvent.timestamp,
      lastSeen: last.timestamp,
      duration: formatDuration(durationMs),
      hostname: grouped.find((event) => event.hostname)?.hostname ?? null,
      service: grouped.find((event) => event.service)?.service ?? null,
      endpoint: grouped.find((event) => event.endpoint)?.endpoint ?? null,
      port: grouped.find((event) => event.port)?.port ?? null,
      who: actor?.sourceIp ?? actor?.username ?? null,
      whoConfidence,
      outcome,
      impact: group.rule.impact,
      evidence: evidenceEvents.map((event) => ({
        eventId: event.id,
        file: event.file,
        lineNumber: event.lineNumber,
        raw: event.raw,
      })),
      eventIds: [...eventIds],
      bucketIds: [...new Set(grouped.map((event) => event.bucketId))],
      remediation: group.rule.remediation,
    }
  }).sort((a, b) => severityWeight[b.severity] - severityWeight[a.severity] || b.count - a.count)
}

function sameActor(left: LogEvent, right: LogEvent): boolean {
  return Boolean(
    (left.sourceIp && right.sourceIp && left.sourceIp === right.sourceIp) ||
      (left.username && right.username && left.username === right.username),
  )
}

function withinTimeWindow(earlier: LogEvent, later: LogEvent, windowMs: number): boolean {
  if (earlier.timestampMs === null || later.timestampMs === null) return false
  const difference = later.timestampMs - earlier.timestampMs
  return difference >= 0 && difference <= windowMs
}

function densestWindow(events: LogEvent[], windowMs: number): LogEvent[] {
  const ordered = events
    .filter((event) => event.timestampMs !== null)
    .sort((left, right) => (left.timestampMs ?? 0) - (right.timestampMs ?? 0))
  let best: LogEvent[] = []
  let end = 0
  for (let start = 0; start < ordered.length; start += 1) {
    end = Math.max(end, start)
    while (
      end + 1 < ordered.length &&
      withinTimeWindow(ordered[start], ordered[end + 1], windowMs)
    ) {
      end += 1
    }
    if (end - start + 1 > best.length) best = ordered.slice(start, end + 1)
  }
  return best
}

function createChains(events: LogEvent[]): ChainAlert[] {
  const chains: ChainAlert[] = []
  const failed = events.filter((event) => event.ruleId === 'auth-failure')
  const succeeded = events.filter((event) => event.ruleId === 'auth-success')
  const privilege = events.filter((event) => event.ruleId === 'privilege-use')
  const correlationWindowMs = 15 * 60_000
  const failuresByActor = new Map<string, LogEvent[]>()

  for (const event of failed) {
    const actorKey = event.sourceIp
      ? `ip:${event.sourceIp}`
      : event.username
        ? `user:${event.username}`
        : null
    if (!actorKey) continue
    failuresByActor.set(actorKey, [...(failuresByActor.get(actorKey) ?? []), event])
  }

  for (const [actorKey, failures] of failuresByActor) {
    const failureBurst = densestWindow(failures, correlationWindowMs)
    if (failureBurst.length < 5) continue

    const successAfterBurst = succeeded
      .filter((success) => {
        const precedingFailures = failures.filter(
          (failure) =>
            sameActor(failure, success) &&
            withinTimeWindow(failure, success, correlationWindowMs),
        )
        return densestWindow(precedingFailures, correlationWindowMs).length >= 5
      })
      .sort((left, right) => (left.timestampMs ?? 0) - (right.timestampMs ?? 0))[0]

    const relatedFailures = successAfterBurst
      ? failures.filter((failure) => withinTimeWindow(failure, successAfterBurst, correlationWindowMs))
      : failureBurst
    const successStep = Boolean(successAfterBurst)
    const steps: ChainAlert['steps'] = [
      {
        label: `${relatedFailures.length}× AUTH_FAILURE`,
        eventIds: relatedFailures.map((event) => event.id),
      },
    ]
    if (successAfterBurst) {
      steps.push({ label: '1× AUTH_SUCCESS', eventIds: [successAfterBurst.id] })
    }
    chains.push({
      id: `chain-auth-${hash(actorKey)}`,
      title: successStep
        ? 'Repeated failures followed by a successful login'
        : 'Repeated authentication failures',
      badge: successStep ? 'CHAIN ALERT: Failed → Succeeded' : 'CHAIN ALERT: AUTH_FAILURE BURST',
      severity: successStep ? 'critical' : 'high',
      description: successStep
        ? 'Several failed attempts from the same actor were followed by a successful authentication.'
        : 'A single actor generated a concentrated burst of failed authentication attempts.',
      steps,
      windowLabel: '15m correlation window',
      eventIds: steps.flatMap((step) => step.eventIds),
    })
  }

  for (const success of succeeded) {
    const elevated = privilege.find(
      (event) =>
        Boolean(success.username && event.username === success.username) &&
        (!success.hostname || !event.hostname || event.hostname === success.hostname) &&
        withinTimeWindow(success, event, correlationWindowMs),
    )
    if (!elevated) continue
    const relatedFailures = failed.filter(
      (event) =>
        sameActor(event, success) && withinTimeWindow(event, success, correlationWindowMs),
    )
    if (relatedFailures.length === 0) continue
    const steps: ChainAlert['steps'] = [
      {
        label: `${relatedFailures.length}× AUTH_FAILURE`,
        eventIds: relatedFailures.map((event) => event.id),
      },
      { label: '1× AUTH_SUCCESS', eventIds: [success.id] },
      { label: '1× PRIVILEGE_USE', eventIds: [elevated.id] },
    ]
    chains.push({
      id: `chain-priv-${hash(`${success.id}:${elevated.id}`)}`,
      title: 'Failed login → success → elevated privileges',
      badge: 'CHAIN ALERT: 4625 → 4624 → 4672',
      severity: 'critical',
      description: 'A failed authentication, a later successful logon, and elevated privileges appear in the same actor and host sequence.',
      steps,
      windowLabel: '15m correlation window',
      eventIds: steps.flatMap((step) => step.eventIds),
    })
  }

  const gatewayEvents = events.filter((event) => event.ruleId === 'http-5xx')
  const oomEvents = events.filter((event) => event.ruleId === 'resource-oom')
  const nearbyOom = oomEvents.flatMap((oom) => {
    if (!oom.hostname) return []
    const nearbyGateway = gatewayEvents.filter(
      (event) =>
        event.hostname === oom.hostname &&
        withinTimeWindow(oom, event, correlationWindowMs),
    )
    if (nearbyGateway.length === 0) return []
    const steps: ChainAlert['steps'] = [
      { label: '1× OOM_TERMINATION', eventIds: [oom.id] },
      {
        label: `${nearbyGateway.length}× HTTP_5XX`,
        eventIds: nearbyGateway.map((event) => event.id),
      },
    ]
    return [{
      id: `chain-resource-${hash(`${oom.id}:${nearbyGateway.map((event) => event.id).join(':')}`)}`,
      title: 'Gateway timeout burst with an OOM termination',
      badge: 'CHAIN ALERT: OOM → 5XX',
      severity: 'critical' as const,
      description: 'Gateway errors followed a memory-exhaustion event on the same host. Their timing is a lead to investigate, not proof of cause.',
      steps,
      windowLabel: '15m correlation window',
      eventIds: steps.flatMap((step) => step.eventIds),
    }]
  })
  chains.push(...nearbyOom)
  return [...new Map(chains.map((chain) => [chain.id, chain])).values()]
    .sort((a, b) => severityWeight[b.severity] - severityWeight[a.severity])
}

function createBuckets(events: LogEvent[]): TimeBucket[] {
  const dated = events.filter((event) => event.timestampMs !== null)
  let minTime = dated.length ? Math.min(...dated.map((event) => event.timestampMs ?? 0)) : 0
  let maxTime = dated.length ? Math.max(...dated.map((event) => event.timestampMs ?? 0)) : events.length
  if (minTime === maxTime) maxTime = minTime + 1
  const bucketCount = Math.min(16, Math.max(6, Math.ceil(Math.sqrt(events.length || 1))))
  const span = maxTime - minTime
  const bucketSpan = span / bucketCount || 1
  const buckets = Array.from({ length: bucketCount }, (_, index): TimeBucket => {
    const startMs = minTime + index * bucketSpan
    const endMs = index === bucketCount - 1 ? maxTime + 1 : startMs + bucketSpan
    const startDate = new Date(startMs)
    return {
      id: `bucket-${index}`,
      label: dated.length
        ? startDate.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        : `Line ${Math.round((events.length * index) / bucketCount) + 1}`,
      startMs,
      endMs,
      eventCount: 0,
      severityCounts: { critical: 0, high: 0, medium: 0, low: 0 },
    }
  })
  for (const [index, event] of events.entries()) {
    const value = event.timestampMs ?? index
    const bucketIndex = Math.min(bucketCount - 1, Math.max(0, Math.floor((value - minTime) / bucketSpan)))
    const bucket = buckets[bucketIndex]
    event.bucketId = bucket.id
    bucket.eventCount += 1
    if (event.severity !== 'info') bucket.severityCounts[event.severity] += 1
  }
  return buckets
}

function schemaFor(sources: TextSource[]): string {
  return [...new Set(sources.map((source) => detectSchema(source.name, source.text)))].join(' + ')
}

function peakLabel(buckets: TimeBucket[]): string {
  const peak = [...buckets].sort(
    (a, b) =>
      b.severityCounts.critical * 4 +
      b.severityCounts.high * 3 +
      b.severityCounts.medium * 2 -
      (a.severityCounts.critical * 4 + a.severityCounts.high * 3 + a.severityCounts.medium * 2),
  )[0]
  return peak?.eventCount ? peak.label : 'No incident spike detected'
}

function createAnalysis(
  sources: TextSource[],
  records: RawRecord[],
  metadata: FileMetadata[],
  events: LogEvent[],
  startedAt: number,
): AnalysisResult {
  const buckets = createBuckets(events)
  const findings = createFindings(events)
  const chains = createChains(events)
  const lines = metadata.reduce((sum, file) => sum + file.lineCount, 0)
  const errorCount = events.filter((event) => event.severity === 'critical' || event.severity === 'high').length
  const riskPoints = findings.reduce((sum, finding) => sum + severityWeight[finding.severity] * Math.min(finding.count, 10), 0)
  const healthScore = Math.max(0, Math.min(100, 100 - riskPoints * 2))
  const healthLabel = healthScore >= 90 ? 'HEALTHY' : healthScore >= 70 ? 'ELEVATED' : healthScore >= 40 ? 'DEGRADED' : 'CRITICAL'
  const parseTimeMs = Math.max(0, performance.now() - startedAt)
  return {
    id: `inv-${hash(`${startedAt}:${sources.map((source) => source.name).join('|')}:${records.length}`)}`,
    files: metadata,
    totalLines: lines,
    totalEvents: events.length,
    parseTimeMs,
    detectedSchema: schemaFor(sources),
    healthScore,
    healthLabel,
    errorCount,
    errorRate: events.length ? (errorCount / events.length) * 100 : 0,
    noiseReduction: lines ? Math.max(0, ((lines - findings.length) / lines) * 100) : 0,
    peakWindow: peakLabel(buckets),
    findings,
    chains,
    events,
    buckets,
    analyzedAt: new Date().toISOString(),
  }
}

export async function analyzeTextInputs(
  sources: TextSource[],
  onProgress: (progress: ParseProgress) => void = () => undefined,
): Promise<AnalysisResult> {
  if (sources.length === 0) throw new LocalAnalysisError('Add a log file or paste log text to begin.')
  const startedAt = performance.now()
  const parsedFiles: Array<{ source: TextSource; records: RawRecord[]; schema: string; lineCount: number }> = []
  let totalLines = 0
  for (const source of sources) {
    const parsed = parseRecords(source)
    parsedFiles.push({ source, ...parsed })
    totalLines += parsed.lineCount
  }

  const events: LogEvent[] = []
  const metadata: FileMetadata[] = []
  let linesParsed = 0
  onProgress({
    stage: 'parsing',
    linesParsed,
    totalLines,
    detectedFormat: parsedFiles.map((file) => file.schema).join(' + '),
    elapsedMs: performance.now() - startedAt,
  })
  for (const file of parsedFiles) {
    metadata.push({
      name: file.source.name,
      detectedSchema: file.schema,
      lineCount: file.lineCount,
      sizeBytes: file.source.sizeBytes,
    })
    for (let offset = 0; offset < file.records.length; offset += 1200) {
      const chunk = file.records.slice(offset, offset + 1200)
      for (const record of chunk) events.push(buildEvent(record))
      linesParsed += chunk.length
      onProgress({
        stage: 'parsing',
        linesParsed: Math.min(totalLines, linesParsed),
        totalLines,
        detectedFormat: parsedFiles.map((item) => item.schema).join(' + '),
        elapsedMs: performance.now() - startedAt,
      })
      await yieldToBrowser()
    }
  }
  onProgress({
    stage: 'correlating',
    linesParsed: totalLines,
    totalLines,
    detectedFormat: parsedFiles.map((file) => file.schema).join(' + '),
    elapsedMs: performance.now() - startedAt,
  })
  const result = createAnalysis(sources, parsedFiles.flatMap((file) => file.records), metadata, events, startedAt)
  onProgress({
    stage: 'complete',
    linesParsed: totalLines,
    totalLines,
    detectedFormat: result.detectedSchema,
    elapsedMs: result.parseTimeMs,
  })
  return result
}

export async function analyzeFilesLocally(
  files: File[],
  onProgress: (progress: ParseProgress) => void = () => undefined,
): Promise<AnalysisResult> {
  if (files.length === 0) throw new LocalAnalysisError('Choose at least one supported log file.')
  const startedAt = performance.now()
  if (files.reduce((size, file) => size + file.size, 0) > MAX_EXPANDED_BYTES) {
    throw new LocalAnalysisError('Selected files exceed the 100 MiB combined input limit.')
  }
  const sources: TextSource[] = []
  onProgress({
    stage: 'reading',
    linesParsed: 0,
    totalLines: 0,
    detectedFormat: 'Inspecting local files',
    elapsedMs: 0,
  })
  for (const file of files) {
    const loaded = await loadFile(file)
    sources.push(...loaded)
    onProgress({
      stage: 'reading',
      linesParsed: 0,
      totalLines: 0,
      detectedFormat: sources.map((source) => detectSchema(source.name, source.text)).join(' + '),
      elapsedMs: performance.now() - startedAt,
    })
  }
  const analysis = await analyzeTextInputs(sources, (progress) =>
    onProgress({ ...progress, elapsedMs: performance.now() - startedAt }),
  )
  analysis.parseTimeMs = performance.now() - startedAt
  return analysis
}

export function createTextSource(name: string, text: string): TextSource {
  return { name, text, sizeBytes: new TextEncoder().encode(text).byteLength }
}

export function maskSecrets(text: string, ipLabels: Map<string, string>): string {
  const withIps = text.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, (ip) => {
    if (!ipLabels.has(ip)) ipLabels.set(ip, `<MASKED_IP_${ipLabels.size + 1}>`)
    return ipLabels.get(ip) ?? ip
  })
  return withIps
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, '<MASKED_EMAIL>')
    .replace(
      /\b(password|passwd|token|secret|api[_-]?key|authorization)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,;]+)/gi,
      '$1$2<MASKED>',
    )
}

export function formatTimestamp(value: string | null, utc: boolean): string {
  if (!value) return 'Timestamp unavailable'
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return value
  return new Intl.DateTimeFormat(undefined, {
    timeZone: utc ? 'UTC' : undefined,
    dateStyle: 'medium',
    timeStyle: 'medium',
    hour12: false,
  }).format(parsed)
}
