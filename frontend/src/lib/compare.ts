import type { HistoryDetail, Observation, RepeaterRun } from './types'

/** What part of two runs is compared. */
export type ComparePart = 'response' | 'body' | 'headers' | 'request'

export interface CompareOptions {
  part: ComparePart
  /** Drop headers that change on every response (Date, request IDs, …). */
  ignoreVolatile: boolean
  /** Pretty-print JSON bodies so diffs are line-based, not one long line. */
  prettyJson: boolean
}

/** Headers whose values differ between otherwise identical responses. */
export const VOLATILE_HEADERS = new Set([
  'date', 'age', 'expires', 'last-modified', 'etag', 'set-cookie', 'server-timing', 'x-request-id', 'x-correlation-id',
  'x-amzn-requestid', 'x-amz-request-id', 'x-amz-id-2', 'x-amz-cf-id', 'cf-ray', 'x-runtime', 'x-response-time',
  'request-id', 'x-trace-id', 'traceparent', 'x-cache', 'via', 'report-to', 'nel',
])

function contentType(run: RepeaterRun): string {
  return Object.entries(run.response_headers ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1]?.[0] ?? ''
}

function bodyText(run: RepeaterRun, pretty: boolean): string {
  const b = run.response_body
  if (!b) return ''
  if (b.encoding !== 'text') return `[binary body, base64]\n${b.data}`
  if (pretty && (contentType(run).includes('json') || /^\s*[[{]/.test(b.data))) {
    try {
      return JSON.stringify(JSON.parse(b.data), null, 2)
    } catch { /* not JSON after all */ }
  }
  return b.data
}

function headerLines(run: RepeaterRun, ignoreVolatile: boolean): string[] {
  return Object.entries(run.response_headers ?? {})
    .filter(([k]) => !ignoreVolatile || !VOLATILE_HEADERS.has(k.toLowerCase()))
    .sort(([a], [b]) => a.toLowerCase().localeCompare(b.toLowerCase()))
    .flatMap(([k, vs]) => vs.map((v) => `${k}: ${v}`))
}

/** Text of one side of the comparison. */
export function compareText(run: RepeaterRun, o: CompareOptions): string {
  switch (o.part) {
    case 'request':
      return run.raw_request.replace(/\r\n/g, '\n')
    case 'headers':
      return headerLines(run, o.ignoreVolatile).join('\n')
    case 'body':
      return bodyText(run, o.prettyJson)
    default: {
      const status = run.status ? `HTTP ${run.status}` : `No response: ${run.error}`
      return [status, ...headerLines(run, o.ignoreVolatile), '', bodyText(run, o.prettyJson)].join('\n')
    }
  }
}

export interface DiffStats {
  added: number
  removed: number
  unchanged: number
  identical: boolean
  /** True when the inputs were too large for an exact line diff. */
  approximate: boolean
}

const MAX_EXACT = 20000

/**
 * Line diff statistics using Myers' O(ND) algorithm. Inputs that are too
 * large fall back to a multiset comparison (counts are then approximate).
 */
export function lineDiffStats(aText: string, bText: string): DiffStats {
  if (aText === bText) {
    const n = aText === '' ? 0 : aText.split('\n').length
    return { added: 0, removed: 0, unchanged: n, identical: true, approximate: false }
  }
  const a = aText.split('\n')
  const b = bText.split('\n')
  // Trim common prefix/suffix (cheap and usually most of the input).
  let start = 0
  while (start < a.length && start < b.length && a[start] === b[start]) start++
  let endA = a.length - 1
  let endB = b.length - 1
  while (endA >= start && endB >= start && a[endA] === b[endB]) { endA--; endB-- }
  const common = start + (a.length - 1 - endA)
  const A = a.slice(start, endA + 1)
  const B = b.slice(start, endB + 1)

  if (A.length + B.length > MAX_EXACT) {
    const counts = new Map<string, number>()
    for (const l of A) counts.set(l, (counts.get(l) ?? 0) + 1)
    let shared = 0
    for (const l of B) {
      const c = counts.get(l) ?? 0
      if (c > 0) { shared++; counts.set(l, c - 1) }
    }
    return { added: B.length - shared, removed: A.length - shared, unchanged: common + shared, identical: false, approximate: true }
  }

  // Myers: find the length of the shortest edit script D; LCS = (N+M-D)/2.
  const N = A.length
  const M = B.length
  const max = N + M
  const v = new Int32Array(2 * max + 2)
  let d = 0
  outer: for (; d <= max; d++) {
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[max + k - 1] < v[max + k + 1]) ? v[max + k + 1] : v[max + k - 1] + 1
      let y = x - k
      while (x < N && y < M && A[x] === B[y]) { x++; y++ }
      v[max + k] = x
      if (x >= N && y >= M) break outer
    }
  }
  const lcs = (N + M - d) / 2
  return { added: M - lcs, removed: N - lcs, unchanged: common + lcs, identical: false, approximate: false }
}

export function languageForPart(part: ComparePart, ct: string): string {
  if (part === 'body') {
    if (ct.includes('json')) return 'json'
    if (ct.includes('html')) return 'html'
    if (ct.includes('xml')) return 'xml'
    if (ct.includes('javascript')) return 'javascript'
  }
  return 'plaintext'
}

export { contentType as runContentType }

function headerMap(h: Record<string, string> | null | undefined): Record<string, string[]> {
  return Object.fromEntries(Object.entries(h ?? {}).map(([k, v]) => [k, [v]]))
}

function headerText(h: Record<string, string[]> | null | undefined): string {
  return Object.entries(h ?? {}).sort(([a], [b]) => a.localeCompare(b)).flatMap(([k, vs]) => vs.map((v) => `${k}: ${v}`)).join('\n')
}

const blankRun: RepeaterRun = {
  id: '', tab_id: '', raw_request: '', final_url: '', redirects: 0, status: null, response_headers: {},
  response_size: 0, duration_ms: 0, error: '', endpoint_id: null, created_at: '',
}

/** An HTTP History exchange as a comparable run. */
export function historyToRun(e: HistoryDetail): RepeaterRun {
  const body = e.request_body?.encoding === 'text' ? e.request_body.data : e.request_body?.data ? '[binary body]' : ''
  return {
    ...blankRun,
    id: e.id,
    raw_request: e.raw_request ?? `${e.method} ${e.url} HTTP/1.1\n${headerText(e.request_headers)}\n\n${body}`,
    final_url: e.url,
    status: e.status,
    response_headers: e.response_headers ?? {},
    response_body: e.response_body,
    response_size: e.response_size,
    duration_ms: e.duration_ms,
    error: e.error,
    endpoint_id: e.endpoint_id,
    created_at: e.created_at,
  }
}

/** A spider observation of an endpoint as a comparable run. */
export function observationToRun(o: Observation, endpointId: string | null = null): RepeaterRun {
  let target = o.url
  let host = ''
  try { const u = new URL(o.url); target = u.pathname + u.search; host = u.host } catch { /* keep */ }
  const reqHeaders = Object.entries(o.request_headers ?? {}).map(([k, v]) => `${k}: ${v}`)
  return {
    ...blankRun,
    id: o.id,
    raw_request: [`${o.method} ${target} HTTP/1.1`, ...(host ? [`Host: ${host}`] : []), ...reqHeaders].join('\n'),
    final_url: o.redirect_url || o.url,
    status: o.status,
    response_headers: headerMap(o.response_headers),
    response_body: o.response_body ? { encoding: 'text', data: o.response_body, truncated: o.body_truncated } : undefined,
    response_size: o.response_size,
    duration_ms: o.duration_ms,
    error: o.error,
    endpoint_id: endpointId,
    created_at: o.observed_at,
  }
}

/** A bare request (no response yet), e.g. editor text. */
export function requestToRun(raw: string): RepeaterRun {
  const line = raw.split('\n', 1)[0] ?? ''
  return { ...blankRun, raw_request: raw, final_url: line.split(' ')[1] ?? '', error: 'request only (not sent)', created_at: new Date().toISOString() }
}
