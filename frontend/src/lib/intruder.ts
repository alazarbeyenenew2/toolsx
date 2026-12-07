// Client-side Intruder helpers: marker handling, defaults and labels.
import type { AttackType, IntruderConfig, PayloadKind, PayloadSet, RuleKind } from './intruderTypes'

export const MARKER = '§'

export function countMarkers(raw: string): number {
  const n = (raw.match(/§/g) ?? []).length
  return Math.floor(n / 2)
}

export function markersBalanced(raw: string): boolean {
  return (raw.match(/§/g) ?? []).length % 2 === 0
}

/** Wrap [start,end) of raw in markers; if empty, insert an empty pair. */
export function wrapMarker(raw: string, start: number, end: number): { text: string; caret: number } {
  const before = raw.slice(0, start)
  const mid = raw.slice(start, end)
  const after = raw.slice(end)
  const text = `${before}${MARKER}${mid}${MARKER}${after}`
  return { text, caret: before.length + 1 + mid.length + 1 }
}

export function clearMarkers(raw: string): string {
  return raw.split(MARKER).join('')
}

/**
 * Auto-mark likely injection points: query-string values, form-body values
 * and JSON string/number values. Existing markers are cleared first.
 */
export function autoMark(raw: string): string {
  let s = clearMarkers(raw)
  const lines = s.split('\n')
  const headerEnd = lines.findIndex((l) => l.trim() === '')
  const mark = (v: string) => (v ? `${MARKER}${v}${MARKER}` : v)

  const markQuery = (line: string) =>
    line.replace(/([?&][^=&\s]+=)([^&\s]*)/g, (_, k, v) => k + mark(v))

  const out = lines.map((line, i) => {
    if (i === 0) return markQuery(line) // request line
    if (headerEnd >= 0 && i > headerEnd) {
      // Body: JSON values or form-encoded.
      if (/^[[{]/.test(line.trim())) {
        return line
          .replace(/("(?:[^"\\]|\\.)*"\s*:\s*)"((?:[^"\\]|\\.)*)"/g, (_, k, v) => `${k}"${MARKER}${v}${MARKER}"`)
          .replace(/("(?:[^"\\]|\\.)*"\s*:\s*)(-?\d+(?:\.\d+)?)/g, (_, k, v) => `${k}${MARKER}${v}${MARKER}`)
      }
      return line.replace(/([^=&\s]+=)([^&\s]*)/g, (_, k, v) => k + mark(v))
    }
    return line
  })
  s = out.join('\n')
  return markersBalanced(s) ? s : clearMarkers(s)
}

export const ATTACK_LABELS: Record<AttackType, { label: string; hint: string }> = {
  sniper: { label: 'Sniper', hint: 'One payload set, tried in each position in turn (others keep their value).' },
  battering_ram: { label: 'Battering ram', hint: 'One payload set placed into every position at once.' },
  pitchfork: { label: 'Pitchfork', hint: 'One set per position, advanced in lockstep (stops at the shortest).' },
  cluster_bomb: { label: 'Cluster bomb', hint: 'One set per position; every combination is tried.' },
}

export const PAYLOAD_LABELS: Record<PayloadKind, string> = {
  list: 'Simple list',
  wordlist: 'Saved wordlist',
  numbers: 'Numbers',
  charset: 'Brute forcer',
  null: 'Null payloads',
  file: 'Runtime file',
}

export const RULE_LABELS: Record<RuleKind, string> = {
  prefix: 'Add prefix',
  suffix: 'Add suffix',
  replace: 'Match/replace (regex)',
  case: 'Change case',
  encode: 'Encode',
  decode: 'Decode',
  hash: 'Hash',
  url_encode_chars: 'URL-encode characters',
}

export function defaultConfig(): IntruderConfig {
  return {
    attack: 'sniper',
    sets: [{ kind: 'list', items: [] }],
    match: [],
    extract: [],
    concurrency: 20,
    requests_per_sec: 0,
    delay_ms: 0,
    jitter_ms: 0,
    timeout_sec: 30,
    retries: 0,
    follow_redirects: false,
    body_mode: 'interesting',
    max_body_bytes: 64 * 1024,
    anomaly: true,
  }
}

export function newPayloadSet(kind: PayloadKind): PayloadSet {
  switch (kind) {
    case 'numbers': return { kind, from: '1', to: '100', step: '1', rules: [] }
    case 'charset': return { kind, charset: 'abcdefghijklmnopqrstuvwxyz0123456789', min_len: 1, max_len: 3, rules: [] }
    case 'null': return { kind, count: 10, rules: [] }
    case 'wordlist': return { kind, rules: [] }
    default: return { kind, items: [], rules: [] }
  }
}

/** How many payloads a set yields, for the live request-count estimate.
 *  Returns null when it can't be known client-side (wordlist). */
export function setSize(ps: PayloadSet): number | null {
  switch (ps.kind) {
    case 'list':
    case 'file':
      return ps.items?.length ?? 0
    case 'null':
      return Math.max(0, ps.count ?? 0)
    case 'numbers': {
      const radix = ps.hex ? 16 : 10
      const from = parseInt(ps.from ?? '0', radix)
      const to = parseInt(ps.to ?? '0', radix)
      const step = parseInt(ps.step ?? '1', radix) || 1
      if (Number.isNaN(from) || Number.isNaN(to)) return null
      return Math.floor(Math.abs(to - from) / Math.abs(step)) + 1
    }
    case 'charset': {
      const base = [...new Set([...(ps.charset ?? '')])].length
      const min = ps.min_len ?? 1
      const max = ps.max_len ?? 1
      if (base === 0) return 0
      let total = 0
      for (let n = min; n <= max; n++) total += Math.pow(base, n)
      return total
    }
    default:
      return null
  }
}

/** Estimated total requests for an attack, or null if unknown. */
export function estimateTotal(attack: AttackType, positions: number, sets: PayloadSet[]): number | null {
  if (positions === 0 || sets.length === 0) return 0
  const size = (i: number) => setSize(sets[i] ?? sets[0])
  switch (attack) {
    case 'sniper': {
      const s = size(0)
      return s === null ? null : positions * s
    }
    case 'battering_ram':
      return size(0)
    case 'pitchfork': {
      let min: number | null = null
      for (let i = 0; i < positions; i++) {
        const s = size(i)
        if (s === null) return null
        min = min === null ? s : Math.min(min, s)
      }
      return min
    }
    case 'cluster_bomb': {
      let total = 1
      for (let i = 0; i < positions; i++) {
        const s = size(i)
        if (s === null) return null
        total *= s
      }
      return total
    }
  }
}
