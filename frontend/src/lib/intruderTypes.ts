// Intruder: automated request-fuzzing attacks. Mirrors internal/intruder.
import type { UUID } from './types'

export type AttackType = 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'
export type AttackStatus = 'draft' | 'running' | 'paused' | 'finished' | 'stopped' | 'interrupted' | 'failed'
export type PayloadKind = 'list' | 'wordlist' | 'numbers' | 'charset' | 'null' | 'file'
export type BodyMode = 'all' | 'none' | 'interesting'
export type GrepTarget = 'body' | 'headers' | 'both'

export type RuleKind =
  | 'prefix' | 'suffix' | 'replace' | 'case' | 'encode' | 'decode' | 'hash' | 'url_encode_chars'

export interface Rule {
  kind: RuleKind
  value?: string
  pattern?: string
  with?: string
}

export interface PayloadSet {
  kind: PayloadKind
  rules?: Rule[]
  items?: string[]
  wordlist_id?: UUID
  from?: string
  to?: string
  step?: string
  hex?: boolean
  padding?: number
  charset?: string
  min_len?: number
  max_len?: number
  count?: number
}

export interface MatchRule {
  name: string
  value: string
  regex: boolean
  case_sensitive: boolean
  target: GrepTarget
  negative: boolean
}

export interface ExtractRule {
  name: string
  regex?: string
  start?: string
  end?: string
}

export interface IntruderConfig {
  attack: AttackType
  sets: PayloadSet[]
  match?: MatchRule[]
  extract?: ExtractRule[]
  concurrency: number
  requests_per_sec: number
  delay_ms: number
  jitter_ms: number
  timeout_sec: number
  retries: number
  follow_redirects: boolean
  body_mode: BodyMode
  max_body_bytes: number
  anomaly: boolean
}

export interface IntruderAttack {
  id: UUID
  project_id: UUID
  name: string
  status: AttackStatus
  raw_template: string
  config: IntruderConfig
  match_names: string[]
  extract_names: string[]
  origin: string
  positions: number
  total: number
  sent: number
  errors: number
  error: string
  result_count: number
  position: number
  started_at: string | null
  finished_at: string | null
  created_at: string
  updated_at: string
}

export interface IntruderCreate {
  name?: string
  raw?: string
  from_history?: string
  from_endpoint?: string
  from_intercept?: string
  from_repeater_run?: string
}

export interface IntruderResultRow {
  idx: number
  payloads: string[]
  status: number | null
  length: number
  words: number
  lines: number
  duration_ms: number
  error: string
  matches: boolean[]
  extracts: string[]
  anomaly: number
  redirects: number
}

export interface IntruderResult extends IntruderResultRow {
  final_url: string
  raw_request: string
  response_headers: Record<string, string[]>
  response_body?: { encoding: 'text' | 'base64'; data: string; truncated: boolean }
}

export interface IntruderPreview {
  positions: number
  total: number
  sample: string[][]
}

export interface IntruderResultFilter {
  status?: string
  min_length?: number
  max_length?: number
  matched?: boolean
  anomaly?: boolean
  search?: string
  sort?: string
  order?: 'asc' | 'desc'
  page?: number
  limit?: number
}
