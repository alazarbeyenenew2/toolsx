// API contract types. Keep in sync with the Go structs in internal/*.

export type UUID = string

export interface ProjectScope {
  id: UUID
  project_id: UUID
  allowed_host: string
  scope_type: 'exact' | 'subdomains'
  created_at: string
}

export interface Project {
  id: UUID
  name: string
  description: string
  scopes: ProjectScope[]
  endpoint_count: number
  scan_count: number
  created_at: string
  updated_at: string
}

export interface AuthConfig {
  type: 'none' | 'basic' | 'bearer' | 'header'
  username?: string
  password?: string
  token?: string
  header_name?: string
  header_value?: string
}

// spider.Config
export interface SpiderConfig {
  target_url: string
  allowed_hosts: string[]
  max_depth: number
  max_urls: number
  workers: number
  requests_per_second: number
  timeout_seconds: number
  max_response_bytes: number
  body_retention_bytes: number
  headers: Record<string, string>
  cookies: string
  user_agent: string
  auth: AuthConfig
  follow_redirects: boolean
  include: string[]
  exclude: string[]
  respect_robots: boolean
  fetch_sitemap: boolean
  verify_js_endpoints: boolean
  allow_private_networks: boolean
  query_strategy: 'sort' | 'preserve' | 'ignore_values'
  drop_params: string[]
  max_query_variants: number
  wordlist_id?: string
  wordlist_name?: string
  wordlist_entries?: number
  wordlist_extensions?: string[]
}

export interface SpiderDefaults {
  defaults: SpiderConfig
  allow_private_networks: boolean
  require_project_scope: boolean
  limits: { workers: number; max_urls: number; max_depth: number; requests_per_second: number }
}

// spider.Statistics
export interface Statistics {
  total_endpoints: number
  api_endpoints: number
  webpages: number
  static_resources: number
  other_endpoints: number
  by_class: Record<string, number>
  status_codes: Record<string, number>
  status_2xx: number
  status_3xx: number
  status_4xx: number
  status_5xx: number
  pending: number
  queued_total: number
  completed_requests: number
  failed_requests: number
  active_workers: number
  workers: number
  avg_response_ms: number
  bytes_received: number
  bytes_sent: number
  out_of_scope: number
  robots_blocked: number
  policy_blocked: number
  limit_skipped: number
  wordlist_tested?: number
  wordlist_found?: number
  started_at?: string
  elapsed_seconds: number
  requests_per_second: number
}

export type ScanStatus = 'pending' | 'queued' | 'running' | 'paused' | 'completed' | 'stopped' | 'failed' | 'interrupted'

export interface Scan {
  id: UUID
  project_id: UUID
  target_url: string
  status: ScanStatus
  configuration: Partial<SpiderConfig>
  statistics: Partial<Statistics>
  error: string
  started_at: string | null
  completed_at: string | null
  created_at: string
  live: boolean
}

export type EndpointType = 'api' | 'webpage' | 'static' | 'javascript' | 'css' | 'image' | 'document' | 'other' | 'unknown'
export const ENDPOINT_TYPES: EndpointType[] = ['api', 'webpage', 'static', 'javascript', 'css', 'image', 'document', 'other', 'unknown']

export interface Endpoint {
  id: UUID
  project_id: UUID
  method: string
  method_inferred: boolean
  url: string
  scheme: string
  host: string
  path: string
  query: string
  has_query: boolean
  has_body: boolean
  type: EndpointType
  detected_type: EndpointType
  type_overridden: boolean
  confidence: number
  auth_status: 'unknown' | 'accessible' | 'auth_required'
  status: number | null
  content_type: string
  request_size: number | null
  response_size: number | null
  duration_ms: number | null
  redirect_url: string
  error: string
  observation_count: number
  source: string
  discovered_at: string
  last_observed_at: string | null
}

export interface Page<T> {
  items: T[]
  total: number
  page: number
  limit: number
}

export interface EndpointSource {
  id: UUID
  endpoint_id: UUID
  scan_id: UUID | null
  source_type: string
  source_url: string
  detail: string
  discovered_at: string
}

export interface EndpointParameter {
  id: UUID
  endpoint_id: UUID
  parameter_name: string
  parameter_location: string
  parameter_type: string
  required: boolean
}

export interface FormField {
  name: string
  type: string
  required: boolean
  options: string[] | null
}

export interface FormDetail {
  id: UUID
  endpoint_id: UUID
  page_url: string
  method: string
  action_url: string
  content_type: string
  fields: FormField[]
}

export interface Observation {
  id: UUID
  scan_id: UUID | null
  method: string
  url: string
  status: number | null
  content_type: string
  request_size: number
  response_size: number
  duration_ms: number
  redirect_url: string
  error: string
  request_headers: Record<string, string>
  response_headers: Record<string, string>
  response_body: string
  body_truncated: boolean
  auth_context: string
  observed_at: string
}

export interface EndpointDetail {
  endpoint: Endpoint
  sources: EndpointSource[]
  parameters: EndpointParameter[]
  forms: FormDetail[]
  latest_observation: Observation | null
}

export interface Facets {
  counts: { total: number; api: number; webpage: number; static: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number }
  hosts: string[]
}

export interface StoredEvent {
  id: number
  event: string
  data: unknown
  time: string
}

export interface WsEvent<T = unknown> {
  event: string
  scan_id?: string
  project_id?: string
  data?: T
  time: string
}

export interface EndpointFilters {
  status: string[]
  method: string[]
  type: string[]
  source: string[]
  host: string[]
  auth_status: string[]
  content_type: string
  url_contains: string
  url_excludes: string
  ext_exclude: string
  status_exclude: string
  min_response_size: string
  max_response_size: string
  min_request_size: string
  max_request_size: string
  min_duration: string
  max_duration: string
  has_query: '' | 'true' | 'false'
  has_body: '' | 'true' | 'false'
  observed: '' | 'true' | 'false'
  scan_id: string
  target: string[]
}

export const emptyFilters: EndpointFilters = {
  status: [], method: [], type: [], source: [], host: [], auth_status: [],
  content_type: '', url_contains: '', url_excludes: '', ext_exclude: '', status_exclude: '',
  min_response_size: '', max_response_size: '', min_request_size: '', max_request_size: '',
  min_duration: '', max_duration: '', has_query: '', has_body: '', observed: '', scan_id: '', target: [],
}

export interface CAInfo {
  exists: boolean
  subject?: string
  serial_number?: string
  sha256_fingerprint?: string
  sha1_fingerprint?: string
  key_algorithm?: string
  not_before?: string
  not_after?: string
  expired?: boolean
}

export interface ProxySettings {
  project_id: string
  inspect_https: boolean
  inventory_scope: 'in_scope' | 'all'
  history_scope: 'all' | 'in_scope'
  intercept_requests: boolean
  intercept_responses: boolean
  intercept_in_scope_only: boolean
  intercept_skip_static: boolean
  verify_upstream_tls: boolean
}

export type MatchRuleTarget =
  | 'request_header' | 'request_body' | 'request_first_line' | 'request_param_name' | 'request_param_value'
  | 'response_header' | 'response_body' | 'response_first_line'

export interface MatchRule {
  id: string
  enabled: boolean
  target: MatchRuleTarget
  match: string
  replace: string
  regex: boolean
  ignore_case: boolean
  in_scope_only: boolean
  comment: string
}

export interface ProxyStatus {
  status: {
    implemented: boolean
    running: boolean
    listen: string
    started_at?: string
    settings: ProxySettings
    scope_hosts: string[] | null
    pending: number
    requests: number
    errors: number
    ca: CAInfo
  }
  browser_proxy: string
  allow_private_networks: boolean
}

export interface PendingIntercept {
  id: UUID
  kind: 'request' | 'response'
  method: string
  url: string
  host: string
  status?: number
  raw: string
  editable: boolean
  note?: string
  created_at: string
}

export interface HistoryEntry {
  id: UUID
  endpoint_id: UUID | null
  source: 'proxy' | 'replay'
  method: string
  url: string
  host: string
  tls: boolean
  tunneled: boolean
  in_scope: boolean
  intercepted: boolean
  modified: boolean
  status: number | null
  content_type: string
  request_size: number
  response_size: number
  duration_ms: number
  error: string
  created_at: string
  /** Set when the list was searched in requests/responses. */
  match_request?: boolean
  match_response?: boolean
}

export interface HistoryBody {
  encoding: 'text' | 'base64'
  data: string
  truncated: boolean
}

export interface HistoryDetail extends HistoryEntry {
  request_headers: Record<string, string[]>
  request_body: HistoryBody
  response_headers: Record<string, string[]>
  response_body: HistoryBody
  raw_request?: string
}

export interface Wordlist {
  id: UUID
  name: string
  description: string
  entry_count: number
  size_bytes: number
  created_at: string
  preview?: string[]
}

export interface WordlistImport {
  wordlist: Wordlist
  import: { lines: number; skipped: number; duplicates: number; truncated: boolean }
}

export interface ScanTarget {
  target_url: string
  latest_scan_id: UUID
  latest_status: ScanStatus
  latest_at: string
  scan_count: number
  endpoint_count: number
  live: boolean
}

export interface RepeaterTab {
  id: UUID
  project_id: UUID
  name: string
  raw_request: string
  follow_redirects: boolean
  origin: 'manual' | 'history' | 'endpoint' | 'intercept'
  position: number
  run_count: number
  created_at: string
  updated_at: string
}

export interface RepeaterRun {
  id: UUID
  tab_id: UUID
  raw_request: string
  final_url: string
  redirects: number
  status: number | null
  response_headers: Record<string, string[]>
  response_body?: HistoryBody
  response_size: number
  duration_ms: number
  error: string
  endpoint_id: UUID | null
  created_at: string
}

export interface RepeaterCreate {
  name?: string
  raw?: string
  from_history?: string
  from_endpoint?: string
  from_intercept?: string
  follow_redirects?: boolean
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingStatus = 'open' | 'confirmed' | 'fixed' | 'accepted' | 'false_positive'

// --- Testbench: suspected-vulnerability triage worklist ---
export type TestStatus = 'open' | 'testing' | 'confirmed' | 'dismissed'

/** Curated suspected-vulnerability classes. Custom tags are allowed too. */
export const VULN_TAGS: string[] = [
  'SQL Injection', 'XSS (Reflected)', 'XSS (Stored)', 'XSS (DOM)', 'IDOR / BOLA',
  'Broken Access Control', 'Authentication', 'SSRF', 'CSRF', 'Open Redirect',
  'Command Injection', 'Path Traversal / LFI', 'XXE', 'SSTI', 'Insecure Deserialization',
  'File Upload', 'Business Logic', 'Information Disclosure', 'CORS Misconfiguration',
  'Rate Limiting', 'Mass Assignment', 'GraphQL', 'JWT', 'Race Condition',
]

export interface TestItem {
  id: string
  project_id: string
  name: string
  method: string
  url: string
  raw_request: string
  origin: string
  vulns: string[]
  severity: Severity
  status: TestStatus
  note: string
  created_at: string
  updated_at: string
}

export interface TestItemCreate {
  name?: string
  raw?: string
  from_history?: string
  from_endpoint?: string
  from_intercept?: string
  from_repeater_run?: string
  vulns: string[]
  severity: Severity
  status: TestStatus
  note: string
}

export interface TestItemUpdate {
  name?: string
  vulns?: string[]
  severity?: Severity
  status?: TestStatus
  note?: string
}

export interface VulnType {
  id: string
  name: string
  severity: Severity
  cvss_vector: string
  cwe: string
  owasp: string
  description: string
  impact: string
  remediation: string
  references: string[] | null
}

export interface Evidence {
  /** Stable id of image evidence; the PoC references it as ![caption](evidence:id). */
  id?: string
  kind: 'exchange' | 'request' | 'response' | 'note' | 'image'
  title: string
  /** For kind 'image': a data:image/(png|jpeg|gif|webp);base64 URL. */
  content: string
  source?: string
}

export interface Finding {
  id: UUID
  project_id: UUID
  seq: number
  title: string
  vuln_type: string
  severity: Severity
  cvss_vector: string
  cvss_score: number | null
  cwe: string
  owasp: string
  status: FindingStatus
  affected: string
  endpoint_id: UUID | null
  description: string
  impact: string
  poc: string
  remediation: string
  references: string
  evidence: Evidence[]
  created_at: string
  updated_at: string
}

export type FindingCreate = Partial<Omit<Finding, 'id' | 'project_id' | 'seq' | 'cvss_score' | 'created_at' | 'updated_at'>> & {
  apply_template?: boolean
  from_repeater_run?: string
  from_history?: string
  from_endpoint?: string
}

export interface ReportSettings {
  title: string
  client: string
  prepared_by: string
  start_date: string
  end_date: string
  version: string
  classification: string
  id_prefix: string
  executive_summary: string
  methodology: string
  scope_notes: string
  include_fixed: boolean
  updated_at?: string
}

// --- APK reverse-engineering module ---------------------------------------

export interface ApkPermission { name: string; short: string; dangerous: boolean }
export interface ApkComponent {
  type: 'activity' | 'service' | 'receiver' | 'provider'
  name: string
  exported: boolean
  exported_set: boolean
  permission: string
  actions: string[] | null
  categories: string[] | null
  deep_links: string[] | null
}
export interface ApkCert {
  subject: string; issuer: string; self_signed: boolean; serial_hex: string
  not_before: string; not_after: string; sig_algorithm: string; sha256: string; scheme: string
}
export interface ApkPkgNode {
  name: string; full: string; classes: number; total: number; library: boolean
  children?: ApkPkgNode[] | null
}
export interface ApkEndpoint { url: string; host: string; scheme: string; count: number }
export interface ApkSecret { kind: string; preview: string; context: string }
export interface ApkResult {
  package: string; version_name: string; version_code: string
  min_sdk: number; target_sdk: number
  debuggable: boolean; allow_backup: boolean; cleartext: boolean | null
  permissions: ApkPermission[] | null
  components: ApkComponent[] | null
  certs: ApkCert[] | null
  endpoints: ApkEndpoint[] | null
  secrets: ApkSecret[] | null
  packages: ApkPkgNode
  classes: string[] | null
  total_classes: number
  dex_files: number
  strings: string[] | null
  string_count: number
  warnings: string[] | null
}
export interface ApkAnalysis {
  id: UUID; project_id: UUID; file_name: string; size_bytes: number
  sha256: string; package: string; created_at: string
  result?: ApkResult
}

export interface ApkHostRow { host: string; live_count: number }
export interface ApkCorrelation {
  proxy: { status: { running: boolean; listen: string }; browser_proxy: string }
  declared: ApkHostRow[] | null
  new_hosts: ApkHostRow[] | null
  summary: { declared: number; hit: number; new_hosts: number; live_total: number }
}
