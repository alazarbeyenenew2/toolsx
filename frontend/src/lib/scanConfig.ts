import { splitList } from './utils'
import type { AuthConfig, SpiderConfig } from './types'

export interface FormState {
  targets: string[]
  allowed_hosts: string
  max_depth: string
  max_urls: string
  workers: string
  requests_per_second: string
  timeout_seconds: string
  max_response_kb: string
  headers: string
  cookies: string
  user_agent: string
  auth: AuthConfig
  follow_redirects: boolean
  include: string
  exclude: string
  respect_robots: boolean
  fetch_sitemap: boolean
  verify_js_endpoints: boolean
  allow_private_networks: boolean
  query_strategy: SpiderConfig['query_strategy']
  drop_params: string
  max_query_variants: string
  wordlist_id: string
  wordlist_extensions: string
}

export function fromDefaults(d: SpiderConfig, target: string): FormState {
  return {
    targets: [target],
    allowed_hosts: '',
    max_depth: String(d.max_depth),
    max_urls: String(d.max_urls),
    workers: String(d.workers),
    requests_per_second: String(d.requests_per_second),
    timeout_seconds: String(d.timeout_seconds),
    max_response_kb: String(Math.round(d.max_response_bytes / 1024)),
    headers: '',
    cookies: '',
    user_agent: d.user_agent,
    auth: { type: 'none' },
    follow_redirects: d.follow_redirects,
    include: '',
    exclude: '',
    respect_robots: d.respect_robots,
    fetch_sitemap: d.fetch_sitemap,
    verify_js_endpoints: d.verify_js_endpoints,
    allow_private_networks: false,
    query_strategy: d.query_strategy,
    drop_params: '',
    max_query_variants: String(d.max_query_variants),
    wordlist_id: '',
    wordlist_extensions: '',
  }
}

export interface ScanRequest {
  targets: string[]
  config: Partial<SpiderConfig>
}

/** Most targets one batch may contain (matches the API's MaxBatchTargets). */
export const MAX_TARGETS = 500

/**
 * Turns a target as typed into a URL: bare domains and host:port become
 * https:// URLs, so a pasted list of subdomains works as is.
 */
export function targetToURL(t: string): string {
  const s = t.trim()
  // Only plain host[:port][/path] gets a scheme; anything else (other
  // schemes, junk) is left alone so validation reports it.
  if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)*(:\d{1,5})?(\/\S*)?$/i.test(s)) return s
  return `https://${s}${s.includes('/') ? '' : '/'}`
}

/** Validates the target list: http(s) URLs or bare domains, no duplicates. */
export function validateTargets(raw: string[]): string[] | string {
  const out: string[] = []
  for (const [i, t] of raw.map(targetToURL).entries()) {
    if (!t) continue
    let u: URL
    try {
      u = new URL(t)
    } catch {
      return `Target ${i + 1} is not a valid URL or domain`
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return `Target ${i + 1} must use http or https`
    const norm = u.toString()
    if (out.includes(norm)) continue // duplicates are dropped silently
    out.push(norm)
  }
  if (!out.length) return 'Add at least one target URL or domain'
  if (out.length > MAX_TARGETS) return `At most ${MAX_TARGETS} targets per batch (you have ${out.length})`
  return out
}

/** Converts the form into an API payload; returns an error string if invalid. */
export function buildConfig(f: FormState): ScanRequest | string {
  const targets = validateTargets(f.targets)
  if (typeof targets === 'string') return targets
  const headers: Record<string, string> = {}
  for (const line of f.headers.split('\n').map((l) => l.trim()).filter(Boolean)) {
    const i = line.indexOf(':')
    if (i <= 0) return `Invalid header line: "${line}" (use "Name: value")`
    headers[line.slice(0, i).trim()] = line.slice(i + 1).trim()
  }
  for (const p of [...splitList(f.include), ...splitList(f.exclude)]) {
    try {
      new RegExp(p)
    } catch {
      return `Invalid pattern: ${p}`
    }
  }
  for (const e of splitList(f.wordlist_extensions)) {
    if (!/^\.?[A-Za-z0-9_.~-]{1,15}$/.test(e)) return `Invalid extension: ${e}`
  }
  const num = (v: string) => Number(v)
  const config: Partial<SpiderConfig> = {
    allowed_hosts: splitList(f.allowed_hosts),
    max_depth: num(f.max_depth),
    max_urls: num(f.max_urls),
    workers: num(f.workers),
    requests_per_second: num(f.requests_per_second),
    timeout_seconds: num(f.timeout_seconds),
    max_response_bytes: num(f.max_response_kb) * 1024,
    headers,
    cookies: f.cookies.trim(),
    user_agent: f.user_agent.trim(),
    auth: f.auth,
    follow_redirects: f.follow_redirects,
    include: splitList(f.include),
    exclude: splitList(f.exclude),
    respect_robots: f.respect_robots,
    fetch_sitemap: f.fetch_sitemap,
    verify_js_endpoints: f.verify_js_endpoints,
    allow_private_networks: f.allow_private_networks,
    query_strategy: f.query_strategy,
    drop_params: splitList(f.drop_params),
    max_query_variants: num(f.max_query_variants),
    ...(f.wordlist_id ? { wordlist_id: f.wordlist_id, wordlist_extensions: splitList(f.wordlist_extensions) } : {}),
  }
  return { targets, config }
}


/** True for localhost and private/loopback IP literals (lab targets). */
export function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '')
  if (h === 'localhost' || h.endsWith('.localhost')) return true
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h)
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])]
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)
  }
  return h === '::1' || /^f[cd][0-9a-f]{2}:/.test(h)
}

/** Hostname of a target URL, or '' if it does not parse. */
export function targetHost(target: string): string {
  try {
    return new URL(targetToURL(target)).hostname
  } catch {
    return ''
  }
}

/** Copy of a draft that is safe to keep in localStorage (no credentials). */
export function persistableDraft(f: FormState): FormState {
  return { ...f, auth: { type: 'none' }, cookies: '', headers: '' }
}
