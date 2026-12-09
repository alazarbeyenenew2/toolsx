import { describe, expect, it, vi, beforeEach } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { buildConfig, fromDefaults } from '@/lib/scanConfig'
import { filtersToQuery } from '@/lib/api'
import { emptyFilters, type SpiderConfig, type Statistics } from '@/lib/types'
import { useAppStore } from '@/store/app'
import { StatsList } from '@/components/spider/StatsPanel'
import { EndpointFiltersBar } from '@/components/endpoints/EndpointFiltersBar'
import { ScanControls } from '@/components/spider/ScanControls'

const defaults: SpiderConfig = {
  target_url: '', allowed_hosts: [], max_depth: 5, max_urls: 2000, workers: 8, requests_per_second: 10,
  timeout_seconds: 15, max_response_bytes: 5 << 20, body_retention_bytes: 65536, headers: {}, cookies: '',
  user_agent: 'WSW', auth: { type: 'none' }, follow_redirects: true, include: [], exclude: [],
  respect_robots: true, fetch_sitemap: true, verify_js_endpoints: true, allow_private_networks: false,
  query_strategy: 'sort', drop_params: [], max_query_variants: 50,
}

const stats = (p: Partial<Statistics> = {}): Statistics => ({
  total_endpoints: 10, api_endpoints: 3, webpages: 5, static_resources: 2, other_endpoints: 0, by_class: {},
  status_codes: {}, status_2xx: 7, status_3xx: 1, status_4xx: 1, status_5xx: 1, pending: 4, queued_total: 14,
  completed_requests: 10, failed_requests: 0, active_workers: 2, workers: 8, avg_response_ms: 42.4,
  bytes_received: 20480, bytes_sent: 2048, out_of_scope: 3, robots_blocked: 1, policy_blocked: 0, limit_skipped: 0,
  elapsed_seconds: 12, requests_per_second: 0.8, ...p,
})

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>)
}

describe('scan configuration', () => {
  it('builds a valid payload from the form', () => {
    const f = fromDefaults(defaults, 'https://app.example.com/')
    f.headers = 'X-Test: 1\nX-Other: two: parts'
    f.allowed_hosts = 'api.example.com, *.cdn.example.com'
    f.exclude = '/logout'
    const req = buildConfig(f)
    expect(typeof req).toBe('object')
    if (typeof req === 'string') return
    const cfg = req.config
    expect(req.targets).toEqual(['https://app.example.com/'])
    expect(cfg.headers).toEqual({ 'X-Test': '1', 'X-Other': 'two: parts' })
    expect(cfg.allowed_hosts).toEqual(['api.example.com', '*.cdn.example.com'])
    expect(cfg.max_response_bytes).toBe(5 * 1024 * 1024)
    expect(cfg.exclude).toEqual(['/logout'])
  })

  it('rejects invalid targets, headers and patterns', () => {
    const f = fromDefaults(defaults, 'ftp://x')
    expect(buildConfig(f)).toMatch(/http/)
    expect(buildConfig({ ...f, targets: ['not a url'] })).toMatch(/not a valid URL or domain/)
    expect(buildConfig({ ...f, targets: ['https://x.test/'], headers: 'no-colon' })).toMatch(/header/)
    expect(buildConfig({ ...f, targets: ['https://x.test/'], include: '([' })).toMatch(/pattern/)
  })
})

describe('endpoint filters', () => {
  it('serialises combined filters to query parameters', () => {
    const q = filtersToQuery({ ...emptyFilters, status: ['2xx', '404'], type: ['api'], min_response_size: '100', has_query: 'true' }, { page: 2, limit: 50 })
    expect(q.get('status')).toBe('2xx,404')
    expect(q.get('type')).toBe('api')
    expect(q.get('min_response_size')).toBe('100')
    expect(q.get('has_query')).toBe('true')
    expect(q.get('url_contains')).toBeNull()
    expect(q.get('page')).toBe('2')
  })

  it('emits debounced changes when chips are toggled', async () => {
    vi.useFakeTimers()
    const onChange = vi.fn()
    render(<EndpointFiltersBar value={emptyFilters} onChange={onChange} hosts={[]} />)
    fireEvent.click(screen.getByRole('button', { name: '4xx' }))
    fireEvent.click(screen.getByRole('button', { name: 'api' }))
    expect(onChange).not.toHaveBeenCalled()
    await act(async () => { vi.advanceTimersByTime(400) })
    expect(onChange).toHaveBeenLastCalledWith(expect.objectContaining({ status: ['4xx'], type: ['api'] }))
    vi.useRealTimers()
  })
})

describe('real-time store', () => {
  beforeEach(() => {
    useAppStore.setState({ activeScanId: 's1', liveStats: {}, activity: [], queueHistory: [] })
  })

  it('applies progress events and tracks queue history for the active scan', () => {
    const { ingest } = useAppStore.getState()
    ingest({ event: 'scan.progress', scan_id: 's1', data: stats({ pending: 9 }), time: new Date().toISOString() })
    ingest({ event: 'scan.progress', scan_id: 's2', data: stats(), time: new Date().toISOString() })
    const s = useAppStore.getState()
    expect(s.liveStats.s1.pending).toBe(9)
    expect(s.liveStats.s2).toBeDefined()
    expect(s.queueHistory).toHaveLength(1)
  })

  it('only lists newly discovered endpoints in the activity feed', () => {
    const { ingest } = useAppStore.getState()
    const t = new Date().toISOString()
    ingest({ event: 'endpoint.discovered', scan_id: 's1', data: { url: 'https://x/a', method: 'GET', type: 'api', source: 'html:a', new: true }, time: t })
    ingest({ event: 'endpoint.discovered', scan_id: 's1', data: { url: 'https://x/a', method: 'GET', type: 'api', source: 'html:a', new: false }, time: t })
    ingest({ event: 'request.failed', scan_id: 's1', data: { url: 'https://x/b', error: 'timeout' }, time: t })
    const a = useAppStore.getState().activity
    expect(a.map((x) => x.kind)).toEqual(['fail', 'discovered'])
  })
})

describe('statistics panel', () => {
  it('renders values from scan data', () => {
    render(<StatsList st={stats()} live />)
    expect(screen.getByText('Total endpoints').nextSibling).toHaveTextContent('10')
    expect(screen.getByText('API endpoints').nextSibling).toHaveTextContent('3')
    expect(screen.getByText('Active workers').nextSibling).toHaveTextContent('2 / 8')
    expect(screen.getByText('Avg response time').nextSibling).toHaveTextContent('42 ms')
    expect(screen.getByText('Bytes received').nextSibling).toHaveTextContent('20 KB')
    expect(screen.getByText('Crawler (live)')).toBeInTheDocument()
  })
})

describe('scan controls', () => {
  it('disables pause/stop when no scan is selected', () => {
    wrap(<ScanControls scanId="" />)
    expect(screen.getByText('No scan selected')).toBeInTheDocument()
  })

  it('calls pause and stop for a live scan', async () => {
    const calls: string[] = []
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? 'GET'} ${url}`)
      return new Response(JSON.stringify({ id: 's1', status: 'running', live: true, target_url: 'https://t.test/', statistics: {} }), { status: 200 })
    }))
    wrap(<ScanControls scanId="s1" />)
    const pause = await screen.findByRole('button', { name: /pause/i })
    await vi.waitFor(() => expect(pause).toBeEnabled())
    fireEvent.click(pause)
    fireEvent.click(screen.getByRole('button', { name: /stop/i }))
    await vi.waitFor(() => {
      expect(calls).toContain('POST /api/v1/scans/s1/pause')
      expect(calls).toContain('POST /api/v1/scans/s1/stop')
    })
    vi.unstubAllGlobals()
  })
})

describe('private target detection', () => {
  it('recognises lab hosts', async () => {
    const { isPrivateHost, targetHost } = await import('@/lib/scanConfig')
    expect(isPrivateHost(targetHost('http://192.168.1.7/'))).toBe(true)
    expect(isPrivateHost(targetHost('http://10.1.2.3:8080/app'))).toBe(true)
    expect(isPrivateHost(targetHost('http://localhost:3000'))).toBe(true)
    expect(isPrivateHost(targetHost('http://172.20.0.4'))).toBe(true)
    expect(isPrivateHost(targetHost('https://example.com'))).toBe(false)
    expect(isPrivateHost(targetHost('http://172.32.0.1'))).toBe(false)
  })
})

describe('wordlist scan options', () => {
  it('includes wordlist id and extensions only when a wordlist is selected', () => {
    const f = fromDefaults(defaults, 'https://app.example.com/')
    const none = buildConfig(f)
    expect(typeof none === 'object' && 'wordlist_id' in none.config).toBe(false)
    const withWl = buildConfig({ ...f, wordlist_id: 'abc', wordlist_extensions: '.php, bak' })
    expect(typeof withWl === 'object' && withWl.config).toMatchObject({ wordlist_id: 'abc', wordlist_extensions: ['.php', 'bak'] })
    expect(buildConfig({ ...f, wordlist_id: 'abc', wordlist_extensions: 'a/b' })).toMatch(/extension/)
  })
})

describe('multiple targets', () => {
  it('validates, trims, ignores blanks, drops duplicates and accepts bare domains', async () => {
    const { validateTargets, persistableDraft } = await import('@/lib/scanConfig')
    expect(validateTargets(['https://a.test', ' ', 'http://192.168.1.7:8080/app'])).toEqual(['https://a.test/', 'http://192.168.1.7:8080/app'])
    expect(validateTargets(['', ''])).toMatch(/at least one/)
    expect(validateTargets(['https://a.test/', 'https://a.test'])).toEqual(['https://a.test/'])
    expect(validateTargets(['api.a.test', 'shop.a.test:8443', 'b.test/app'])).toEqual(['https://api.a.test/', 'https://shop.a.test:8443/', 'https://b.test/app'])
    expect(validateTargets(Array.from({ length: 501 }, (_, i) => `h${i}.a.test`))).toMatch(/At most 500/)
    expect(validateTargets(['https://a.test/', 'mailto:x@y'])).toMatch(/Target 2/)
    const f = { ...fromDefaults(defaults, 'https://a.test/'), cookies: 'sid=1', headers: 'X-Token: s', auth: { type: 'bearer' as const, token: 't' } }
    const safe = persistableDraft(f)
    expect(safe.cookies).toBe('')
    expect(safe.headers).toBe('')
    expect(safe.auth).toEqual({ type: 'none' })
    expect(safe.targets).toEqual(['https://a.test/'])
  })

  it('sends one target query parameter per target', () => {
    const q = filtersToQuery({ ...emptyFilters, target: ['https://a.test/x,y', 'https://b.test/'] })
    expect(q.getAll('target')).toEqual(['https://a.test/x,y', 'https://b.test/'])
  })
})
