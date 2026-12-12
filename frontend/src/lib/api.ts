import type {
  Evidence, Finding, FindingCreate, ReportSettings, VulnType,
  RepeaterCreate, RepeaterRun, RepeaterTab,
  HistoryDetail, HistoryEntry, MatchRule, PendingIntercept, ProxySettings,
  ScanTarget,
  CAInfo, ProxyStatus, Wordlist, WordlistImport,
  EndpointDetail, EndpointFilters, Endpoint, EndpointSource, Facets, Observation, Page, Project,
  Scan, SpiderConfig, SpiderDefaults, Statistics, StoredEvent,
  TestItem, TestItemCreate, TestItemUpdate,
  ApkAnalysis, ApkCorrelation,
} from './types'
import type {
  IntruderAttack, IntruderCreate, IntruderConfig, IntruderPreview, IntruderResult, IntruderResultFilter, IntruderResultRow,
} from './intruderTypes'
import type { LiveEnv, LiveInfo, LiveOptions, LiveView, PcapCapture, PcapPacketDetail, PcapStream, PcapTraffic } from './pcapTypes'
import type { NetDefaults, NetScan, NetScanCreate, SubScan, SubScanCreate } from './netmapTypes'
import type { AiChatRequest, AiProvider, AiResult } from './aiTypes'
import { useAppStore } from '@/store/app'

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

function token(): string {
  return useAppStore.getState().token
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers: {
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      Authorization: `Bearer ${token()}`,
      ...init.headers,
    },
  })
  if (res.status === 401) {
    useAppStore.getState().setAuthError(true)
  }
  if (!res.ok) {
    let msg = res.statusText
    try {
      const body = await res.json()
      if (body?.error) msg = body.error
    } catch { /* non-JSON error */ }
    throw new ApiError(res.status, msg)
  }
  if (res.status === 204) return undefined as T
  return res.json() as Promise<T>
}

export function filtersToQuery(f: Partial<EndpointFilters>, extra: Record<string, string | number> = {}): URLSearchParams {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(f)) {
    if (k === 'target' && Array.isArray(v)) {
      // URLs may contain commas: send one parameter per target.
      for (const t of v) q.append('target', t)
    } else if (Array.isArray(v)) {
      if (v.length) q.set(k, v.join(','))
    } else if (v !== '' && v !== undefined && v !== null) {
      q.set(k, String(v))
    }
  }
  for (const [k, v] of Object.entries(extra)) q.set(k, String(v))
  return q
}

export const api = {
  health: () => fetch('/api/v1/health').then((r) => r.json() as Promise<{ status: string; database: boolean }>),
  spiderDefaults: () => request<SpiderDefaults>('/config/spider-defaults'),

  listProjects: () => request<{ items: Project[] }>('/projects').then((r) => r.items),
  getProject: (id: string) => request<Project>(`/projects/${id}`),
  createProject: (body: { name: string; description: string; scopes: { host: string; type: string }[] }) =>
    request<Project>('/projects', { method: 'POST', body: JSON.stringify(body) }),
  deleteProject: (id: string) => request<void>(`/projects/${id}`, { method: 'DELETE' }),

  // APK reverse engineering
  listApk: (projectId: string) => request<{ items: ApkAnalysis[]; jadx: boolean }>(`/projects/${projectId}/apk`),
  getApk: (id: string) => request<{ analysis: ApkAnalysis; jadx: boolean }>(`/apk/${id}`),
  deleteApk: (id: string) => request<void>(`/apk/${id}`, { method: 'DELETE' }),
  apkSource: (id: string, cls: string) => request<{ class: string; source: string }>(`/apk/${id}/source?class=${encodeURIComponent(cls)}`),
  apkCorrelation: (id: string) => request<ApkCorrelation>(`/apk/${id}/correlation`),
  async uploadApk(projectId: string, file: File): Promise<ApkAnalysis> {
    const fd = new FormData()
    fd.set('file', file)
    const res = await fetch(`/api/v1/projects/${projectId}/apk`, { method: 'POST', body: fd, headers: { Authorization: `Bearer ${token()}` } })
    const body = await res.json().catch(() => ({}))
    if (!res.ok) throw new ApiError(res.status, body?.error ?? res.statusText)
    return body as ApkAnalysis
  },

  // Packet analyzer
  netmapDefaults: () => request<NetDefaults>('/netmap/defaults'),
  listNetmap: (projectId: string) => request<{ items: NetScan[] }>(`/projects/${projectId}/netmap`).then((r) => r.items),
  startNetmap: (projectId: string, body: NetScanCreate) => request<NetScan>(`/projects/${projectId}/netmap`, { method: 'POST', body: JSON.stringify(body) }),
  getNetmap: (id: string) => request<NetScan>(`/netmap/${id}`),
  stopNetmap: (id: string) => request<void>(`/netmap/${id}/stop`, { method: 'POST' }),
  deleteNetmap: (id: string) => request<void>(`/netmap/${id}`, { method: 'DELETE' }),
  listSubdomains: (projectId: string) => request<{ items: SubScan[]; builtin_size: number }>(`/projects/${projectId}/subdomains`),
  startSubdomains: (projectId: string, body: SubScanCreate) => request<SubScan>(`/projects/${projectId}/subdomains`, { method: 'POST', body: JSON.stringify(body) }),
  getSubdomains: (id: string) => request<SubScan>(`/subdomains/${id}`),
  stopSubdomains: (id: string) => request<void>(`/subdomains/${id}/stop`, { method: 'POST' }),
  deleteSubdomains: (id: string) => request<void>(`/subdomains/${id}`, { method: 'DELETE' }),

  aiProviders: () => request<{ items: AiProvider[] }>('/ai/providers').then((r) => r.items),
  aiChat: (body: AiChatRequest, signal?: AbortSignal) =>
    request<{ results: AiResult[] }>('/ai/chat', { method: 'POST', body: JSON.stringify(body), signal }).then((r) => r.results),
  listPcap: (projectId: string) => request<{ items: PcapCapture[] }>(`/projects/${projectId}/pcap`).then((r) => r.items),
  getPcap: (id: string) => request<PcapCapture>(`/pcap/${id}`),
  deletePcap: (id: string) => request<void>(`/pcap/${id}`, { method: 'DELETE' }),
  pcapTraffic: (id: string) => request<PcapTraffic>(`/pcap/${id}/traffic`),
  pcapPacket: (id: string, frame: number) => request<PcapPacketDetail>(`/pcap/${id}/packets/${frame}`),
  pcapStream: (id: string, flow: number) => request<PcapStream>(`/pcap/${id}/flows/${flow}/stream`),
  async uploadPcap(projectId: string, file: File): Promise<PcapCapture> {
    const fd = new FormData()
    fd.set('file', file)
    const res = await fetch(`/api/v1/projects/${projectId}/pcap`, { method: 'POST', body: fd, headers: { Authorization: `Bearer ${token()}` } })
    const body = await res.json().catch(() => ({}))
    if (!res.ok) throw new ApiError(res.status, body?.error ?? res.statusText)
    return body as PcapCapture
  },
  async exportPcap(id: string, frames: number[], name: string): Promise<Blob> {
    const res = await fetch(`/api/v1/pcap/${id}/export`, {
      method: 'POST',
      body: JSON.stringify({ frames, name }),
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token()}` },
    })
    if (!res.ok) {
      const body = await res.json().catch(() => ({}))
      throw new ApiError(res.status, body?.error ?? res.statusText)
    }
    return res.blob()
  },

  // Live capture
  liveEnv: () => request<LiveEnv>('/capture/interfaces'),
  listLive: (projectId: string) => request<{ items: LiveInfo[] }>(`/projects/${projectId}/capture`).then((r) => r.items),
  startLive: (projectId: string, o: Partial<LiveOptions>) =>
    request<LiveInfo>(`/projects/${projectId}/capture`, { method: 'POST', body: JSON.stringify(o) }),
  getLive: (id: string, since: number) => request<LiveView>(`/capture/${id}?since=${since}`),
  stopLive: (id: string) => request<LiveInfo>(`/capture/${id}/stop`, { method: 'POST' }),
  snapshotLive: (id: string) => request<PcapCapture>(`/capture/${id}/snapshot`, { method: 'POST' }),
  discardLive: (id: string) => request<void>(`/capture/${id}`, { method: 'DELETE' }),

  listTestItems: (projectId: string) => request<{ items: TestItem[] }>(`/projects/${projectId}/testbench`).then((r) => r.items),
  createTestItem: (projectId: string, body: TestItemCreate) =>
    request<TestItem>(`/projects/${projectId}/testbench`, { method: 'POST', body: JSON.stringify(body) }),
  updateTestItem: (id: string, body: TestItemUpdate) =>
    request<TestItem>(`/testbench/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteTestItem: (id: string) => request<void>(`/testbench/${id}`, { method: 'DELETE' }),

  crackJwt: (body: { token: string; wordlist_id?: string }) =>
    request<{ cracked: boolean; secret: string; alg: string; tried: number; builtin_count: number; wordlist_count: number }>(
      '/jwt/crack', { method: 'POST', body: JSON.stringify(body) }),

  listScans: (projectId: string) => request<{ items: Scan[] }>(`/projects/${projectId}/scans`).then((r) => r.items),
  startScan: (projectId: string, cfg: Partial<SpiderConfig>) =>
    request<Scan>(`/projects/${projectId}/scans`, { method: 'POST', body: JSON.stringify(cfg) }),
  startBatch: (projectId: string, targets: string[], config: Partial<SpiderConfig>) =>
    request<{ items: Scan[]; error?: string }>(`/projects/${projectId}/scans/batch`, { method: 'POST', body: JSON.stringify({ targets, config }) }),
  listTargets: (projectId: string) => request<{ items: ScanTarget[] }>(`/projects/${projectId}/targets`).then((r) => r.items),
  getScan: (id: string) => request<Scan>(`/scans/${id}`),
  pauseScan: (id: string) => request<Scan>(`/scans/${id}/pause`, { method: 'POST' }),
  resumeScan: (id: string) => request<Scan>(`/scans/${id}/resume`, { method: 'POST' }),
  stopScan: (id: string) => request<Scan>(`/scans/${id}/stop`, { method: 'POST' }),
  scanStatistics: (id: string) => request<Statistics>(`/scans/${id}/statistics`),
  scanEvents: (id: string) => request<{ items: StoredEvent[] }>(`/scans/${id}/events`).then((r) => r.items),

  listEndpoints: (projectId: string, q: URLSearchParams) => request<Page<Endpoint>>(`/projects/${projectId}/endpoints?${q}`),
  facets: (projectId: string) => request<Facets>(`/projects/${projectId}/facets`),
  getEndpoint: (id: string) => request<EndpointDetail>(`/endpoints/${id}`),
  observations: (id: string) => request<{ items: Observation[] }>(`/endpoints/${id}/observations`).then((r) => r.items),
  sources: (id: string) => request<{ items: EndpointSource[] }>(`/endpoints/${id}/sources`).then((r) => r.items),
  overrideClassification: (id: string, classification: string) =>
    request<Endpoint>(`/endpoints/${id}/classification`, { method: 'PATCH', body: JSON.stringify({ classification }) }),

  proxyStatus: () => request<ProxyStatus>('/proxy/status'),
  startProxy: (s: Partial<ProxySettings>) => request<ProxyStatus>('/proxy/start', { method: 'POST', body: JSON.stringify(s) }),
  stopProxy: () => request<ProxyStatus>('/proxy/stop', { method: 'POST' }),
  updateProxySettings: (s: ProxySettings) => request<ProxyStatus>('/proxy/settings', { method: 'PUT', body: JSON.stringify(s) }),
  proxyRules: (projectId: string) => request<{ items: MatchRule[] }>(`/projects/${projectId}/proxy/rules`).then((r) => r.items ?? []),
  saveProxyRules: (projectId: string, items: MatchRule[]) =>
    request<{ items: MatchRule[] }>(`/projects/${projectId}/proxy/rules`, { method: 'PUT', body: JSON.stringify({ items }) }).then((r) => r.items ?? []),
  listIntercepts: () => request<{ items: PendingIntercept[] }>('/proxy/intercepts').then((r) => r.items),
  resolveIntercept: (id: string, action: 'forward' | 'drop', raw?: string) =>
    request<void>(`/proxy/intercepts/${id}`, { method: 'POST', body: JSON.stringify({ action, raw }) }),
  listHistory: (projectId: string, q: URLSearchParams) => {
    q.set('project_id', projectId)
    return request<Page<HistoryEntry>>(`/proxy/history?${q}`)
  },
  historyHosts: (projectId: string) => request<{ items: string[] }>(`/proxy/hosts?project_id=${projectId}`).then((r) => r.items),
  getHistory: (id: string) => request<HistoryDetail>(`/proxy/history/${id}`),
  replayHistory: (id: string, raw?: string) =>
    request<HistoryDetail>(`/proxy/history/${id}/replay`, { method: 'POST', body: JSON.stringify(raw ? { raw } : {}) }),
  listRepeater: (projectId: string) => request<{ items: RepeaterTab[] }>(`/projects/${projectId}/repeater`).then((r) => r.items),
  createRepeater: (projectId: string, body: RepeaterCreate) =>
    request<RepeaterTab>(`/projects/${projectId}/repeater`, { method: 'POST', body: JSON.stringify(body) }),
  updateRepeater: (id: string, patch: Partial<Pick<RepeaterTab, 'name' | 'raw_request' | 'follow_redirects' | 'position'>>) =>
    request<RepeaterTab>(`/repeater/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  deleteRepeater: (id: string) => request<void>(`/repeater/${id}`, { method: 'DELETE' }),
  sendRepeater: (id: string, raw: string, followRedirects: boolean) =>
    request<RepeaterRun>(`/repeater/${id}/send`, { method: 'POST', body: JSON.stringify({ raw, follow_redirects: followRedirects }) }),
  repeaterRuns: (id: string) => request<{ items: RepeaterRun[] }>(`/repeater/${id}/runs`).then((r) => r.items),
  repeaterRun: (id: string) => request<RepeaterRun>(`/repeater-runs/${id}`),

  // Intruder
  listIntruder: (projectId: string) => request<{ items: IntruderAttack[] }>(`/projects/${projectId}/intruder`).then((r) => r.items),
  createIntruder: (projectId: string, body: IntruderCreate) =>
    request<IntruderAttack>(`/projects/${projectId}/intruder`, { method: 'POST', body: JSON.stringify(body) }),
  getIntruder: (id: string) => request<IntruderAttack>(`/intruder/${id}`),
  updateIntruder: (id: string, patch: { name?: string; raw_template?: string; config?: IntruderConfig }) =>
    request<IntruderAttack>(`/intruder/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  deleteIntruder: (id: string) => request<void>(`/intruder/${id}`, { method: 'DELETE' }),
  duplicateIntruder: (id: string) => request<IntruderAttack>(`/intruder/${id}/duplicate`, { method: 'POST' }),
  previewIntruder: (id: string) => request<IntruderPreview>(`/intruder/${id}/preview`),
  startIntruder: (id: string) => request<IntruderAttack>(`/intruder/${id}/start`, { method: 'POST' }),
  pauseIntruder: (id: string) => request<IntruderAttack>(`/intruder/${id}/pause`, { method: 'POST' }),
  resumeIntruder: (id: string) => request<IntruderAttack>(`/intruder/${id}/resume`, { method: 'POST' }),
  stopIntruder: (id: string) => request<IntruderAttack>(`/intruder/${id}/stop`, { method: 'POST' }),
  intruderResults: (id: string, f: IntruderResultFilter) => {
    const q = new URLSearchParams()
    for (const [k, v] of Object.entries(f)) if (v !== undefined && v !== '' && v !== false) q.set(k, String(v))
    return request<{ items: IntruderResultRow[]; total: number; page: number }>(`/intruder/${id}/results?${q}`)
  },
  intruderResult: (id: string, idx: number) => request<IntruderResult>(`/intruder/${id}/results/${idx}`),
  exportIntruder: (id: string, format: 'csv' | 'json') => download(`/intruder/${id}/export?format=${format}`, `intruder.${format}`),
  intruderPayloadFile: (text: string) =>
    request<{ items: string[]; count: number }>(`/intruder-payload-file`, { method: 'POST', body: text, headers: { 'Content-Type': 'text/plain' } }),
  vulnTypes: () => request<{ items: VulnType[] }>('/report/vuln-types').then((r) => r.items),
  listFindings: (projectId: string) => request<{ items: Finding[] }>(`/projects/${projectId}/findings`).then((r) => r.items),
  createFinding: (projectId: string, body: FindingCreate) =>
    request<Finding>(`/projects/${projectId}/findings`, { method: 'POST', body: JSON.stringify(body) }),
  updateFinding: (id: string, patch: FindingCreate) => request<Finding>(`/findings/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  deleteFinding: (id: string) => request<void>(`/findings/${id}`, { method: 'DELETE' }),
  addEvidence: (id: string, body: Partial<Evidence> & { from_repeater_run?: string; from_history?: string }) =>
    request<Finding>(`/findings/${id}/evidence`, { method: 'POST', body: JSON.stringify(body) }),
  reportSettings: (projectId: string) =>
    request<{ settings: ReportSettings; default_methodology: string }>(`/projects/${projectId}/report-settings`),
  saveReportSettings: (projectId: string, s: ReportSettings) =>
    request<{ settings: ReportSettings; default_methodology: string }>(`/projects/${projectId}/report-settings`, { method: 'PUT', body: JSON.stringify(s) }),
  /** Fetches the generated report (auth required, so not a plain link). */
  async reportBlob(projectId: string, format: 'html' | 'md' | 'json', download: boolean) {
    const res = await fetch(`/api/v1/projects/${projectId}/report?format=${format}${download ? '&download=1' : ''}`, {
      headers: { Authorization: `Bearer ${token()}` },
    })
    if (!res.ok) {
      const body = await res.json().catch(() => ({}))
      throw new ApiError(res.status, body?.error ?? 'report generation failed')
    }
    const cd = res.headers.get('Content-Disposition') ?? ''
    return { blob: await res.blob(), filename: /filename="([^"]+)"/.exec(cd)?.[1] ?? `report.${format}` }
  },
  clearHistory: (projectId: string) => request<{ deleted: number }>(`/proxy/history?project_id=${projectId}`, { method: 'DELETE' }),
  caInfo: () => request<CAInfo>('/proxy/ca'),
  generateCA: (regenerate: boolean) =>
    request<CAInfo>('/proxy/ca', { method: 'POST', body: JSON.stringify({ confirm: true, regenerate }) }),
  downloadCA: (format: 'pem' | 'der') => download(`/proxy/ca/certificate?format=${format}`, `toolsx-proxy-ca.${format === 'pem' ? 'crt' : 'cer'}`),

  listWordlists: () => request<{ items: Wordlist[] }>('/wordlists').then((r) => r.items),
  getWordlist: (id: string) => request<Wordlist>(`/wordlists/${id}`),
  deleteWordlist: (id: string) => request<void>(`/wordlists/${id}`, { method: 'DELETE' }),
  importWordlistText: (name: string, content: string) =>
    request<WordlistImport>('/wordlists', { method: 'POST', body: JSON.stringify({ name, content }) }),
  async importWordlistFile(name: string, file: File): Promise<WordlistImport> {
    const fd = new FormData()
    fd.set('file', file)
    if (name) fd.set('name', name)
    const res = await fetch('/api/v1/wordlists', { method: 'POST', body: fd, headers: { Authorization: `Bearer ${token()}` } })
    const body = await res.json().catch(() => ({}))
    if (!res.ok) throw new ApiError(res.status, body?.error ?? res.statusText)
    return body as WordlistImport
  },

  /** Downloads an export with auth (cannot use a plain link because of the bearer token). */
  async exportEndpoints(projectId: string, q: URLSearchParams, format: 'csv' | 'json') {
    q.set('format', format)
    const res = await fetch(`/api/v1/projects/${projectId}/endpoints/export?${q}`, {
      headers: { Authorization: `Bearer ${token()}` },
    })
    if (!res.ok) throw new ApiError(res.status, 'export failed')
    const blob = await res.blob()
    const cd = res.headers.get('Content-Disposition') ?? ''
    const name = /filename="([^"]+)"/.exec(cd)?.[1] ?? `endpoints.${format}`
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = name
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 1000)
  },
}

/** Fetches a file with the bearer token and saves it via a temporary link. */
async function download(path: string, fallbackName: string) {
  const res = await fetch(`/api/v1${path}`, { headers: { Authorization: `Bearer ${token()}` } })
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    throw new ApiError(res.status, body?.error ?? 'download failed')
  }
  const blob = await res.blob()
  const cd = res.headers.get('Content-Disposition') ?? ''
  const name = /filename="([^"]+)"/.exec(cd)?.[1] ?? fallbackName
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}
