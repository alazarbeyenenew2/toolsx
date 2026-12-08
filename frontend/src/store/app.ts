import { create } from 'zustand'
import type { EndpointFilters, RepeaterRun, Statistics, WsEvent } from '@/lib/types'
import { persistableDraft, type FormState } from '@/lib/scanConfig'

const TOKEN_KEY = 'wsw.token'
const PROJECT_KEY = 'wsw.project'
const RIGHT_KEY = 'wsw.rightSidebar'
const DRAFTS_KEY = 'wsw.spiderDrafts'

function readJSON<T>(key: string, fallback: T): T {
  try {
    const v = localStorage.getItem(key)
    return v ? (JSON.parse(v) as T) : fallback
  } catch {
    return fallback
  }
}

/** Something sent to Comparer from outside Repeater, shaped like a run. */
/** Origin captured for a pending "Send to Testbench" action. */
export interface TestDraft {
  label: string
  base: { raw?: string; from_history?: string; from_endpoint?: string; from_intercept?: string; from_repeater_run?: string }
}

export interface CompareItem {
  label: string
  run: RepeaterRun
}

export interface CompareSide {
  tabId: string
  runId: string
  /** When set, this side shows the item instead of a Repeater run. */
  item?: CompareItem
}

export interface IntruderLive {
  status: string
  total: number
  sent: number
  errors: number
}

export interface Toast {
  id: number
  text: string
  tone?: 'ok' | 'bad'
  action?: { label: string; to: string }
}

export interface ComparerState {
  a: CompareSide
  b: CompareSide
  part: 'response' | 'body' | 'headers' | 'request'
  ignoreVolatile: boolean
  prettyJson: boolean
  sideBySide: boolean
}

export const defaultComparer: ComparerState = {
  a: { tabId: '', runId: '' }, b: { tabId: '', runId: '' },
  part: 'response', ignoreVolatile: true, prettyJson: true, sideBySide: true,
}

export interface ExplorerView {
  filters: EndpointFilters
  sort: { sort: string; order: 'asc' | 'desc' }
  page: number
  limit: number
  selected: string
}

/** HTTP History filters + selection, persisted across navigation. */
export type HistorySearchIn = 'url' | 'request' | 'response' | 'all'

export interface HistoryView {
  search: string
  /** Where the search looks; older saved views lack it (treated as url). */
  searchIn?: HistorySearchIn
  searchRegex?: boolean
  searchCase?: boolean
  host: string
  status: string
  inScope: string
  flags: string[]
  extExclude: string
  statusExclude: string
  selected: string
}

export const emptyHistoryView: HistoryView = {
  search: '', searchIn: 'url', searchRegex: false, searchCase: false, host: '', status: '', inScope: '', flags: [], extExclude: '', statusExclude: '', selected: '',
}

function read(key: string, fallback = ''): string {
  try {
    return localStorage.getItem(key) ?? fallback
  } catch {
    return fallback
  }
}
function write(key: string, value: string) {
  try {
    if (value) localStorage.setItem(key, value)
    else localStorage.removeItem(key)
  } catch { /* storage unavailable */ }
}

export interface ActivityItem {
  id: number
  time: string
  kind: 'ok' | 'fail' | 'discovered' | 'lifecycle'
  text: string
  status?: number
  scanId?: string
}

export type WsState = 'idle' | 'connecting' | 'open' | 'closed'

interface AppState {
  token: string
  authError: boolean
  projectId: string
  activeScanId: string
  rightOpen: boolean
  wsState: WsState
  liveStats: Record<string, Statistics>
  activity: ActivityItem[]
  queueHistory: { t: number; pending: number; completed: number }[]
  // Per-project UI state that must survive page navigation.
  spiderDrafts: Record<string, FormState>
  explorerViews: Record<string, ExplorerView>
  historyViews: Record<string, HistoryView>
  setSpiderDraft: (projectId: string, f: FormState) => void
  setExplorerView: (projectId: string, v: ExplorerView) => void
  setHistoryView: (projectId: string, v: HistoryView) => void
  repeaterActive: Record<string, string>
  intruderActive: Record<string, string>
  intruderLive: Record<string, IntruderLive>
  comparer: Record<string, ComparerState>
  reportActive: Record<string, string>
  setReportActive: (projectId: string, findingId: string) => void
  setComparer: (projectId: string, patch: Partial<ComparerState>) => void
  setRepeaterActive: (projectId: string, tabId: string) => void
  setIntruderActive: (projectId: string, attackId: string) => void
  setIntruderLive: (attackId: string, live: IntruderLive) => void
  toast: Toast | null
  notify: (t: Omit<Toast, 'id'>) => void
  dismissToast: () => void
  // Draft for the "Send to Testbench" dialog; null when closed.
  testDraft: TestDraft | null
  openTestDraft: (d: TestDraft) => void
  closeTestDraft: () => void

  setToken: (t: string) => void
  setAuthError: (v: boolean) => void
  setProject: (id: string) => void
  setActiveScan: (id: string) => void
  toggleRight: () => void
  setWsState: (s: WsState) => void
  ingest: (e: WsEvent) => void
  clearLive: () => void
}

let seq = 0
const MAX_ACTIVITY = 300
const MAX_HISTORY = 120

export const useAppStore = create<AppState>((set) => ({
  token: read(TOKEN_KEY),
  authError: false,
  projectId: read(PROJECT_KEY),
  activeScanId: '',
  rightOpen: read(RIGHT_KEY, '1') === '1',
  wsState: 'idle',
  liveStats: {},
  activity: [],
  queueHistory: [],
  spiderDrafts: readJSON<Record<string, FormState>>(DRAFTS_KEY, {}),
  explorerViews: {},
  historyViews: {},

  setSpiderDraft: (projectId, f) =>
    set((s) => {
      const next = { ...s.spiderDrafts, [projectId]: f }
      // Credentials stay in memory only; the rest survives reloads.
      try {
        const safe = Object.fromEntries(Object.entries(next).map(([k, v]) => [k, persistableDraft(v)]))
        localStorage.setItem(DRAFTS_KEY, JSON.stringify(safe))
      } catch { /* storage unavailable */ }
      return { spiderDrafts: next }
    }),
  repeaterActive: readJSON<Record<string, string>>('wsw.repeaterActive', {}),
  setRepeaterActive: (projectId, tabId) =>
    set((s) => {
      const next = { ...s.repeaterActive, [projectId]: tabId }
      try { localStorage.setItem('wsw.repeaterActive', JSON.stringify(next)) } catch { /* unavailable */ }
      return { repeaterActive: next }
    }),
  intruderActive: readJSON<Record<string, string>>('wsw.intruderActive', {}),
  intruderLive: {},
  setIntruderActive: (projectId, attackId) =>
    set((s) => {
      const next = { ...s.intruderActive, [projectId]: attackId }
      try { localStorage.setItem('wsw.intruderActive', JSON.stringify(next)) } catch { /* unavailable */ }
      return { intruderActive: next }
    }),
  setIntruderLive: (attackId, live) => set((s) => ({ intruderLive: { ...s.intruderLive, [attackId]: live } })),
  comparer: {},
  toast: null,
  notify: (t) => set({ toast: { ...t, id: ++seq } }),
  dismissToast: () => set({ toast: null }),
  testDraft: null,
  openTestDraft: (d) => set({ testDraft: d }),
  closeTestDraft: () => set({ testDraft: null }),
  reportActive: {},
  setReportActive: (projectId, findingId) => set((s) => ({ reportActive: { ...s.reportActive, [projectId]: findingId } })),
  setComparer: (projectId, patch) =>
    set((s) => ({ comparer: { ...s.comparer, [projectId]: { ...(s.comparer[projectId] ?? defaultComparer), ...patch } } })),
  setExplorerView: (projectId, v) => set((s) => ({ explorerViews: { ...s.explorerViews, [projectId]: v } })),
  setHistoryView: (projectId, v) => set((s) => ({ historyViews: { ...s.historyViews, [projectId]: v } })),

  setToken: (t) => {
    write(TOKEN_KEY, t)
    set({ token: t, authError: false })
  },
  setAuthError: (v) => set({ authError: v }),
  setProject: (id) => {
    write(PROJECT_KEY, id)
    set({ projectId: id, activeScanId: '', activity: [], queueHistory: [] })
  },
  setActiveScan: (id) => set({ activeScanId: id, queueHistory: [] }),
  toggleRight: () =>
    set((s) => {
      write(RIGHT_KEY, s.rightOpen ? '0' : '1')
      return { rightOpen: !s.rightOpen }
    }),
  setWsState: (wsState) => set({ wsState }),
  clearLive: () => set({ activity: [], queueHistory: [] }),

  ingest: (e) =>
    set((s) => {
      const scanId = e.scan_id ?? ''
      const data = (e.data ?? {}) as Record<string, unknown>
      switch (e.event) {
        case 'scan.progress': {
          const st = data as unknown as Statistics
          const patch: Partial<AppState> = { liveStats: { ...s.liveStats, [scanId]: st } }
          if (scanId === s.activeScanId) {
            patch.queueHistory = [...s.queueHistory, { t: Date.now(), pending: st.pending, completed: st.completed_requests + st.failed_requests }].slice(-MAX_HISTORY)
          }
          return patch
        }
        case 'scan.started':
          return {
            activeScanId: s.activeScanId || scanId,
            activity: push(s.activity, { kind: 'lifecycle', text: `Scan started: ${(data.target_url as string) ?? ''}`, time: e.time, scanId }),
          }
        case 'scan.queued':
          return {
            activity: push(s.activity, { kind: 'lifecycle', text: `Scan queued (#${data.position as number}): ${data.target_url as string}`, time: e.time, scanId }),
          }
        case 'scan.completed':
        case 'scan.failed':
        case 'scan.stopped':
        case 'scan.paused':
        case 'scan.resumed': {
          const st = data.statistics as Statistics | undefined
          return {
            liveStats: st ? { ...s.liveStats, [scanId]: st } : s.liveStats,
            activity: push(s.activity, {
              kind: 'lifecycle',
              text: `${e.event.replace('scan.', 'Scan ')}${data.error ? ` — ${data.error}` : ''}`,
              time: e.time,
              scanId,
            }),
          }
        }
        case 'request.completed':
          return {
            activity: push(s.activity, { kind: 'ok', text: data.url as string, status: data.status as number, time: e.time, scanId }),
          }
        case 'request.failed':
          return {
            activity: push(s.activity, { kind: 'fail', text: `${data.url as string} — ${data.error as string}`, time: e.time, scanId }),
          }
        case 'endpoint.discovered':
          if (!data.new) return {}
          return {
            activity: push(s.activity, { kind: 'discovered', text: `${data.method as string} ${data.url as string} (${data.type as string}, ${data.source as string})`, time: e.time, scanId }),
          }
        default:
          return {}
      }
    }),
}))

function push(list: ActivityItem[], item: Omit<ActivityItem, 'id'>): ActivityItem[] {
  const next = [{ ...item, id: ++seq }, ...list]
  return next.length > MAX_ACTIVITY ? next.slice(0, MAX_ACTIVITY) : next
}
