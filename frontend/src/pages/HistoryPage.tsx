import { useMemo, useRef, useState } from 'react'
import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { ExternalLink, FileText, History, Lock, Repeat, Search, Send, Trash2, X } from 'lucide-react'
import { InfiniteSentinel } from '@/components/ui/InfiniteSentinel'
import { ExtExcludeFilter } from '@/components/filters/ExtExcludeFilter'
import { useAddToReport, useSendToRepeater } from '@/lib/queries'
import { api } from '@/lib/api'
import { useAppStore, emptyHistoryView, type HistoryView } from '@/store/app'
import { Badge, Button, Dialog, EmptyState, ErrorState, Input, Select, Skeleton, Spinner, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui'
import { MethodLabel, StatusBadge } from '@/components/badges'
import { CodeView } from '@/components/endpoints/CodeView'
import { ResponsePreview, isPreviewable } from '@/components/endpoints/ResponsePreview'
import { cn, formatBytes, formatMs, formatNumber, languageFor } from '@/lib/utils'
import type { HistoryBody, HistoryDetail } from '@/lib/types'
import { NoProject, PageHeader } from './common'
import { SplitPane } from '@/components/layout/Resizable'
import { ContextMenuArea, useContextMenu } from '@/components/ui/ContextMenu'
import { handleSendShortcut, useSendActions, type SendSource } from '@/lib/sendTo'
import { historyToRun } from '@/lib/compare'

const FLAGS = ['intercepted', 'modified', 'replay', 'error', 'tunneled'] as const

export function HistoryPage() {
  const projectId = useAppStore((s) => s.projectId)
  const qc = useQueryClient()
  // View (filters + selection) lives in the store so it survives navigation.
  const stored = useAppStore((s) => s.historyViews[projectId])
  const saveView = useAppStore((s) => s.setHistoryView)
  const view = stored ?? emptyHistoryView
  const { search, host, status, inScope, flags, extExclude, statusExclude, selected } = view
  const update = (patch: Partial<HistoryView>) => saveView(projectId, { ...view, ...patch })
  const setSearch = (v: string) => update({ search: v })
  const setHost = (v: string) => update({ host: v })
  const setStatus = (v: string) => update({ status: v })
  const setInScope = (v: string) => update({ inScope: v })
  const setFlags = (v: string[]) => update({ flags: v })
  const setExtExclude = (v: string) => update({ extExclude: v })
  const setStatusExclude = (v: string) => update({ statusExclude: v })
  const setSelected = (v: string) => update({ selected: v })
  const [confirmClear, setConfirmClear] = useState(false)
  const scrollRef = useRef<HTMLDivElement>(null)
  const limit = 150
  const sendActions = useSendActions()
  const rowMenu = useContextMenu()
  const rowSource = (id: string, label: string, tunneled: boolean): SendSource => ({
    repeater: tunneled ? undefined : { from_history: id },
    intruder: tunneled ? undefined : { from_history: id },
    compare: async () => {
      const d = await qc.fetchQuery({ queryKey: ['history-entry', id], queryFn: () => api.getHistory(id) })
      return { tabId: '', runId: '', item: { label: `History · ${label}`, run: historyToRun(d) } }
    },
  })

  const q = useMemo(() => {
    const p = new URLSearchParams({ limit: String(limit) })
    if (search) p.set('search', search)
    if (host) p.set('host', host)
    if (status) p.set('status', status)
    if (inScope) p.set('in_scope', inScope)
    if (flags.length) p.set('flag', flags.join(','))
    if (extExclude.trim()) p.set('ext_exclude', extExclude)
    if (statusExclude.trim()) p.set('status_exclude', statusExclude)
    return p
  }, [search, host, status, inScope, flags, extExclude, statusExclude])

  const list = useInfiniteQuery({
    queryKey: ['history', projectId, q.toString()],
    queryFn: ({ pageParam }) => {
      const p = new URLSearchParams(q)
      p.set('page', String(pageParam))
      return api.listHistory(projectId, p)
    },
    enabled: !!projectId,
    initialPageParam: 1,
    getNextPageParam: (last, pages) => (pages.length * limit < last.total ? pages.length + 1 : undefined),
    placeholderData: keepPreviousData,
  })
  const items = useMemo(() => list.data?.pages.flatMap((p) => p.items) ?? [], [list.data])
  const hosts = useQuery({ queryKey: ['history', projectId, 'hosts'], queryFn: () => api.historyHosts(projectId), enabled: !!projectId })
  const clear = useMutation({
    mutationFn: () => api.clearHistory(projectId),
    onSuccess: () => { setConfirmClear(false); setSelected(''); qc.invalidateQueries({ queryKey: ['history', projectId] }) },
  })

  if (!projectId) return <NoProject />
  const total = list.data?.pages[0]?.total ?? 0

  return (
    <>
      <PageHeader title="HTTP History" subtitle={`${formatNumber(total)} proxied exchanges (newest first, live)`}
        actions={<Button size="sm" variant="ghost" className="text-bad hover:text-bad" onClick={() => setConfirmClear(true)} disabled={!total}><Trash2 /> Clear</Button>} />
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-panel px-3 py-2">
        <div className="relative w-72">
          <Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-faint" />
          <Input className="h-7 pl-7 font-mono" placeholder="URL contains…" value={search} onChange={(e) => { setSearch(e.target.value) }} aria-label="Search URL" />
        </div>
        <Select className="h-7 w-56 font-mono text-[11.5px]" value={host} onChange={(e) => { setHost(e.target.value) }} aria-label="Host">
          <option value="">All hosts</option>
          {hosts.data?.map((h) => <option key={h} value={h}>{h}</option>)}
        </Select>
        <Select className="h-7 w-28" value={status} onChange={(e) => { setStatus(e.target.value) }} aria-label="Status">
          <option value="">Any status</option>
          {['2xx', '3xx', '4xx', '5xx'].map((s) => <option key={s} value={s}>{s}</option>)}
        </Select>
        <Select className="h-7 w-32" value={inScope} onChange={(e) => { setInScope(e.target.value) }} aria-label="Scope">
          <option value="">In + out of scope</option>
          <option value="true">In scope</option>
          <option value="false">Out of scope</option>
        </Select>
        {FLAGS.map((f) => (
          <button key={f} aria-pressed={flags.includes(f)} onClick={() => { setFlags(flags.includes(f) ? flags.filter((x) => x !== f) : [...flags, f]) }}
            className={cn('h-6 rounded border px-1.5 text-[11px]', flags.includes(f) ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line-strong text-muted hover:text-fg')}>
            {f}
          </button>
        ))}
        <ExtExcludeFilter value={extExclude} onChange={setExtExclude} />
        <Input className="h-7 w-40 font-mono text-[11.5px]" placeholder="exclude status: 404, 3xx" value={statusExclude} onChange={(e) => setStatusExclude(e.target.value)} aria-label="Exclude status codes" />
      </div>

      <SplitPane id="history.list" direction="vertical" initial={45} min={12} max={88} className="flex-1">
        <>
        <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto">
          {list.error ? <ErrorState error={list.error} retry={() => list.refetch()} />
            : list.isLoading ? <div className="space-y-1 p-3">{Array.from({ length: 10 }).map((_, i) => <Skeleton key={i} className="h-6" />)}</div>
            : !items.length ? (
              <EmptyState icon={<History />} title="No proxied traffic yet"
                action={<Button asChild size="sm"><Link to="/proxy">Open proxy settings</Link></Button>}>
                Start the proxy, point a browser at it and browse the target. Requests appear here live.
              </EmptyState>
            ) : (
              <table className="w-full table-fixed text-[12px]">
                <thead className="sticky top-0 z-10 bg-panel-2 text-left text-[10.5px] uppercase tracking-wider text-faint">
                  <tr className="h-7 border-b border-line">
                    <th className="w-20 px-2">Time</th><th className="w-16 px-2">Method</th><th className="w-48 px-2">Host</th><th className="px-2">Path</th>
                    <th className="w-16 px-2">Status</th><th className="w-20 px-2 text-right">Size</th><th className="w-20 px-2 text-right">Time</th><th className="w-48 px-2">Flags</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((e) => {
                    let path = e.url
                    try { const u = new URL(e.url); path = u.pathname + u.search } catch { /* keep */ }
                    return (
                      <tr key={e.id} onClick={() => setSelected(e.id)}
                        onContextMenu={(ev) => { setSelected(e.id); rowMenu.open(ev, sendActions(rowSource(e.id, `${e.method} ${path}`, e.tunneled))) }} tabIndex={0}
                        onKeyDown={(k) => { if (handleSendShortcut(k, () => sendActions(rowSource(e.id, `${e.method} ${path}`, e.tunneled)))) return; if (k.key === 'Enter') setSelected(e.id) }}
                        className={cn('h-7 cursor-pointer border-b border-line/60', e.id === selected ? 'bg-accent/10' : 'hover:bg-panel-2', !e.in_scope && 'opacity-60')}>
                        <td className="px-2 font-mono text-[11px] text-faint">{new Date(e.created_at).toLocaleTimeString()}</td>
                        <td className="px-2"><MethodLabel method={e.method} /></td>
                        <td className="truncate px-2 font-mono text-[11px] text-muted" title={e.host}>{e.tls && <Lock className="mr-1 inline size-3 text-ok/70" />}{e.host}</td>
                        <td className="truncate px-2 font-mono text-[11.5px]" title={e.url}>{e.tunneled ? <span className="text-faint">(encrypted tunnel)</span> : path}</td>
                        <td className="px-2"><StatusBadge status={e.status} error={e.error} /></td>
                        <td className="px-2 text-right font-mono text-[11px] text-muted tabular">{formatBytes(e.response_size)}</td>
                        <td className="px-2 text-right font-mono text-[11px] text-muted tabular">{formatMs(e.duration_ms)}</td>
                        <td className="truncate px-2">
                          <span className="flex gap-1">
                            {e.in_scope && <Badge tone="accent">scope</Badge>}
                            {e.source === 'replay' && <Badge tone="info">replay</Badge>}
                            {e.intercepted && <Badge tone="warn">held</Badge>}
                            {e.modified && <Badge tone="redirect">edited</Badge>}
                            {e.error && <Badge tone="bad" title={e.error}>error</Badge>}
                          </span>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}
          {!!items.length && (
            <InfiniteSentinel hasMore={!!list.hasNextPage} loading={list.isFetchingNextPage} onLoadMore={() => list.fetchNextPage()} root={scrollRef.current} />
          )}
        </div>
        <div className="flex h-7 shrink-0 items-center gap-3 border-t border-line bg-panel px-3 text-[11.5px] text-muted">
          <span className="tabular">{total ? `${formatNumber(items.length)} of ${formatNumber(total)} shown` : '0 results'}</span>
          {list.isFetching && !list.isFetchingNextPage && <span className="text-faint">updating…</span>}
        </div>
        </>
        {selected && <div className="min-h-0 flex-1 bg-panel"><HistoryDetailPanel id={selected} onClose={() => setSelected('')} onReplayed={setSelected} /></div>}
      </SplitPane>
      {rowMenu.element}

      <Dialog open={confirmClear} onOpenChange={setConfirmClear} title="Clear HTTP history?"
        description="Permanently deletes all proxied exchanges of this project. Endpoints and observations in the Endpoint Explorer are kept. This cannot be undone.">
        {clear.error && <p className="mb-2 text-[12px] text-bad">{clear.error.message}</p>}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setConfirmClear(false)}>Cancel</Button>
          <Button variant="danger" loading={clear.isPending} onClick={() => clear.mutate()}>Delete history</Button>
        </div>
      </Dialog>
    </>
  )
}

function headersText(h: Record<string, string[]> | null | undefined) {
  return Object.entries(h ?? {}).sort(([a], [b]) => a.localeCompare(b)).flatMap(([k, vs]) => vs.map((v) => `${k}: ${v}`)).join('\n')
}

function bodyText(b: HistoryBody) {
  return b.encoding === 'text' ? b.data : `[binary body, ${Math.round((b.data.length * 3) / 4)} bytes, base64]\n${b.data}`
}

function HistoryDetailPanel({ id, onClose, onReplayed }: { id: string; onClose: () => void; onReplayed: (id: string) => void }) {
  const qc = useQueryClient()
  const d = useQuery({ queryKey: ['history-entry', id], queryFn: () => api.getHistory(id) })
  const toRepeater = useSendToRepeater()
  const toReport = useAddToReport()
  const sendActions = useSendActions()
  const [raw, setRaw] = useState<string | null>(null)
  const replay = useMutation({
    mutationFn: (r: HistoryDetail) => api.replayHistory(r.id, raw !== null && raw !== r.raw_request ? raw : undefined),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['history'] })
      setRaw(null)
      onReplayed(res.id)
    },
  })
  if (d.isLoading) return <div className="flex h-full items-center justify-center"><Spinner /></div>
  if (d.error) return <ErrorState error={d.error} />
  const e = d.data!
  const reqText = e.tunneled ? '(encrypted CONNECT tunnel: enable HTTPS inspection to see contents)'
    : `${e.method} ${e.url} HTTP/1.1\n${headersText(e.request_headers)}\n\n${bodyText(e.request_body)}`
  let path = e.url
  try { const u = new URL(e.url); path = u.pathname + u.search } catch { /* keep */ }
  const asItem = { tabId: '', runId: '', item: { label: `History · ${e.method} ${path}`, run: historyToRun(e) } }
  const actions = sendActions({ repeater: e.raw_request ? { from_history: e.id } : undefined, intruder: e.tunneled ? undefined : { from_history: e.id }, compare: e.tunneled ? undefined : asItem })
  const editedActions = sendActions({
    repeater: () => ({ raw: raw ?? e.raw_request ?? '' }),
    compare: () => ({ tabId: '', runId: '', item: { label: `History (edited) · ${e.method} ${path}`, run: { ...historyToRun(e), raw_request: raw ?? e.raw_request ?? '' } } }),
    part: 'request',
  })
  const respText = e.status ? `HTTP ${e.status}\n${headersText(e.response_headers)}\n\n` : e.error ? `No response: ${e.error}\n` : ''

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex h-9 shrink-0 items-center gap-2 border-b border-line px-3">
        <MethodLabel method={e.method} />
        <span className="truncate font-mono text-[12px]" title={e.url}>{e.url}</span>
        <StatusBadge status={e.status} error={e.error} />
        {e.endpoint_id && <Button asChild size="xs" variant="ghost"><Link to="/endpoints"><ExternalLink /> In Endpoint Explorer</Link></Button>}
        <Button size="xs" variant="secondary" disabled={!e.raw_request} loading={toRepeater.isPending}
          title={e.raw_request ? 'Open this request in a new Repeater tab' : 'Tunnelled or truncated requests cannot be repeated'}
          onClick={() => toRepeater.mutate({ from_history: e.id })}><Repeat /> Send to Repeater</Button>
        <Button size="xs" variant="secondary" disabled={e.tunneled} loading={toReport.isPending} title="Create a finding with this exchange as evidence"
          onClick={() => toReport.mutate({ from_history: e.id })}><FileText /> Add to report</Button>
        {(toRepeater.error ?? toReport.error) && <span className="text-[11px] text-bad">{(toRepeater.error ?? toReport.error)?.message}</span>}
        <Button variant="ghost" size="icon" className="ml-auto" onClick={onClose} aria-label="Close"><X /></Button>
      </div>
      <Tabs defaultValue="response" className="flex min-h-0 flex-1 flex-col">
        <TabsList>
          <TabsTrigger value="request">Request</TabsTrigger>
          <TabsTrigger value="response">Response</TabsTrigger>
          <TabsTrigger value="preview" disabled={e.tunneled || !isPreviewable(e.content_type)}>Preview</TabsTrigger>
          <TabsTrigger value="replay" disabled={!e.raw_request}>Replay</TabsTrigger>
        </TabsList>
        <TabsContent value="request" className="flex flex-col">
          {e.request_body.truncated && <p className="px-3 py-1 text-[11px] text-warn">Request body truncated at the retention limit.</p>}
          <div className="min-h-60 flex-1"><CodeView value={reqText} language="plaintext" actions={actions} /></div>
        </TabsContent>
        <TabsContent value="response" className="flex flex-col">
          {e.response_body.truncated && <p className="px-3 py-1 text-[11px] text-warn">Response body truncated at the retention limit.</p>}
          <SplitPane id="history.response" direction="vertical" initial={28} min={6} max={80} className="min-h-60 flex-1">
            <ContextMenuArea items={actions} className="min-h-0 flex-1 overflow-auto">
              <pre className="px-3 py-2 font-mono text-[11px] text-muted">{respText || '—'}</pre>
            </ContextMenuArea>
            <div className="min-h-0 flex-1">
              <CodeView value={e.response_body.encoding === 'text' ? e.response_body.data : bodyText(e.response_body)} language={languageFor(e.content_type)} actions={actions} />
            </div>
          </SplitPane>
        </TabsContent>
        <TabsContent value="preview" className="flex min-h-60 flex-1 flex-col">
          <ResponsePreview body={e.response_body.encoding === 'text' ? e.response_body.data : null} contentType={e.content_type} url={e.url} />
        </TabsContent>
        <TabsContent value="replay" className="flex flex-col">
          <div className="flex items-center gap-2 border-b border-line px-3 py-1.5 text-[11.5px] text-muted">
            Edit the raw request and send it again. The result is added to history as a replay.
            {replay.error && <span className="text-bad">{replay.error.message}</span>}
            <Button size="sm" className="ml-auto" loading={replay.isPending} onClick={() => replay.mutate(e)}><Send /> Send</Button>
          </div>
          <div className="min-h-60 flex-1"><CodeView key={e.id} value={raw ?? e.raw_request ?? ''} language="plaintext" onChange={setRaw} actions={editedActions} /></div>
        </TabsContent>
      </Tabs>
    </div>
  )
}
