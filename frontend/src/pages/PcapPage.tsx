import { useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import {
  Activity, AlertTriangle, ArrowRight, Download, Eye, EyeOff, FileDigit, Filter, Globe, KeyRound, ListTree, Network, Radar,
  Server, ShieldAlert, Trash2, Upload, Waypoints, GitBranch, X, Info, Clock, Layers, Circle, Library, Radio,
} from 'lucide-react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { NoProject, PageHeader } from '@/pages/common'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorState, Input, Spinner, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui'
import { useDeletePcap, useLiveList, usePcap, usePcapList, usePcapTraffic, useUploadPcap } from '@/lib/queries'
import { useAppStore } from '@/store/app'
import { api } from '@/lib/api'
import { cn, formatBytes, relativeTime } from '@/lib/utils'
import type { LiveInfo, PcapCapture, PcapFlow, PcapHost, PcapInsight, PcapPkt, PcapResult } from '@/lib/pcapTypes'
import { compileFilter, FILTER_EXAMPLES, type FilterCtx } from '@/components/pcap/filter'
import { FAMILY, familyOf, protoColor, SEVERITY_TONE, type Family } from '@/components/pcap/colors'
import { NetworkMap, type MapSelection } from '@/components/pcap/NetworkMap'
import { Ladder } from '@/components/pcap/Ladder'
import { StreamView } from '@/components/pcap/StreamView'
import { PacketList } from '@/components/pcap/PacketList'
import { AppRecordDetail, type AppSel } from '@/components/pcap/AppRecordDetail'
import { SplitPane } from '@/components/layout/Resizable'
import { LiveStartCard, LiveSession } from '@/components/pcap/Live'

type WsTab = { kind: 'cap' | 'live'; id: string; name: string }
type Upload = { key: number; name: string; status: 'queued' | 'busy' | 'done' | 'error'; error?: string }
const tabKey = (t: { kind: string; id: string }) => `${t.kind}:${t.id}`
const CAP_ACCEPT = '.pcap,.pcapng,.cap,.dmp'

function loadTabs(projectId: string): { tabs: WsTab[]; active: string } {
  try {
    const v = JSON.parse(localStorage.getItem(`wsw.pcapTabs.${projectId}`) ?? '')
    if (Array.isArray(v?.tabs)) return { tabs: v.tabs, active: typeof v.active === 'string' ? v.active : 'home' }
  } catch { /* ignore */ }
  return { tabs: [], active: 'home' }
}

export function PcapPage() {
  const projectId = useAppStore((s) => s.projectId)
  if (!projectId) return <NoProject />
  return <Workspace key={projectId} projectId={projectId} />
}

function Workspace({ projectId }: { projectId: string }) {
  const list = usePcapList(projectId)
  const live = useLiveList(projectId)
  const upload = useUploadPcap(projectId)
  const del = useDeletePcap(projectId)
  const qc = useQueryClient()
  const [{ tabs, active }, setWs] = useState(() => loadTabs(projectId))
  const [uploads, setUploads] = useState<Upload[]>([])
  const [dragging, setDragging] = useState(false)
  const fileRef = useRef<HTMLInputElement>(null)
  const pruned = useRef({ cap: false, live: false })
  const queue = useRef(Promise.resolve())
  const seq = useRef(0)

  useEffect(() => {
    try { localStorage.setItem(`wsw.pcapTabs.${projectId}`, JSON.stringify({ tabs, active })) } catch { /* ignore */ }
  }, [projectId, tabs, active])

  // Drop tabs whose capture / live session no longer exists (first load only).
  useEffect(() => {
    if (list.data && !pruned.current.cap) {
      pruned.current.cap = true
      const ids = new Set(list.data.map((c) => c.id))
      setWs((w) => ({ ...w, tabs: w.tabs.filter((t) => t.kind !== 'cap' || ids.has(t.id)) }))
    }
  }, [list.data])
  useEffect(() => {
    if (live.data && !pruned.current.live) {
      pruned.current.live = true
      const ids = new Set(live.data.map((l) => l.id))
      setWs((w) => ({ ...w, tabs: w.tabs.filter((t) => t.kind !== 'live' || ids.has(t.id)) }))
    }
  }, [live.data])

  const activeKey = active === 'home' || tabs.some((t) => tabKey(t) === active) ? active : 'home'
  const open = (t: WsTab, focus = true) => setWs((w) => ({
    tabs: w.tabs.some((x) => tabKey(x) === tabKey(t)) ? w.tabs : [...w.tabs, t],
    active: focus ? tabKey(t) : w.active,
  }))
  const close = (key: string) => setWs((w) => {
    const i = w.tabs.findIndex((t) => tabKey(t) === key)
    const tabs = w.tabs.filter((t) => tabKey(t) !== key)
    let active = w.active
    if (active === key) active = tabs[Math.min(i, tabs.length - 1)] ? tabKey(tabs[Math.min(i, tabs.length - 1)]) : 'home'
    return { tabs, active }
  })
  const replace = (key: string, t: WsTab) => setWs((w) => ({
    tabs: w.tabs.some((x) => tabKey(x) === tabKey(t)) ? w.tabs.filter((x) => tabKey(x) !== key) : w.tabs.map((x) => (tabKey(x) === key ? t : x)),
    active: w.active === key ? tabKey(t) : w.active,
  }))
  const setActive = (a: string) => setWs((w) => ({ ...w, active: a }))

  const pickFiles = (files: FileList | File[] | null | undefined) => {
    const arr = Array.from(files ?? [])
    if (fileRef.current) fileRef.current.value = ''
    if (!arr.length) return
    const focusFirst = arr.length === 1
    for (const f of arr) {
      const key = ++seq.current
      setUploads((u) => [...u.filter((x) => x.status !== 'done'), { key, name: f.name, status: 'queued' }])
      queue.current = queue.current.then(async () => {
        setUploads((u) => u.map((x) => (x.key === key ? { ...x, status: 'busy' } : x)))
        try {
          const c = await upload.mutateAsync(f)
          setUploads((u) => u.map((x) => (x.key === key ? { ...x, status: 'done' } : x)))
          open({ kind: 'cap', id: c.id, name: c.file_name }, focusFirst)
        } catch (e) {
          setUploads((u) => u.map((x) => (x.key === key ? { ...x, status: 'error', error: (e as Error).message } : x)))
        }
      })
    }
  }

  const deleteCap = (id: string) => {
    del.mutate(id)
    close(`cap:${id}`)
  }

  const items = list.data ?? []
  const sessions = live.data ?? []
  const busyUploads = uploads.filter((u) => u.status === 'queued' || u.status === 'busy').length

  return (
    <div className="relative flex h-full flex-col"
      onDragOver={(e) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); setDragging(true) } }}
      onDragLeave={(e) => { if (e.currentTarget === e.target) setDragging(false) }}
      onDrop={(e) => { e.preventDefault(); setDragging(false); pickFiles(e.dataTransfer.files) }}>
      <PageHeader
        title="Packet Analyzer"
        subtitle="Open several pcap/pcapng captures side by side or record live from a server interface; dissect, map and hunt threats."
        actions={
          <>
            <input ref={fileRef} type="file" multiple accept={CAP_ACCEPT} className="hidden" onChange={(e) => pickFiles(e.target.files)} />
            <Button variant="secondary" onClick={() => setActive('home')}><Radio className="text-bad" /> Live capture</Button>
            <Button onClick={() => fileRef.current?.click()}>
              {busyUploads ? <Spinner className="size-3.5" /> : <Upload />} Import captures
            </Button>
          </>
        }
      />
      <div className="flex items-stretch gap-0.5 overflow-x-auto border-b border-line bg-panel px-2 pt-1">
        <WsTabButton active={activeKey === 'home'} onClick={() => setActive('home')} icon={<Library className="size-3.5" />}
          label="Captures" extra={items.length ? String(items.length) : undefined} />
        {tabs.map((t) => {
          const k = tabKey(t)
          const sess = t.kind === 'live' ? sessions.find((s) => s.id === t.id) : undefined
          return (
            <WsTabButton key={k} active={activeKey === k} onClick={() => setActive(k)} onClose={() => close(k)} title={t.name}
              icon={t.kind === 'live'
                ? <Circle className={cn('size-2.5 fill-current text-bad', (!sess || sess.status === 'running') && 'animate-pulse')} />
                : <FileDigit className="size-3.5" />}
              label={t.name} />
          )
        })}
      </div>
      <div className="min-h-0 flex-1 overflow-hidden">
        <div className={cn('h-full overflow-auto', activeKey !== 'home' && 'hidden')}>
          <Home projectId={projectId} items={items} sessions={sessions} loading={list.isLoading} error={list.error}
            uploads={uploads} openKeys={new Set(tabs.map(tabKey))} onFiles={pickFiles}
            onClearUploads={() => setUploads((u) => u.filter((x) => x.status === 'queued' || x.status === 'busy'))}
            onOpen={(c) => open({ kind: 'cap', id: c.id, name: c.file_name })}
            onOpenLive={(l) => open({ kind: 'live', id: l.id, name: l.name })}
            onDelete={deleteCap}
            onStarted={(l) => { qc.invalidateQueries({ queryKey: ['live', projectId] }); open({ kind: 'live', id: l.id, name: l.name }) }} />
        </div>
        {tabs.map((t) => {
          const k = tabKey(t)
          return (
            <div key={k} className={cn('h-full', activeKey !== k && 'hidden')}>
              {t.kind === 'cap'
                ? <CaptureView id={t.id} onDelete={() => deleteCap(t.id)} />
                : <LiveSession id={t.id} active={activeKey === k}
                    onCapture={(c, final) => final ? replace(k, { kind: 'cap', id: c.id, name: c.name }) : open({ kind: 'cap', id: c.id, name: c.name })}
                    onClose={() => close(k)} />}
            </div>
          )
        })}
      </div>
      {dragging && (
        <div className="pointer-events-none absolute inset-0 z-50 grid place-items-center bg-bg/70 backdrop-blur-sm">
          <div className="rounded-xl border-2 border-dashed border-accent bg-accent/5 px-10 py-8 text-[13px] text-fg">
            <Upload className="mx-auto mb-2 size-6 text-accent" /> Drop captures to analyse — each opens in its own tab
          </div>
        </div>
      )}
    </div>
  )
}

function WsTabButton({ active, onClick, onClose, icon, label, extra, title }: {
  active: boolean; onClick: () => void; onClose?: () => void; icon: React.ReactNode; label: string; extra?: string; title?: string
}) {
  return (
    <div role="tab" aria-selected={active} title={title} onClick={onClick}
      onMouseDown={(e) => { if (e.button === 1 && onClose) { e.preventDefault(); onClose() } }}
      className={cn('group flex max-w-[240px] shrink-0 cursor-pointer items-center gap-1.5 rounded-t-md border border-b-0 px-2.5 py-1.5 text-[12px]',
        active ? 'border-line bg-bg text-fg' : 'border-transparent text-muted hover:bg-elevated hover:text-fg')}>
      {icon}
      <span className="truncate">{label}</span>
      {extra && <span className="text-[10.5px] text-faint">{extra}</span>}
      {onClose && (
        <button aria-label={`Close ${label}`} onClick={(e) => { e.stopPropagation(); onClose() }}
          className={cn('-mr-1 rounded p-0.5 text-faint hover:bg-line hover:text-fg', !active && 'opacity-0 group-hover:opacity-100')}>
          <X className="size-3" />
        </button>
      )}
    </div>
  )
}

function Home({ projectId, items, sessions, loading, error, uploads, openKeys, onFiles, onClearUploads, onOpen, onOpenLive, onDelete, onStarted }: {
  projectId: string
  items: PcapCapture[]
  sessions: LiveInfo[]
  loading: boolean
  error: unknown
  uploads: Upload[]
  openKeys: Set<string>
  onFiles: (f: FileList | null) => void
  onClearUploads: () => void
  onOpen: (c: PcapCapture) => void
  onOpenLive: (l: LiveInfo) => void
  onDelete: (id: string) => void
  onStarted: (l: LiveInfo) => void
}) {
  return (
    <div className="grid gap-4 p-4 xl:grid-cols-[minmax(0,1fr)_380px]">
      <div className="flex min-w-0 flex-col gap-4">
        <Dropzone onFiles={onFiles} busy={uploads.some((u) => u.status === 'busy')} />
        {uploads.length > 0 && (
          <Card>
            <CardHeader title="Imports" icon={<Upload className="size-4" />}
              actions={uploads.some((u) => u.status === 'done' || u.status === 'error') && <Button variant="ghost" size="xs" onClick={onClearUploads}>Clear</Button>} />
            <div className="flex flex-col divide-y divide-line">
              {uploads.map((u) => (
                <div key={u.key} className="flex items-center gap-2 px-3 py-1.5 text-[12px]">
                  {u.status === 'busy' ? <Spinner className="size-3.5" /> : u.status === 'error' ? <AlertTriangle className="size-3.5 text-bad" />
                    : u.status === 'done' ? <FileDigit className="size-3.5 text-ok" /> : <Clock className="size-3.5 text-faint" />}
                  <span className="truncate">{u.name}</span>
                  <span className={cn('ml-auto shrink-0 text-[11px]', u.status === 'error' ? 'text-bad' : 'text-faint')}>
                    {u.status === 'busy' ? 'uploading & analysing…' : u.status === 'error' ? u.error : u.status}
                  </span>
                </div>
              ))}
            </div>
          </Card>
        )}
        {sessions.length > 0 && (
          <Card>
            <CardHeader title="Live sessions" icon={<Radio className="size-4 text-bad" />} />
            <div className="flex flex-col divide-y divide-line">
              {sessions.map((l) => (
                <button key={l.id} onClick={() => onOpenLive(l)} className="flex items-center gap-3 px-3 py-2 text-left text-[12px] hover:bg-elevated">
                  <Circle className={cn('size-2.5 fill-current', l.status === 'running' ? 'animate-pulse text-bad' : l.status === 'error' ? 'text-bad' : 'text-faint')} />
                  <span className="truncate font-medium">{l.name}</span>
                  <span className="font-mono text-faint">{l.options.iface}</span>
                  <span className="ml-auto shrink-0 text-faint">{l.packets.toLocaleString()} pkts · {formatBytes(l.bytes)} · {l.status}</span>
                  {openKeys.has(`live:${l.id}`) && <Badge>open</Badge>}
                </button>
              ))}
            </div>
          </Card>
        )}
        <Card>
          <CardHeader title="Stored captures" icon={<Layers className="size-4" />}
            actions={<span className="text-[11px] text-faint">click to open in a tab · several can be open at once</span>} />
          {loading ? <div className="p-4"><Spinner /></div> : error ? <div className="p-4"><ErrorState error={error} /></div> : items.length === 0 ? (
            <p className="p-4 text-[12px] text-muted">No captures yet. Import a file or start a live capture.</p>
          ) : (
            <table className="w-full table-fixed text-[12px]">
              <thead className="text-left text-[10.5px] uppercase tracking-wide text-faint">
                <tr className="border-b border-line">
                  <th className="px-3 py-1.5 font-medium">File</th>
                  <th className="w-20 px-3 py-1.5 text-right font-medium">Packets</th>
                  <th className="w-20 px-3 py-1.5 text-right font-medium">Size</th>
                  <th className="w-10" />
                </tr>
              </thead>
              <tbody>
                {items.map((c) => (
                  <tr key={c.id} onClick={() => onOpen(c)} className="cursor-pointer border-b border-line/50 hover:bg-elevated">
                    <td className="px-3 py-1.5" title={c.file_name}>
                      <span className="flex min-w-0 items-center gap-1.5">
                        <FileDigit className="size-3.5 shrink-0 text-muted" />
                        <span className="truncate">{c.file_name}</span>
                        {openKeys.has(`cap:${c.id}`) && <Badge className="shrink-0">open</Badge>}
                      </span>
                      <span className="block pl-5 text-[11px] text-faint">{c.duration.toFixed(1)}s · added {relativeTime(c.created_at)}</span>
                    </td>
                    <td className="px-3 py-1.5 text-right font-mono">{c.packets.toLocaleString()}</td>
                    <td className="px-3 py-1.5 text-right font-mono text-muted">{formatBytes(c.size_bytes)}</td>
                    <td className="px-1">
                      <Button variant="ghost" size="icon" title="Delete capture"
                        onClick={(e) => { e.stopPropagation(); if (confirm(`Delete ${c.file_name}? This cannot be undone.`)) onDelete(c.id) }}>
                        <Trash2 />
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
      <div className="flex flex-col gap-4">
        <LiveStartCard projectId={projectId} onStarted={onStarted} />
      </div>
    </div>
  )
}

function Dropzone({ onFiles, busy }: { onFiles: (f: FileList | null) => void; busy: boolean }) {
  return (
    <label className="flex cursor-pointer items-center gap-4 rounded-xl border-2 border-dashed border-line-strong p-6 transition-colors hover:border-accent/50">
      <input type="file" multiple accept={CAP_ACCEPT} className="hidden" onChange={(e) => { onFiles(e.target.files); e.target.value = '' }} />
      <div className="grid size-12 shrink-0 place-items-center rounded-full bg-accent/10 text-accent">{busy ? <Spinner /> : <Network className="size-6" />}</div>
      <div>
        <p className="text-[13px] font-medium text-fg">Drop one or more .pcap / .pcapng files anywhere, or click to choose</p>
        <p className="mt-1 text-[12px] text-muted">
          Captured with tcpdump, Wireshark, dumpcap or a phone. Parsed on the server in pure Go — Ethernet, Linux cooked, raw IP and
          loopback; IPv4/IPv6, TCP/UDP/ICMP, DNS, HTTP, TLS (SNI, JA3/JA3S), DHCP, ARP and more. Up to 1 GB each; every file opens in its own tab.
        </p>
      </div>
    </label>
  )
}

// ---------------------------------------------------------------------------

type TabKey = 'overview' | 'map' | 'packets' | 'flows' | 'hosts' | 'app' | 'creds'

function CaptureView({ id, onDelete }: { id: string; onDelete: () => void }) {
  const cap = usePcap(id)
  const traffic = usePcapTraffic(id)
  if (cap.isLoading || traffic.isLoading) {
    return <div className="flex items-center gap-2 p-6 text-[12px] text-muted"><Spinner /> Loading capture…</div>
  }
  if (cap.error) return <div className="p-6"><ErrorState error={cap.error} /></div>
  if (traffic.error) return <div className="p-6"><ErrorState error={traffic.error} /></div>
  const c = cap.data
  const res = c?.result
  if (!c || !res) return <EmptyState title="No result" />
  return <Analysis capture={c} res={res} flows={traffic.data?.flows ?? []} packets={traffic.data?.packets ?? []} onDelete={onDelete} />
}

function Analysis({ capture, res, flows, packets, onDelete }: { capture: PcapCapture; res: PcapResult; flows: PcapFlow[]; packets: PcapPkt[]; onDelete: () => void }) {
  const hosts = useMemo(() => res.hosts ?? [], [res])
  const ctx: FilterCtx = useMemo(() => ({ hosts, flows }), [hosts, flows])
  const notify = useAppStore((s) => s.notify)
  const [tab, setTab] = useState<TabKey>('overview')
  const [filterText, setFilterText] = useState('')
  const deferred = useDeferredValue(filterText)
  const [frame, setFrame] = useState(0)
  const [flowSel, setFlowSel] = useState<{ id: number; view: 'ladder' | 'stream' } | null>(null)
  const [mapSel, setMapSel] = useState<MapSelection>({})
  const [exporting, setExporting] = useState(false)

  const compiled = useMemo(() => {
    try { return { pred: compileFilter(deferred), err: '' } } catch (e) { return { pred: null, err: (e as Error).message } }
  }, [deferred])

  const { visible, rows } = useMemo(() => {
    const pred = compiled.pred
    if (!pred) return { visible: null as Uint8Array | null, rows: packets.map((_, i) => i) }
    const v = new Uint8Array(packets.length)
    const r: number[] = []
    for (let i = 0; i < packets.length; i++) if (pred(packets[i], ctx)) { v[i] = 1; r.push(i) }
    return { visible: v, rows: r }
  }, [compiled, packets, ctx])

  const applyFilter = (f: string) => setFilterText(f)
  const openFlow = (fid: number, view: 'ladder' | 'stream') => { setFlowSel({ id: fid, view }); setTab('flows') }
  const focusInsight = (ins: PcapInsight) => {
    if (ins.flows?.length) applyFilter(`flow in {${ins.flows.join(',')}}`)
    else if (ins.packets?.length) applyFilter(`frame in {${ins.packets.join(',')}}`)
    else if (ins.hosts?.length) applyFilter(`host.id in {${ins.hosts.join(',')}}`)
    setTab(ins.flows?.length || ins.hosts?.length ? 'map' : 'packets')
  }

  const exportFiltered = async () => {
    setExporting(true)
    try {
      const frames = rows.map((i) => packets[i].i)
      const blob = await api.exportPcap(capture.id, frames, capture.file_name.replace(/\.(pcapng|pcap|cap)$/i, '') + (compiled.pred ? '-filtered' : ''))
      const a = document.createElement('a')
      a.href = URL.createObjectURL(blob)
      a.download = capture.file_name.replace(/\.(pcapng|pcap|cap)$/i, '') + (compiled.pred ? '-filtered' : '') + '.pcap'
      a.click()
      setTimeout(() => URL.revokeObjectURL(a.href), 2000)
    } catch (e) {
      notify({ text: `Export failed: ${(e as Error).message}`, tone: 'bad' })
    } finally {
      setExporting(false)
    }
  }

  const creds = res.credentials ?? []
  const insights = res.insights ?? []
  const highs = insights.filter((i) => i.severity === 'high').length

  return (
    <Tabs value={tab} onValueChange={(v) => setTab(v as TabKey)} className="flex h-full flex-col">
      <div className="flex items-center gap-3 overflow-x-auto border-b border-line bg-panel px-3">
        <TabsList className="shrink-0 whitespace-nowrap border-0 bg-transparent">
          <TabsTrigger value="overview"><Radar className="mr-1 inline size-3.5" />Overview {highs > 0 && <Badge tone="bad" className="ml-1">{highs}</Badge>}</TabsTrigger>
          <TabsTrigger value="map"><Network className="mr-1 inline size-3.5" />Network map</TabsTrigger>
          <TabsTrigger value="packets"><ListTree className="mr-1 inline size-3.5" />Packets</TabsTrigger>
          <TabsTrigger value="flows"><Waypoints className="mr-1 inline size-3.5" />Conversations</TabsTrigger>
          <TabsTrigger value="hosts"><Server className="mr-1 inline size-3.5" />Hosts</TabsTrigger>
          <TabsTrigger value="app"><Globe className="mr-1 inline size-3.5" />DNS · HTTP · TLS</TabsTrigger>
          <TabsTrigger value="creds"><KeyRound className="mr-1 inline size-3.5" />Credentials {creds.length > 0 && <Badge tone="bad" className="ml-1">{creds.length}</Badge>}</TabsTrigger>
        </TabsList>
        <div className="ml-auto flex shrink-0 items-center gap-2 text-[11px] text-faint">
          <span className="font-mono">{formatBytes(capture.size_bytes)}</span>
          <span title={capture.sha256} className="font-mono">sha256:{capture.sha256.slice(0, 10)}…</span>
          <Button variant="ghost" size="icon" title="Delete capture" onClick={onDelete}><Trash2 /></Button>
        </div>
      </div>

      {tab !== 'overview' && tab !== 'creds' && tab !== 'hosts' && tab !== 'app' && (
        <FilterBar value={filterText} onChange={setFilterText} error={compiled.err} matched={rows.length} total={packets.length}
          onExport={exportFiltered} exporting={exporting} />
      )}

      <div className="min-h-0 flex-1 overflow-hidden">
        <TabsContent value="overview" className="m-0 h-full overflow-auto">
          <Overview res={res} flows={flows} packets={packets} hosts={hosts} onInsight={focusInsight}
            onFilter={(f) => { applyFilter(f); setTab('packets') }} onFlow={(f) => openFlow(f, 'ladder')} />
        </TabsContent>
        <TabsContent value="map" className="m-0 h-full overflow-hidden" forceMount hidden={tab !== 'map'}>
          {tab === 'map' && (
            <div className="flex h-full">
              <div className="min-w-0 flex-1">
                <NetworkMap hosts={hosts} flows={flows} packets={packets} visible={visible} duration={res.duration} selection={mapSel} onSelect={setMapSel} />
              </div>
              {(mapSel.host !== undefined || mapSel.pair) && (
                <SelectionPanel sel={mapSel} hosts={hosts} flows={flows} onClose={() => setMapSel({})}
                  onFilter={(f) => applyFilter(f)} onFlow={(f, v) => openFlow(f, v)} />
              )}
            </div>
          )}
        </TabsContent>
        <TabsContent value="packets" className="m-0 h-full overflow-hidden">
          <PacketList captureId={capture.id} packets={packets} rows={rows} hosts={hosts} selected={frame} onSelect={setFrame}
            onFollow={(f) => openFlow(f, 'stream')} onLadder={(f) => openFlow(f, 'ladder')} />
        </TabsContent>
        <TabsContent value="flows" className="m-0 h-full overflow-hidden">
          <Conversations captureId={capture.id} flows={flows} hosts={hosts} packets={packets} visible={visible} sel={flowSel} setSel={setFlowSel}
            onPacket={(f) => { setFrame(f); setTab('packets') }} />
        </TabsContent>
        <TabsContent value="hosts" className="m-0 h-full overflow-auto">
          <Hosts hosts={hosts} onMap={(h) => { setMapSel({ host: h }); setTab('map') }} onFilter={(h) => { applyFilter(`ip.addr == ${hosts[h].addr}`); setTab('packets') }} />
        </TabsContent>
        <TabsContent value="app" className="m-0 h-full overflow-hidden">
          <AppRecords captureId={capture.id} res={res} hosts={hosts} packets={packets} onPacket={(f) => { setFrame(f); setTab('packets') }} onFlow={(f) => openFlow(f, 'stream')} />
        </TabsContent>
        <TabsContent value="creds" className="m-0 h-full overflow-auto">
          <Credentials res={res} hosts={hosts} onPacket={(f) => { setFrame(f); setTab('packets') }} onFlow={(f) => openFlow(f, 'stream')} />
        </TabsContent>
      </div>
    </Tabs>
  )
}

function FilterBar({ value, onChange, error, matched, total, onExport, exporting }: {
  value: string; onChange: (v: string) => void; error: string; matched: number; total: number; onExport: () => void; exporting: boolean
}) {
  const [help, setHelp] = useState(false)
  return (
    <div className="relative flex shrink-0 items-center gap-2 border-b border-line bg-panel px-3 py-1.5">
      <Filter className={cn('size-3.5', error ? 'text-bad' : value ? 'text-accent' : 'text-faint')} />
      <Input value={value} onChange={(e) => onChange(e.target.value)} spellCheck={false}
        placeholder="Display filter — e.g.  tcp && port 443   ·   dns || http   ·   ip.addr == 10.0.0.0/8 && !tls   ·   info contains &quot;login&quot;"
        className={cn('h-7 flex-1 font-mono text-[12px]', error ? 'border-bad/60 bg-bad/5' : value ? 'border-accent/50 bg-accent/5' : '')}
        aria-label="Display filter" aria-invalid={!!error} onFocus={() => setHelp(true)} onBlur={() => setTimeout(() => setHelp(false), 150)} />
      {value && <Button size="icon" variant="ghost" onClick={() => onChange('')} aria-label="Clear filter"><X /></Button>}
      <span className={cn('tabular shrink-0 text-[11px]', error ? 'text-bad' : 'text-muted')}>
        {error ? error : `${matched.toLocaleString()} / ${total.toLocaleString()} packets`}
      </span>
      <Button size="sm" variant="secondary" onClick={onExport} disabled={exporting || !!error || matched === 0} title="Download the matching packets as a .pcap">
        {exporting ? <Spinner className="size-3.5" /> : <Download />} Export .pcap
      </Button>
      {help && !value && (
        <div className="absolute left-9 top-9 z-20 w-[min(620px,80vw)] rounded-md border border-line-strong bg-elevated p-2.5 text-[11.5px] shadow-xl shadow-black/40">
          <div className="mb-1 text-faint">Examples (click to use)</div>
          <div className="flex flex-wrap gap-1">
            {FILTER_EXAMPLES.map((ex) => (
              <button key={ex} onMouseDown={(e) => { e.preventDefault(); onChange(ex) }} className="rounded border border-line bg-panel px-1.5 py-0.5 font-mono text-[11px] text-fg hover:border-accent/50">{ex}</button>
            ))}
          </div>
          <div className="mt-2 text-muted">
            Fields: <span className="font-mono">ip.addr ip.src ip.dst host port src.port dst.port len frame time proto info tcp.flags tcp.stream tcp.len scope flow.state</span>.
            Operators: <span className="font-mono">== != &gt; &lt; contains ~ in {'{a,b}'}</span>, combine with <span className="font-mono">and or not ( )</span>.
            Shortcuts: <span className="font-mono">syn rst fin retrans data public broadcast</span> or any protocol name.
          </div>
        </div>
      )}
    </div>
  )
}

// --- Overview ----------------------------------------------------------------

function Stat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="rounded-lg border border-line bg-panel px-3 py-2.5">
      <div className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">{label}</div>
      <div className="tabular mt-0.5 text-[20px] font-semibold leading-tight text-fg">{value}</div>
      {sub && <div className="text-[11px] text-muted">{sub}</div>}
    </div>
  )
}

function fmtDur(s: number) {
  if (s < 1) return `${(s * 1000).toFixed(1)} ms`
  if (s < 120) return `${s.toFixed(2)} s`
  if (s < 7200) return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`
  return `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`
}

const sevIcon = { high: ShieldAlert, medium: AlertTriangle, low: Info, info: Info }

function Overview({ res, flows, packets, hosts, onInsight, onFilter, onFlow }: {
  res: PcapResult; flows: PcapFlow[]; packets: PcapPkt[]; hosts: PcapHost[]
  onInsight: (i: PcapInsight) => void; onFilter: (f: string) => void; onFlow: (f: number) => void
}) {
  const protos = res.protocols ?? []
  const maxP = Math.max(1, ...protos.map((p) => p.bytes))
  const talkers = [...hosts].sort((a, b) => b.bytes_out + b.bytes_in - (a.bytes_out + a.bytes_in)).slice(0, 10)
  const maxT = Math.max(1, ...talkers.map((h) => h.bytes_out + h.bytes_in))
  const topFlows = [...flows].sort((a, b) => b.bytes_ab + b.bytes_ba - (a.bytes_ab + a.bytes_ba)).slice(0, 8)
  const rate = res.duration > 0 ? res.bytes / res.duration : 0
  const insights = res.insights ?? []

  return (
    <div className="space-y-3 p-3">
      <div className="grid grid-cols-2 gap-2 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Packets" value={res.packets.toLocaleString()} sub={res.listed < res.packets ? `${res.listed.toLocaleString()} listed` : res.format} />
        <Stat label="Data" value={formatBytes(res.bytes)} sub={`${formatBytes(rate)}/s average`} />
        <Stat label="Duration" value={fmtDur(res.duration)} sub={new Date(res.start).toLocaleString()} />
        <Stat label="Hosts" value={hosts.length.toLocaleString()} sub={`${hosts.filter((h) => h.scope === 'public').length} on the internet`} />
        <Stat label="Conversations" value={res.flow_count.toLocaleString()} sub={`${flows.filter((f) => f.proto === 'TCP').length} TCP`} />
        <Stat label="Retransmissions" value={res.tcp_retrans.toLocaleString()} sub={(res.link_types ?? []).join(', ')} />
      </div>

      {(res.warnings ?? []).map((w) => (
        <div key={w} className="rounded-md border border-warn/30 bg-warn/10 px-3 py-1.5 text-[12px] text-warn">{w}</div>
      ))}

      <div className="grid gap-3 xl:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader title={`Findings (${insights.length})`} icon={<ShieldAlert />} />
          <div className="max-h-[420px] divide-y divide-line overflow-auto">
            {insights.length === 0 && <p className="p-3 text-[12px] text-muted">Nothing suspicious detected automatically. Explore the map and conversations.</p>}
            {insights.map((ins, i) => {
              const Icon = sevIcon[ins.severity]
              const actionable = !!(ins.flows?.length || ins.packets?.length || ins.hosts?.length)
              return (
                <button key={i} disabled={!actionable} onClick={() => onInsight(ins)}
                  className="flex w-full items-start gap-2.5 px-3 py-2 text-left enabled:hover:bg-elevated disabled:cursor-default">
                  <Icon className={cn('mt-0.5 size-3.5 shrink-0', { high: 'text-bad', medium: 'text-warn', low: 'text-info', info: 'text-faint' }[ins.severity])} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <Badge tone={SEVERITY_TONE[ins.severity]}>{ins.severity}</Badge>
                      <span className="text-[10.5px] uppercase tracking-wider text-faint">{ins.category}</span>
                    </div>
                    <div className="mt-0.5 text-[12.5px] font-medium text-fg">{ins.title}</div>
                    <div className="text-[11.5px] text-muted">{ins.detail}</div>
                  </div>
                  {actionable && <ArrowRight className="mt-1 size-3.5 shrink-0 text-faint" />}
                </button>
              )
            })}
          </div>
        </Card>

        <Card>
          <CardHeader title="Protocols" icon={<Layers />} />
          <div className="max-h-[420px] space-y-1 overflow-auto p-3">
            {protos.map((p) => (
              <button key={p.name} onClick={() => onFilter(p.name.toLowerCase())} className="group grid w-full grid-cols-[110px_1fr_auto] items-center gap-2 text-left text-[11.5px]" title={`Filter: ${p.name}`}>
                <span className="flex items-center gap-1.5 truncate text-fg"><span className="inline-block h-2 w-2 rounded-full" style={{ background: protoColor(p.name) }} />{p.name}</span>
                <span className="h-2.5 rounded-sm bg-line">
                  <span className="block h-full rounded-sm group-hover:opacity-80" style={{ width: `${Math.max(1, (p.bytes / maxP) * 100)}%`, background: protoColor(p.name) }} />
                </span>
                <span className="tabular w-36 text-right text-muted">{p.packets.toLocaleString()} pkts · {formatBytes(p.bytes)}</span>
              </button>
            ))}
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader title="Traffic over time (bytes, by protocol family)" icon={<Activity />} />
        <TimelineChart packets={packets} flows={flows} duration={res.duration} />
      </Card>

      <div className="grid gap-3 xl:grid-cols-2">
        <Card>
          <CardHeader title="Top talkers" icon={<Server />} />
          <div className="space-y-1 p-3">
            {talkers.map((h) => {
              const tot = h.bytes_out + h.bytes_in
              return (
                <button key={h.id} onClick={() => onFilter(`ip.addr == ${h.addr}`)} className="grid w-full grid-cols-[minmax(0,220px)_1fr_auto] items-center gap-2 text-left text-[11.5px]" title="Filter packets for this host">
                  <span className="truncate"><span className="font-mono text-fg">{h.addr}</span> {h.names[0] && <span className="text-faint">{h.names[0]}</span>}</span>
                  <span className="flex h-2.5 overflow-hidden rounded-sm bg-line" style={{ width: `${Math.max(2, (tot / maxT) * 100)}%` }}>
                    <span className="h-full bg-[#3987e5]" style={{ width: `${(h.bytes_out / Math.max(tot, 1)) * 100}%` }} title="sent" />
                    <span className="ml-[2px] h-full flex-1 bg-[#d95926]" title="received" />
                  </span>
                  <span className="tabular w-20 text-right text-muted">{formatBytes(tot)}</span>
                </button>
              )
            })}
            <div className="flex gap-3 pt-1 text-[10.5px] text-faint">
              <span><span className="mr-1 inline-block h-2 w-2 rounded-sm bg-[#3987e5]" />sent</span>
              <span><span className="mr-1 inline-block h-2 w-2 rounded-sm bg-[#d95926]" />received</span>
            </div>
          </div>
        </Card>
        <Card>
          <CardHeader title="Largest conversations" icon={<Waypoints />} />
          <div className="divide-y divide-line">
            {topFlows.map((f) => (
              <button key={f.id} onClick={() => onFlow(f.id)} className="grid w-full grid-cols-[1fr_auto] gap-2 px-3 py-1.5 text-left text-[11.5px] hover:bg-elevated">
                <span className="truncate font-mono">
                  <span className="text-fg">{hosts[f.a]?.addr}</span><span className="text-faint">:{f.ap}</span>
                  <span className="mx-1 text-faint">→</span>
                  <span className="text-fg">{hosts[f.b]?.addr}</span><span className="text-faint">:{f.bp}</span>
                  <span className="ml-2" style={{ color: protoColor(f.app) }}>{f.app}</span>
                  {f.name && <span className="ml-2 text-muted">{f.name}</span>}
                </span>
                <span className="tabular text-muted">{formatBytes(f.bytes_ab + f.bytes_ba)}</span>
              </button>
            ))}
          </div>
        </Card>
      </div>
    </div>
  )
}

function TimelineChart({ packets, flows, duration }: { packets: PcapPkt[]; flows: PcapFlow[]; duration: number }) {
  const { data, fams } = useMemo(() => {
    const bins = 120
    const span = Math.max(duration, 1e-6)
    const rows = Array.from({ length: bins }, (_, i) => ({ t: (i / bins) * span } as Record<string, number>))
    const used = new Set<Family>()
    for (const p of packets) {
      const b = Math.min(bins - 1, Math.floor((p.t / span) * bins))
      const app = p.p === 'TCP' || p.p === 'UDP' ? (p.f >= 0 ? flows[p.f]?.app ?? p.p : p.p) : p.p
      const fam = familyOf(app)
      used.add(fam)
      rows[b][fam] = (rows[b][fam] ?? 0) + p.l
    }
    return { data: rows, fams: FAMILY.filter((f) => used.has(f.key)) }
  }, [packets, flows, duration])
  return (
    <div className="p-3">
      <div className="mb-2 flex flex-wrap gap-3 text-[11px] text-muted">
        {fams.map((f) => <span key={f.key} className="flex items-center gap-1.5"><span className="inline-block h-2 w-2 rounded-sm" style={{ background: f.color }} />{f.label}</span>)}
      </div>
      <div className="h-[200px]">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
            <CartesianGrid stroke="#222834" vertical={false} />
            <XAxis dataKey="t" tickFormatter={(v: number) => fmtDur(v)} stroke="#5c6576" fontSize={10.5} tickLine={false} axisLine={{ stroke: '#2e3542' }} minTickGap={40} />
            <YAxis tickFormatter={(v: number) => formatBytes(v)} stroke="#5c6576" fontSize={10.5} tickLine={false} axisLine={false} width={56} />
            <Tooltip
              contentStyle={{ background: '#1a1f29', border: '1px solid #2e3542', borderRadius: 6, fontSize: 11.5 }}
              labelStyle={{ color: '#8a94a6' }} itemStyle={{ color: '#d7dde8' }}
              labelFormatter={(v) => `t = ${fmtDur(Number(v))}`}
              formatter={(v, name) => [formatBytes(Number(v)), FAMILY.find((f) => f.key === name)?.label ?? String(name)]} />
            {fams.map((f) => (
              <Area key={f.key} type="monotone" dataKey={f.key} stackId="1" stroke={f.color} strokeWidth={1.5} fill={f.color} fillOpacity={0.35} isAnimationActive={false} />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}

// --- Map side panel ----------------------------------------------------------

function SelectionPanel({ sel, hosts, flows, onClose, onFilter, onFlow }: {
  sel: MapSelection; hosts: PcapHost[]; flows: PcapFlow[]; onClose: () => void
  onFilter: (f: string) => void; onFlow: (f: number, v: 'ladder' | 'stream') => void
}) {
  const h = sel.host !== undefined ? hosts[sel.host] : undefined
  const pair = sel.pair
  const related = flows.filter((f) => (h ? f.a === h.id || f.b === h.id : pair ? (f.a === pair[0] && f.b === pair[1]) || (f.a === pair[1] && f.b === pair[0]) : false))
    .sort((a, b) => b.bytes_ab + b.bytes_ba - (a.bytes_ab + a.bytes_ba))
  return (
    <aside className="flex w-[320px] shrink-0 flex-col border-l border-line bg-panel">
      <div className="flex h-9 items-center gap-2 border-b border-line px-3">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-muted">{h ? 'Host' : 'Link'}</span>
        <Button size="icon" variant="ghost" className="ml-auto" onClick={onClose} aria-label="Close"><X /></Button>
      </div>
      <div className="space-y-2 border-b border-line p-3 text-[12px]">
        {h && (
          <>
            <div className="font-mono text-[13px] text-fg">{h.addr}</div>
            {(h.names.length > 0 || h.hostname) && <div className="text-accent">{[h.hostname, ...h.names].filter(Boolean).join(', ')}</div>}
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-muted">
              <dt>Scope</dt><dd className="text-fg">{h.scope}</dd>
              {h.mac && <><dt>MAC</dt><dd className="font-mono text-fg">{h.mac}</dd></>}
              <dt>Sent</dt><dd className="tabular text-fg">{formatBytes(h.bytes_out)} · {h.pkts_out.toLocaleString()} pkts</dd>
              <dt>Received</dt><dd className="tabular text-fg">{formatBytes(h.bytes_in)} · {h.pkts_in.toLocaleString()} pkts</dd>
              <dt>Active</dt><dd className="text-fg">{h.first.toFixed(2)}s → {h.last.toFixed(2)}s</dd>
              {h.ports.length > 0 && <><dt>Serving</dt><dd className="text-fg">{h.ports.join(', ')}</dd></>}
              {h.os_guess && <><dt>OS hint</dt><dd className="text-fg">{h.os_guess}</dd></>}
            </dl>
            <div className="flex flex-wrap gap-1">{h.protocols.map((p) => <Badge key={p}><span className="inline-block h-1.5 w-1.5 rounded-full" style={{ background: protoColor(p) }} />{p}</Badge>)}</div>
            <Button size="xs" variant="secondary" onClick={() => onFilter(`ip.addr == ${h.addr}`)}><Filter /> Show only this host's traffic</Button>
          </>
        )}
        {pair && (
          <>
            <div className="font-mono text-fg">{hosts[pair[0]]?.addr} ⇄ {hosts[pair[1]]?.addr}</div>
            <div className="text-muted">{related.length} conversation(s)</div>
            <Button size="xs" variant="secondary" onClick={() => onFilter(`ip.addr == ${hosts[pair[0]]?.addr} && ip.addr == ${hosts[pair[1]]?.addr}`)}><Filter /> Show only this link</Button>
          </>
        )}
      </div>
      <div className="px-3 pt-2 text-[10.5px] font-semibold uppercase tracking-wider text-faint">Conversations</div>
      <div className="min-h-0 flex-1 overflow-auto">
        {related.slice(0, 300).map((f) => (
          <div key={f.id} className="border-b border-line px-3 py-1.5 text-[11.5px]">
            <div className="flex items-center gap-1.5">
              <span style={{ color: protoColor(f.app) }}>{f.app}</span>
              <span className="truncate font-mono text-muted">{f.ap ?? ''}→{f.bp ?? ''}</span>
              <span className="tabular ml-auto text-muted">{formatBytes(f.bytes_ab + f.bytes_ba)}</span>
            </div>
            {f.name && <div className="truncate text-faint">{f.name}</div>}
            <div className="mt-0.5 flex gap-1">
              <Button size="xs" variant="ghost" onClick={() => onFlow(f.id, 'ladder')}><GitBranch /> Sequence</Button>
              <Button size="xs" variant="ghost" onClick={() => onFlow(f.id, 'stream')}><Waypoints /> Stream</Button>
            </div>
          </div>
        ))}
      </div>
    </aside>
  )
}

// --- Conversations -------------------------------------------------------

type FlowSort = 'bytes' | 'pkts' | 'start' | 'dur'

function Conversations({ captureId, flows, hosts, packets, visible, sel, setSel, onPacket }: {
  captureId: string; flows: PcapFlow[]; hosts: PcapHost[]; packets: PcapPkt[]; visible: Uint8Array | null
  sel: { id: number; view: 'ladder' | 'stream' } | null; setSel: (s: { id: number; view: 'ladder' | 'stream' } | null) => void; onPacket: (f: number) => void
}) {
  const [sort, setSort] = useState<FlowSort>('bytes')
  const shown = useMemo(() => {
    let fs = flows
    if (visible) {
      const keep = new Uint8Array(flows.length)
      for (let i = 0; i < visible.length; i++) if (visible[i] && packets[i].f >= 0) keep[packets[i].f] = 1
      fs = flows.filter((f) => keep[f.id])
    }
    const key: Record<FlowSort, (f: PcapFlow) => number> = {
      bytes: (f) => -(f.bytes_ab + f.bytes_ba), pkts: (f) => -(f.pkts_ab + f.pkts_ba), start: (f) => f.start, dur: (f) => -(f.end - f.start),
    }
    return [...fs].sort((a, b) => key[sort](a) - key[sort](b)).slice(0, 5000)
  }, [flows, visible, packets, sort])
  const cur = sel ? flows[sel.id] : undefined
  const compact = !!cur
  const grid = compact ? 'grid-cols-[40px_minmax(0,1fr)_64px_64px]' : 'grid-cols-[56px_minmax(0,1fr)_70px_74px_80px_70px]'
  const stateTone = (s: string) => (s === 'reset' || s === 'rejected' ? 'bad' : s === 'no reply' ? 'warn' : s === 'closed' ? 'neutral' : s === 'open' ? 'ok' : 'none')
  const th = (k: FlowSort, l: string) => (
    <button onClick={() => setSort(k)} className={cn('text-left', sort === k ? 'text-accent' : 'hover:text-fg')}>{l}{sort === k ? ' ▾' : ''}</button>
  )
  return (
    <div className="flex h-full">
      <div className={cn('flex min-w-0 flex-col', cur ? 'w-[38%] min-w-[300px] max-w-[560px] shrink-0 border-r border-line' : 'flex-1')}>
        <div className={cn('grid shrink-0 gap-2 border-b border-line bg-panel px-3 py-1 text-[10.5px] font-semibold uppercase tracking-wider text-faint', grid)}>
          <span>#</span><span>Endpoints</span>{!compact && th('pkts', 'Pkts')}{th('bytes', 'Bytes')}{!compact && th('dur', 'Duration')}<span>State</span>
        </div>
        <div className="min-h-0 flex-1 overflow-auto">
          {shown.map((f) => (
            <button key={f.id} onClick={() => setSel({ id: f.id, view: sel?.view ?? 'ladder' })}
              className={cn('grid w-full items-center gap-2 border-b border-line/60 px-3 py-1 text-left text-[11.5px]', grid,
                f.id === sel?.id ? 'bg-accent/15' : 'hover:bg-elevated')}>
              <span className="text-faint">{f.id}</span>
              <span className="min-w-0">
                <span className="block truncate font-mono">
                  <span className="text-fg">{hosts[f.a]?.addr}</span>{f.ap ? <span className="text-faint">:{f.ap}</span> : null}
                  <span className="mx-1 text-faint">→</span>
                  <span className="text-fg">{hosts[f.b]?.addr}</span>{f.bp ? <span className="text-faint">:{f.bp}</span> : null}
                </span>
                <span className="flex items-center gap-1.5 truncate text-[10.5px]">
                  <span style={{ color: protoColor(f.app) }}>{f.app}</span>
                  {f.name && <span className="truncate text-muted">{f.name}</span>}
                  {f.retrans > 0 && <span className="text-bad">{f.retrans} retrans</span>}
                </span>
              </span>
              {!compact && <span className="tabular text-muted">{(f.pkts_ab + f.pkts_ba).toLocaleString()}</span>}
              <span className="tabular text-muted">{formatBytes(f.bytes_ab + f.bytes_ba)}</span>
              {!compact && <span className="tabular text-muted">{fmtDur(f.end - f.start)}</span>}
              <span>{f.state && <Badge tone={stateTone(f.state)}>{f.state}</Badge>}</span>
            </button>
          ))}
          {shown.length === 0 && <div className="p-6 text-center text-[12px] text-muted">No conversations match the filter.</div>}
        </div>
      </div>
      {cur && (
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="flex h-9 shrink-0 items-center gap-1 border-b border-line bg-panel px-2">
            <Button size="xs" variant={sel?.view === 'ladder' ? 'secondary' : 'ghost'} onClick={() => setSel({ id: cur.id, view: 'ladder' })}><GitBranch /> Sequence diagram</Button>
            <Button size="xs" variant={sel?.view === 'stream' ? 'secondary' : 'ghost'} onClick={() => setSel({ id: cur.id, view: 'stream' })}><Waypoints /> Follow stream</Button>
            <span className="ml-2 truncate text-[11px] text-muted"><Clock className="mr-1 inline size-3" />{cur.start.toFixed(3)}s · {cur.app}{cur.name ? ` · ${cur.name}` : ''}</span>
            <Button size="icon" variant="ghost" className="ml-auto" onClick={() => setSel(null)} aria-label="Close"><X /></Button>
          </div>
          <div className="min-h-0 flex-1">
            {sel?.view === 'stream'
              ? <StreamView captureId={captureId} flow={cur} />
              : <Ladder flow={cur} hosts={hosts} packets={packets} onSelect={onPacket} />}
          </div>
        </div>
      )}
    </div>
  )
}

// --- Hosts -----------------------------------------------------------------

function Hosts({ hosts, onMap, onFilter }: { hosts: PcapHost[]; onMap: (h: number) => void; onFilter: (h: number) => void }) {
  const [q, setQ] = useState('')
  const list = useMemo(() => {
    const lq = q.toLowerCase()
    return hosts
      .filter((h) => h.pkts_in + h.pkts_out > 0)
      .filter((h) => !lq || h.addr.includes(lq) || h.names.some((n) => n.includes(lq)) || h.hostname?.toLowerCase().includes(lq) || h.mac?.includes(lq))
      .sort((a, b) => b.bytes_in + b.bytes_out - (a.bytes_in + a.bytes_out))
  }, [hosts, q])
  return (
    <div className="p-3">
      <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search address, name, MAC…" className="mb-2 h-7 w-72" />
      <table className="w-full text-[11.5px]">
        <thead className="text-left text-[10.5px] uppercase tracking-wider text-faint">
          <tr><th className="py-1">Address</th><th>Names</th><th>Scope</th><th className="text-right">Sent</th><th className="text-right">Received</th><th className="text-right">Peers</th><th>Serving ports</th><th>OS hint</th><th /></tr>
        </thead>
        <tbody>
          {list.slice(0, 2000).map((h) => (
            <tr key={h.id} className="border-t border-line hover:bg-elevated">
              <td className="py-1 font-mono text-fg">{h.addr}{h.mac && <div className="text-[10px] text-faint">{h.mac}</div>}</td>
              <td className="max-w-[260px] truncate text-muted">{[h.hostname, ...h.names].filter(Boolean).join(', ')}</td>
              <td><Badge tone={h.scope === 'public' ? 'info' : h.scope === 'private' ? 'accent' : 'neutral'}>{h.scope}</Badge></td>
              <td className="tabular text-right text-muted">{formatBytes(h.bytes_out)}</td>
              <td className="tabular text-right text-muted">{formatBytes(h.bytes_in)}</td>
              <td className="tabular text-right text-muted">{h.peers}</td>
              <td className="max-w-[180px] truncate text-muted">{h.ports.join(', ')}</td>
              <td className="text-faint">{h.os_guess}</td>
              <td className="whitespace-nowrap text-right">
                <Button size="xs" variant="ghost" onClick={() => onMap(h.id)}><Network /> Map</Button>
                <Button size="xs" variant="ghost" onClick={() => onFilter(h.id)}><Filter /> Packets</Button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// --- DNS / HTTP / TLS ------------------------------------------------------

function AppRecords({ captureId, res, hosts, packets, onPacket, onFlow }: {
  captureId: string; res: PcapResult; hosts: PcapHost[]; packets: PcapPkt[]; onPacket: (f: number) => void; onFlow: (f: number) => void
}) {
  const [kind, setKind] = useState<'dns' | 'http' | 'tls'>(() => ((res.http ?? []).length ? 'http' : (res.dns ?? []).length ? 'dns' : 'tls'))
  const [q, setQ] = useState('')
  const [sel, setSel] = useState<AppSel | null>(null)
  const lq = q.toLowerCase()
  const addr = (i: number) => hosts[i]?.addr ?? '?'
  const dns = (res.dns ?? []).filter((d) => !lq || d.name.toLowerCase().includes(lq) || (d.answers ?? []).some((a) => a.value.includes(lq)))
  const http = (res.http ?? []).filter((h) => !lq || `${h.method} ${h.host}${h.uri} ${h.user_agent}`.toLowerCase().includes(lq))
  const tls = (res.tls ?? []).filter((t) => !lq || `${t.sni} ${t.ja3_hash} ${t.version}`.toLowerCase().includes(lq))
  const isSel = (r: object) => sel?.rec === r
  const rowCls = (r: object) => cn('cursor-pointer border-t border-line', isSel(r) ? 'bg-accent/15' : 'hover:bg-elevated')
  const stop = (fn: () => void) => (e: React.MouseEvent) => { e.stopPropagation(); fn() }
  const switchKind = (k: typeof kind) => { setKind(k); setSel(null) }

  // Arrow keys move the selection within the visible list.
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
    const list: object[] = (kind === 'dns' ? dns : kind === 'http' ? http : tls).slice(0, 3000)
    if (!list.length) return
    e.preventDefault()
    const cur = sel ? list.indexOf(sel.rec) : -1
    const next = list[Math.max(0, Math.min(list.length - 1, cur + (e.key === 'ArrowDown' ? 1 : -1)))]
    setSel({ kind, rec: next } as AppSel)
    document.getElementById(`app-row-${list.indexOf(next)}`)?.scrollIntoView({ block: 'nearest' })
  }

  const table = (
    <div className="h-full overflow-auto px-3 pb-3 focus:outline-none" tabIndex={0} onKeyDown={onKey}>
      <table className="w-full text-[11.5px]">
        {kind === 'dns' && (
          <>
            <thead className="sticky top-0 bg-bg text-left text-[10.5px] uppercase tracking-wider text-faint"><tr><th className="py-1">Time</th><th>Client</th><th>Query</th><th>Type</th><th>Result</th><th>Answers</th><th className="text-right">Latency</th></tr></thead>
            <tbody>
              {dns.slice(0, 3000).map((d, i) => (
                <tr key={i} id={`app-row-${i}`} onClick={() => setSel({ kind: 'dns', rec: d })} className={rowCls(d)}>
                  <td className="tabular py-1 text-faint">{d.t.toFixed(3)}</td>
                  <td className="font-mono text-muted">{addr(d.client)}</td>
                  <td className="max-w-[320px] truncate font-mono text-fg">{d.name}</td>
                  <td className="text-muted">{d.type}</td>
                  <td>{d.rcode ? <Badge tone={d.rcode === 'NOERROR' ? 'ok' : 'bad'}>{d.rcode}</Badge> : <Badge tone="warn">no answer</Badge>}</td>
                  <td className="max-w-[380px] truncate font-mono text-muted">{(d.answers ?? []).map((a) => a.value).join(', ')}</td>
                  <td className="tabular text-right text-muted">{d.latency_ms ? `${d.latency_ms.toFixed(1)} ms` : ''}</td>
                </tr>
              ))}
            </tbody>
          </>
        )}
        {kind === 'http' && (
          <>
            <thead className="sticky top-0 bg-bg text-left text-[10.5px] uppercase tracking-wider text-faint"><tr><th className="py-1">Time</th><th>Client</th><th>Request</th><th>Status</th><th>Type</th><th>User-Agent</th><th className="text-right">Latency</th><th /></tr></thead>
            <tbody>
              {http.slice(0, 3000).map((h, i) => (
                <tr key={i} id={`app-row-${i}`} onClick={() => setSel({ kind: 'http', rec: h })} className={rowCls(h)}>
                  <td className="tabular py-1 text-faint">{h.t.toFixed(3)}</td>
                  <td className="font-mono text-muted">{addr(h.client)}</td>
                  <td className="max-w-[460px] truncate font-mono"><span className="text-accent">{h.method}</span> <span className="text-fg">{h.host}{h.uri}</span></td>
                  <td>{h.status ? <Badge tone={h.status < 300 ? 'ok' : h.status < 400 ? 'redirect' : 'bad'}>{h.status}</Badge> : null}</td>
                  <td className="max-w-[140px] truncate text-muted">{h.resp_type}</td>
                  <td className="max-w-[220px] truncate text-faint">{h.user_agent}</td>
                  <td className="tabular text-right text-muted">{h.latency_ms ? `${h.latency_ms.toFixed(1)} ms` : ''}</td>
                  <td className="whitespace-nowrap text-right">
                    <Button size="xs" variant="ghost" onClick={stop(() => onPacket(h.pkt))}>Packet</Button>
                    <Button size="xs" variant="ghost" onClick={stop(() => onFlow(h.flow))}>Stream</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </>
        )}
        {kind === 'tls' && (
          <>
            <thead className="sticky top-0 bg-bg text-left text-[10.5px] uppercase tracking-wider text-faint"><tr><th className="py-1">Time</th><th>Client → Server</th><th>SNI</th><th>Version</th><th>ALPN</th><th>JA3</th><th>JA3S</th><th /></tr></thead>
            <tbody>
              {tls.slice(0, 3000).map((t, i) => (
                <tr key={i} id={`app-row-${i}`} onClick={() => setSel({ kind: 'tls', rec: t })} className={rowCls(t)}>
                  <td className="tabular py-1 text-faint">{t.t.toFixed(3)}</td>
                  <td className="font-mono text-muted">{addr(t.client)} → {addr(t.server)}</td>
                  <td className="max-w-[260px] truncate font-mono text-fg">{t.sni || <span className="text-faint">(none)</span>}</td>
                  <td><Badge tone={/1\.[01]|SSL/.test(t.version || t.offered) ? 'bad' : 'ok'}>{t.version || `≤ ${t.offered}`}</Badge></td>
                  <td className="text-muted">{(t.alpn ?? []).join(', ')}</td>
                  <td className="font-mono text-[10.5px] text-muted" title={t.ja3}>{t.ja3_hash}</td>
                  <td className="font-mono text-[10.5px] text-faint">{t.ja3s}</td>
                  <td className="text-right"><Button size="xs" variant="ghost" onClick={stop(() => onPacket(t.pkt))}>Packet</Button></td>
                </tr>
              ))}
            </tbody>
          </>
        )}
      </table>
    </div>
  )

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex shrink-0 items-center gap-1 px-3 pb-2 pt-3">
        <Button size="xs" variant={kind === 'dns' ? 'secondary' : 'ghost'} onClick={() => switchKind('dns')}>DNS ({(res.dns ?? []).length})</Button>
        <Button size="xs" variant={kind === 'http' ? 'secondary' : 'ghost'} onClick={() => switchKind('http')}>HTTP ({(res.http ?? []).length})</Button>
        <Button size="xs" variant={kind === 'tls' ? 'secondary' : 'ghost'} onClick={() => switchKind('tls')}>TLS ({(res.tls ?? []).length})</Button>
        <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search…" className="ml-2 h-7 w-72" />
        {!sel && <span className="ml-auto text-[11px] text-faint">Click a row to see its details</span>}
      </div>
      <SplitPane id="pcap.app.detail" direction="vertical" initial={50} min={15} max={85} sized="second" className="flex-1">
        {table}
        {sel && (
          <div className="h-full border-t border-line">
            <AppRecordDetail captureId={captureId} sel={sel} hosts={hosts} packets={packets}
              onClose={() => setSel(null)} onPacket={onPacket} onFlow={onFlow} />
          </div>
        )}
      </SplitPane>
    </div>
  )
}

// --- Credentials -------------------------------------------------------------

function Credentials({ res, hosts, onPacket, onFlow }: { res: PcapResult; hosts: PcapHost[]; onPacket: (f: number) => void; onFlow: (f: number) => void }) {
  const [reveal, setReveal] = useState(false)
  const creds = res.credentials ?? []
  if (creds.length === 0) {
    return <EmptyState icon={<KeyRound />} title="No cleartext credentials found">Checked HTTP Basic/Bearer auth, login forms and query strings, FTP, POP3, IMAP and SMTP AUTH.</EmptyState>
  }
  const mask = (s: string) => (reveal || s.length <= 2 ? s : s.slice(0, 2) + '•'.repeat(Math.min(12, s.length - 2)))
  return (
    <div className="p-3">
      <div className="mb-2 flex items-center gap-2">
        <Badge tone="bad"><ShieldAlert className="size-3" />{creds.length} secret(s) visible to anyone on the network path</Badge>
        <Button size="xs" variant="ghost" className="ml-auto" onClick={() => setReveal((r) => !r)}>{reveal ? <EyeOff /> : <Eye />} {reveal ? 'Mask' : 'Reveal'}</Button>
      </div>
      <table className="w-full text-[11.5px]">
        <thead className="text-left text-[10.5px] uppercase tracking-wider text-faint"><tr><th className="py-1">Time</th><th>Kind</th><th>Client → Server</th><th>User</th><th>Secret</th><th /></tr></thead>
        <tbody>
          {creds.map((c, i) => (
            <tr key={i} className="border-t border-line hover:bg-elevated">
              <td className="tabular py-1 text-faint">{c.t.toFixed(3)}</td>
              <td className="text-fg">{c.kind}</td>
              <td className="font-mono text-muted">{hosts[c.client]?.addr} → {hosts[c.server]?.addr}</td>
              <td className="font-mono text-fg">{c.user}</td>
              <td className="max-w-[360px] truncate font-mono text-bad">{mask(c.secret)}</td>
              <td className="whitespace-nowrap text-right">
                <Button size="xs" variant="ghost" onClick={() => onPacket(c.pkt)}>Packet</Button>
                {c.flow >= 0 && <Button size="xs" variant="ghost" onClick={() => onFlow(c.flow)}>Stream</Button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
