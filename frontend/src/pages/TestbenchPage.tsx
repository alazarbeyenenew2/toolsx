import { useMemo, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { FlaskConical, Repeat, Search, Trash2, X } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { useTestItems } from '@/lib/queries'
import { Badge, Button, EmptyState, ErrorState, Input, Select, Skeleton } from '@/components/ui'
import { MethodLabel } from '@/components/badges'
import { SeverityPill } from '@/components/report/severity'
import { CodeView } from '@/components/endpoints/CodeView'
import { useContextMenu } from '@/components/ui/ContextMenu'
import { handleSendShortcut, useSendActions } from '@/lib/sendTo'
import { requestToRun } from '@/lib/compare'
import { SplitPane } from '@/components/layout/Resizable'
import { NoProject, PageHeader } from './common'
import { cn, formatNumber, formatTime } from '@/lib/utils'
import { VULN_TAGS, type Severity, type TestItem, type TestStatus } from '@/lib/types'

const STATUSES: TestStatus[] = ['open', 'testing', 'confirmed', 'dismissed']
const SEVS: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const statusTone: Record<TestStatus, 'warn' | 'info' | 'bad' | 'neutral'> = { open: 'warn', testing: 'info', confirmed: 'bad', dismissed: 'neutral' }

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button type="button" aria-pressed={on} onClick={onClick}
      className={cn('h-6 rounded border px-1.5 text-[11px] transition-colors', on ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line-strong text-muted hover:text-fg')}>
      {children}
    </button>
  )
}

export function TestbenchPage() {
  const projectId = useAppStore((s) => s.projectId)
  const items = useTestItems(projectId)
  const [selected, setSelected] = useState('')
  const [search, setSearch] = useState('')
  const [fVulns, setFVulns] = useState<string[]>([])
  const [fStatus, setFStatus] = useState<string[]>([])
  const [fSev, setFSev] = useState<string[]>([])

  const sendActions = useSendActions()
  const rowMenu = useContextMenu()
  const toggle = (set: (f: (v: string[]) => string[]) => void, v: string) => set((xs) => (xs.includes(v) ? xs.filter((x) => x !== v) : [...xs, v]))

  // All tags present (curated first, then any custom ones in use) for the filter.
  const allTags = useMemo(() => {
    const extra = new Set<string>()
    for (const it of items.data ?? []) for (const v of it.vulns) if (!VULN_TAGS.includes(v)) extra.add(v)
    return [...VULN_TAGS, ...[...extra].sort()]
  }, [items.data])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (items.data ?? []).filter((it) => {
      if (fStatus.length && !fStatus.includes(it.status)) return false
      if (fSev.length && !fSev.includes(it.severity)) return false
      if (fVulns.length && !fVulns.some((v) => it.vulns.includes(v))) return false
      if (q && !(`${it.name} ${it.url}`.toLowerCase().includes(q))) return false
      return true
    })
  }, [items.data, search, fStatus, fSev, fVulns])

  if (!projectId) return <NoProject />
  const total = items.data?.length ?? 0
  const rowSource = (it: TestItem) => ({
    repeater: { raw: it.raw_request },
    intruder: { raw: it.raw_request },
    compare: { tabId: '', runId: '', item: { label: `Testbench · ${it.name}`, run: requestToRun(it.raw_request) } },
    part: 'request' as const,
  })

  return (
    <>
      <PageHeader title="Testbench" subtitle={`${formatNumber(total)} suspected ${total === 1 ? 'item' : 'items'} to triage`} />
      <div className="flex flex-col gap-2 border-b border-line bg-panel px-3 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-64">
            <Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-faint" />
            <Input className="h-7 pl-7 font-mono" placeholder="name or URL contains…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search" />
          </div>
          <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Status</span>
          {STATUSES.map((s) => <Chip key={s} on={fStatus.includes(s)} onClick={() => toggle(setFStatus, s)}>{s}</Chip>)}
          <span className="ml-2 text-[10.5px] font-semibold uppercase tracking-wider text-faint">Severity</span>
          {SEVS.map((s) => <Chip key={s} on={fSev.includes(s)} onClick={() => toggle(setFSev, s)}>{s}</Chip>)}
          {(fVulns.length + fStatus.length + fSev.length > 0 || search) && (
            <Button size="xs" variant="ghost" onClick={() => { setFVulns([]); setFStatus([]); setFSev([]); setSearch('') }}>Clear</Button>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1">
          <span className="mr-1 text-[10.5px] font-semibold uppercase tracking-wider text-faint">Vulnerability</span>
          {allTags.map((t) => <Chip key={t} on={fVulns.includes(t)} onClick={() => toggle(setFVulns, t)}>{t}</Chip>)}
        </div>
      </div>

      <SplitPane id="testbench.list" direction="vertical" initial={45} min={12} max={88} className="flex-1">
        <div className="min-h-0 flex-1 overflow-auto">
          {items.error ? <ErrorState error={items.error} retry={() => items.refetch()} />
            : items.isLoading ? <div className="space-y-1 p-3">{Array.from({ length: 8 }).map((_, i) => <Skeleton key={i} className="h-6" />)}</div>
            : !total ? (
              <EmptyState icon={<FlaskConical />} title="No items yet">
                Right-click a request in History, Endpoint Explorer, Repeater or Intruder and choose <b>Send to Testbench…</b> to tag suspected vulnerabilities here.
              </EmptyState>
            ) : !filtered.length ? <EmptyState title="No items match the filters" />
            : (
              <table className="w-full table-fixed text-[12px]">
                <thead className="sticky top-0 z-10 bg-panel-2 text-left text-[10.5px] uppercase tracking-wider text-faint">
                  <tr className="h-7 border-b border-line">
                    <th className="w-16 px-2">Method</th><th className="px-2">URL</th><th className="w-[34%] px-2">Suspected</th>
                    <th className="w-20 px-2">Severity</th><th className="w-20 px-2">Status</th><th className="w-24 px-2">Added</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((it) => (
                    <tr key={it.id} onClick={() => setSelected(it.id)}
                      onContextMenu={(e) => { setSelected(it.id); rowMenu.open(e, sendActions(rowSource(it))) }} tabIndex={0}
                      onKeyDown={(k) => { if (handleSendShortcut(k, () => sendActions(rowSource(it)))) return; if (k.key === 'Enter') setSelected(it.id) }}
                      className={cn('h-7 cursor-pointer border-b border-line/60', it.id === selected ? 'bg-accent/10' : 'hover:bg-panel-2')}>
                      <td className="px-2"><MethodLabel method={it.method} /></td>
                      <td className="truncate px-2 font-mono text-[11.5px]" title={it.url}>{it.url || it.name}</td>
                      <td className="truncate px-2"><span className="flex flex-wrap gap-1">{it.vulns.length ? it.vulns.map((v) => <Badge key={v} tone="accent">{v}</Badge>) : <span className="text-faint">—</span>}</span></td>
                      <td className="px-2"><SeverityPill severity={it.severity} /></td>
                      <td className="px-2"><Badge tone={statusTone[it.status]}>{it.status}</Badge></td>
                      <td className="px-2 text-[11px] text-faint">{formatTime(it.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
        </div>
        {selected && items.data?.some((i) => i.id === selected)
          ? <div className="min-h-0 flex-1 bg-panel"><TestDetail item={items.data!.find((i) => i.id === selected)!} onClose={() => setSelected('')} /></div>
          : null}
      </SplitPane>
      {rowMenu.element}
    </>
  )
}

function TestDetail({ item, onClose }: { item: TestItem; onClose: () => void }) {
  const projectId = useAppStore((s) => s.projectId)
  const qc = useQueryClient()
  const sendActions = useSendActions()
  const [note, setNote] = useState(item.note)
  const toRepeater = sendActions({ repeater: { raw: item.raw_request } })

  const invalidate = () => qc.invalidateQueries({ queryKey: ['testbench', projectId] })
  const update = useMutation({ mutationFn: (b: Parameters<typeof api.updateTestItem>[1]) => api.updateTestItem(item.id, b), onSuccess: invalidate })
  const del = useMutation({ mutationFn: () => api.deleteTestItem(item.id), onSuccess: () => { invalidate(); onClose() } })

  const toggleVuln = (t: string) => {
    const vulns = item.vulns.includes(t) ? item.vulns.filter((x) => x !== t) : [...item.vulns, t]
    update.mutate({ vulns })
  }
  const extra = item.vulns.filter((v) => !VULN_TAGS.includes(v))

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex h-9 shrink-0 items-center gap-2 border-b border-line px-3">
        <MethodLabel method={item.method} />
        <span className="truncate font-mono text-[12px]" title={item.url}>{item.url || item.name}</span>
        <div className="ml-auto flex items-center gap-1">
          {toRepeater.map((a) => <Button key={a.id} size="xs" variant="secondary" onClick={a.run}><Repeat /> Repeater</Button>)}
          <Button size="xs" variant="ghost" className="text-bad hover:text-bad" loading={del.isPending} onClick={() => del.mutate()}><Trash2 /> Delete</Button>
          <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close"><X /></Button>
        </div>
      </div>
      <div className="grid min-h-0 flex-1 grid-rows-[auto_1fr] gap-0 overflow-auto">
        <div className="flex flex-col gap-3 border-b border-line p-3">
          <div>
            <span className="mb-1 block text-[10.5px] font-semibold uppercase tracking-wider text-faint">Suspected vulnerabilities</span>
            <div className="flex flex-wrap gap-1">
              {VULN_TAGS.map((t) => <Chip key={t} on={item.vulns.includes(t)} onClick={() => toggleVuln(t)}>{t}</Chip>)}
              {extra.map((t) => <button key={t} type="button" onClick={() => toggleVuln(t)} className="h-6 rounded border border-accent/50 bg-accent/15 px-1.5 text-[11px] text-accent">{t} ✕</button>)}
            </div>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <label className="flex flex-col gap-1">
              <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Severity</span>
              <Select className="h-7 w-28" value={item.severity} onChange={(e) => update.mutate({ severity: e.target.value as Severity })}>
                {SEVS.map((s) => <option key={s} value={s}>{s}</option>)}
              </Select>
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Status</span>
              <Select className="h-7 w-28" value={item.status} onChange={(e) => update.mutate({ status: e.target.value as TestStatus })}>
                {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
              </Select>
            </label>
            <span className="text-[11px] text-faint">from {item.origin} · {formatTime(item.created_at)}</span>
          </div>
          <label className="flex flex-col gap-1">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Note</span>
            <textarea className="min-h-14 rounded border border-line-strong bg-panel px-2 py-1 font-mono text-[11.5px] focus:border-accent focus:outline-none"
              value={note} onChange={(e) => setNote(e.target.value)}
              onBlur={() => { if (note !== item.note) update.mutate({ note }) }} />
          </label>
          {(update.error || del.error) && <p className="text-[11px] text-bad">{((update.error ?? del.error) as Error).message}</p>}
        </div>
        <div className="min-h-60">
          <div className="border-b border-line bg-panel-2 px-3 py-1 text-[10.5px] uppercase tracking-wider text-faint">Captured request</div>
          <CodeView value={item.raw_request} language="plaintext" actions={sendActions(({ repeater: { raw: item.raw_request }, intruder: { raw: item.raw_request } }))} />
        </div>
      </div>
    </div>
  )
}
