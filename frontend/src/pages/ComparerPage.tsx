import { useEffect, useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { ArrowLeftRight, Diff, Pin, X } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore, defaultComparer, type CompareSide, type ComparerState } from '@/store/app'
import { useRepeaterTabs } from '@/lib/queries'
import { Badge, Button, EmptyState, Select, Spinner, Switch } from '@/components/ui'
import { StatusBadge } from '@/components/badges'
import { DiffView } from '@/components/endpoints/CodeView'
import { compareText, languageForPart, lineDiffStats, runContentType, type ComparePart } from '@/lib/compare'
import { cn, formatBytes, formatMs, formatNumber, formatTime } from '@/lib/utils'
import type { RepeaterRun, RepeaterTab } from '@/lib/types'
import { NoProject, PageHeader } from './common'

const PARTS: { value: ComparePart; label: string }[] = [
  { value: 'response', label: 'Response' },
  { value: 'body', label: 'Body' },
  { value: 'headers', label: 'Headers' },
  { value: 'request', label: 'Request' },
]

export function ComparerPage() {
  const projectId = useAppStore((s) => s.projectId)
  const state = useAppStore((s) => s.comparer[projectId]) ?? defaultComparer
  const setComparer = useAppStore((s) => s.setComparer)
  const tabs = useRepeaterTabs(projectId)
  const set = (p: Partial<ComparerState>) => setComparer(projectId, p)

  const runA = useRun(state.a)
  const runB = useRun(state.b)

  const { part, ignoreVolatile, prettyJson } = state
  const textA = useMemo(() => (runA.data ? compareText(runA.data, { part, ignoreVolatile, prettyJson }) : ''), [runA.data, part, ignoreVolatile, prettyJson])
  const textB = useMemo(() => (runB.data ? compareText(runB.data, { part, ignoreVolatile, prettyJson }) : ''), [runB.data, part, ignoreVolatile, prettyJson])
  const stats = useMemo(() => (runA.data && runB.data ? lineDiffStats(textA, textB) : null), [runA.data, runB.data, textA, textB])

  if (!projectId) return <NoProject />
  if (tabs.data && !tabs.data.length && !state.a.item && !state.b.item) {
    return (
      <>
        <PageHeader title="Comparer" />
        <EmptyState icon={<Diff />} title="Nothing to compare yet" action={<Button asChild><Link to="/repeater">Open Repeater</Link></Button>}>
          Send requests from Repeater first, or right-click a request/response anywhere and choose <b>Send to Comparer</b>.
        </EmptyState>
      </>
    )
  }
  const ct = runB.data ? runContentType(runB.data) : runA.data ? runContentType(runA.data) : ''
  const ready = runA.data && runB.data

  return (
    <>
      <PageHeader title="Comparer" subtitle="Diff two Repeater runs or items sent here: responses, bodies, headers or requests." />
      <div className="grid shrink-0 grid-cols-1 gap-2 border-b border-line bg-panel px-3 py-2 lg:grid-cols-[1fr_auto_1fr]">
        <RunPicker label="A (original)" tabs={tabs.data ?? []} side={state.a} onChange={(a) => set({ a })} />
        <div className="flex items-end justify-center pb-0.5">
          <Button size="icon" variant="ghost" aria-label="Swap A and B" title="Swap" onClick={() => set({ a: state.b, b: state.a })}><ArrowLeftRight /></Button>
        </div>
        <RunPicker label="B (modified)" tabs={tabs.data ?? []} side={state.b} onChange={(b) => set({ b })} />
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-3 border-b border-line px-3 py-1.5">
        <div className="flex rounded-md border border-line-strong p-0.5" role="radiogroup" aria-label="Compare">
          {PARTS.map((p) => (
            <button key={p.value} role="radio" aria-checked={state.part === p.value} onClick={() => set({ part: p.value })}
              className={cn('h-6 rounded px-2 text-[11.5px]', state.part === p.value ? 'bg-accent/20 text-accent' : 'text-muted hover:text-fg')}>
              {p.label}
            </button>
          ))}
        </div>
        <Switch checked={state.ignoreVolatile} onChange={(v) => set({ ignoreVolatile: v })} label="Ignore volatile headers" hint="Date, Set-Cookie, request IDs…" />
        <Switch checked={state.prettyJson} onChange={(v) => set({ prettyJson: v })} label="Pretty JSON" />
        <Switch checked={state.sideBySide} onChange={(v) => set({ sideBySide: v })} label="Side by side" />
        {stats && (
          <div className="ml-auto flex items-center gap-2 text-[12px]">
            {stats.identical ? <Badge tone="ok">identical</Badge> : (
              <>
                <span className="font-mono text-ok">+{formatNumber(stats.added)}</span>
                <span className="font-mono text-bad">−{formatNumber(stats.removed)}</span>
                <span className="text-faint">lines{stats.approximate ? ' (approx.)' : ''}</span>
              </>
            )}
          </div>
        )}
      </div>
      {ready && <Summary a={runA.data!} b={runB.data!} />}
      <div className="min-h-0 flex-1">
        {!(state.a.item || state.a.runId) || !(state.b.item || state.b.runId) ? (
          <EmptyState icon={<Diff />} title="Pick two runs">Choose a tab and run for A and B, use <b>Compare</b> in Repeater, or right-click a request/response and choose <b>Send to Comparer</b>.</EmptyState>
        ) : runA.isLoading || runB.isLoading ? <div className="p-4"><Spinner /></div>
          : runA.error || runB.error ? <p className="p-3 text-[12px] text-bad">{(runA.error ?? runB.error)?.message}</p>
          : <DiffView original={textA} modified={textB} language={languageForPart(state.part, ct)} sideBySide={state.sideBySide} />}
      </div>
    </>
  )
}

function useRun(side: CompareSide) {
  const id = side.item ? '' : side.runId
  const q = useQuery({ queryKey: ['repeater-run', id], queryFn: () => api.repeaterRun(id), enabled: !!id, staleTime: Infinity })
  if (side.item) return { data: side.item.run, isLoading: false, error: null }
  return q
}

function RunPicker({ label, tabs, side, onChange }: { label: string; tabs: RepeaterTab[]; side: CompareSide; onChange: (s: CompareSide) => void }) {
  const runs = useQuery({ queryKey: ['repeater-runs', side.tabId], queryFn: () => api.repeaterRuns(side.tabId), enabled: !!side.tabId && !side.item })
  // Default to the newest run when a tab is chosen without a run.
  useEffect(() => {
    if (side.tabId && !side.runId && !side.item && runs.data?.length) onChange({ tabId: side.tabId, runId: runs.data[0].id })
  }, [side, runs.data, onChange])
  const list = runs.data ?? []
  if (side.item) {
    return (
      <div className="flex min-w-0 flex-col gap-1">
        <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">{label}</span>
        <div className="flex h-7 min-w-0 items-center gap-1.5 rounded-md border border-accent/40 bg-accent/10 px-2">
          <Pin className="size-3 shrink-0 text-accent" />
          <span className="min-w-0 flex-1 truncate font-mono text-[11.5px]" title={side.item.label}>{side.item.label}</span>
          <button className="rounded p-0.5 text-muted hover:bg-elevated hover:text-fg" aria-label={`Clear ${label}`} title="Clear (pick a Repeater run instead)"
            onClick={() => onChange({ tabId: '', runId: '' })}><X className="size-3" /></button>
        </div>
      </div>
    )
  }
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">{label}</span>
      <div className="flex gap-1.5">
        <Select className="h-7 w-56 font-mono text-[11.5px]" aria-label={`${label} tab`} value={side.tabId}
          onChange={(e) => onChange({ tabId: e.target.value, runId: '' })}>
          <option value="">Choose tab…</option>
          {tabs.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
        </Select>
        <Select className="h-7 min-w-0 flex-1 font-mono text-[11.5px]" aria-label={`${label} run`} value={side.runId}
          disabled={!side.tabId || !list.length} onChange={(e) => onChange({ tabId: side.tabId, runId: e.target.value })}>
          {!list.length && <option value="">{side.tabId ? 'No runs yet' : '—'}</option>}
          {list.map((r, i) => (
            <option key={r.id} value={r.id}>
              #{list.length - i} · {r.status ?? 'ERR'} · {formatBytes(r.response_size)} · {formatMs(r.duration_ms)} · {new Date(r.created_at).toLocaleTimeString()}
            </option>
          ))}
        </Select>
      </div>
    </div>
  )
}

function Summary({ a, b }: { a: RepeaterRun; b: RepeaterRun }) {
  const sizeDelta = b.response_size - a.response_size
  const timeDelta = b.duration_ms - a.duration_ms
  const side = (r: RepeaterRun, tag: string) => (
    <div className="flex min-w-0 items-center gap-2">
      <Badge>{tag}</Badge>
      <StatusBadge status={r.status} error={r.error} />
      <span className="font-mono text-[11px] text-muted">{formatBytes(r.response_size)} · {formatMs(r.duration_ms)}</span>
      <span className="truncate font-mono text-[11px] text-faint" title={r.final_url}>{r.final_url}</span>
      <span className="ml-auto shrink-0 text-[10.5px] text-faint">{formatTime(r.created_at)}</span>
    </div>
  )
  return (
    <div className="grid shrink-0 grid-cols-1 gap-x-6 gap-y-1 border-b border-line bg-panel-2 px-3 py-1.5 lg:grid-cols-2">
      {side(a, 'A')}
      {side(b, 'B')}
      <div className="col-span-full flex flex-wrap gap-2 text-[11.5px]">
        {a.status !== b.status && <Badge tone="warn">status {a.status ?? 'error'} → {b.status ?? 'error'}</Badge>}
        {sizeDelta !== 0 && <Badge tone={Math.abs(sizeDelta) > 0 ? 'info' : 'neutral'}>size {sizeDelta > 0 ? '+' : ''}{formatNumber(sizeDelta)} B</Badge>}
        <Badge>time {timeDelta > 0 ? '+' : ''}{formatNumber(timeDelta)} ms</Badge>
        {(a.response_body?.truncated || b.response_body?.truncated) && <Badge tone="warn">a body was truncated at the retention limit</Badge>}
      </div>
    </div>
  )
}
