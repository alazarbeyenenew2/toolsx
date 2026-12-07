import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, Crosshair, Download, Pause, Play, Plus, Square, X } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { useIntruderAttacks } from '@/lib/queries'
import { Badge, Button, EmptyState, ErrorState, Input, Select, Skeleton, Spinner, Switch, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui'
import { SplitPane } from '@/components/layout/Resizable'
import { PositionsEditor } from '@/components/intruder/PositionsEditor'
import { PayloadSets } from '@/components/intruder/PayloadSets'
import { GrepPanel } from '@/components/intruder/GrepPanel'
import { ResourcePanel } from '@/components/intruder/ResourcePanel'
import { ResultsTable, type Sort } from '@/components/intruder/ResultsTable'
import { ResultDetail } from '@/components/intruder/ResultDetail'
import { cn, formatNumber } from '@/lib/utils'
import { countMarkers, estimateTotal, markersBalanced } from '@/lib/intruder'
import type { AttackType, IntruderAttack, IntruderConfig } from '@/lib/intruderTypes'
import { NoProject, PageHeader } from './common'

const RUNNING = (s: string) => s === 'running' || s === 'paused'

export function IntruderPage() {
  const projectId = useAppStore((s) => s.projectId)
  const active = useAppStore((s) => s.intruderActive[projectId] ?? '')
  const setActive = useAppStore((s) => s.setIntruderActive)
  const attacks = useIntruderAttacks(projectId)
  const qc = useQueryClient()

  const create = useMutation({
    mutationFn: () => api.createIntruder(projectId, {}),
    onSuccess: (a) => {
      qc.setQueryData<IntruderAttack[]>(['intruder', projectId], (old) => [...(old ?? []), a])
      setActive(projectId, a.id)
      qc.invalidateQueries({ queryKey: ['intruder', projectId] })
    },
  })
  const close = useMutation({
    mutationFn: (id: string) => api.deleteIntruder(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['intruder', projectId] }),
  })
  const duplicate = useMutation({
    mutationFn: (id: string) => api.duplicateIntruder(id),
    onSuccess: (a) => { setActive(projectId, a.id); qc.invalidateQueries({ queryKey: ['intruder', projectId] }) },
  })

  useEffect(() => {
    if (!attacks.data || attacks.isFetching) return
    if (!attacks.data.some((a) => a.id === active)) setActive(projectId, attacks.data[0]?.id ?? '')
  }, [attacks.data, attacks.isFetching, active, projectId, setActive])

  if (!projectId) return <NoProject />
  const current = attacks.data?.find((a) => a.id === active)

  return (
    <>
      <PageHeader title="Intruder" subtitle="Mark positions, attach payloads and fuzz. Send requests here from History, Repeater or the Endpoint Explorer." />
      <div className="flex h-9 shrink-0 items-end gap-0.5 overflow-x-auto border-b border-line bg-panel px-2">
        {attacks.isLoading && <Skeleton className="mb-1 h-6 w-40" />}
        {attacks.data?.map((a) => (
          <AttackTab key={a.id} attack={a} active={a.id === active} onSelect={() => setActive(projectId, a.id)}
            onClose={() => close.mutate(a.id)} onDuplicate={() => duplicate.mutate(a.id)} projectId={projectId} />
        ))}
        <Button size="icon" variant="ghost" className="mb-1" title="New attack" aria-label="New Intruder attack" loading={create.isPending} onClick={() => create.mutate()}>
          <Plus />
        </Button>
      </div>
      {attacks.error ? <ErrorState error={attacks.error} retry={() => attacks.refetch()} />
        : !attacks.isLoading && !attacks.data?.length ? (
          <EmptyState icon={<Crosshair />} title="No attacks yet" action={<Button onClick={() => create.mutate()}><Plus /> New attack</Button>}>
            Use <b>Send to Intruder</b> on a History entry, a Repeater run or an endpoint, or start from a blank request.
          </EmptyState>
        ) : current ? <AttackView key={current.id} attack={current} projectId={projectId} /> : null}
    </>
  )
}

function AttackTab({ attack, active, onSelect, onClose, onDuplicate, projectId }: {
  attack: IntruderAttack; active: boolean; onSelect: () => void; onClose: () => void; onDuplicate: () => void; projectId: string
}) {
  const qc = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [name, setName] = useState(attack.name)
  const live = useAppStore((s) => s.intruderLive[attack.id])
  const status = live?.status ?? attack.status
  const rename = useMutation({
    mutationFn: (n: string) => api.updateIntruder(attack.id, { name: n }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['intruder', projectId] }),
  })
  const commit = () => { setEditing(false); const n = name.trim(); if (n && n !== attack.name) rename.mutate(n); else setName(attack.name) }
  return (
    <div className={cn('group -mb-px flex h-8 max-w-64 shrink-0 items-center gap-1.5 rounded-t-md border border-b-0 px-2 text-[12px]',
      active ? 'border-line-strong bg-bg text-fg' : 'border-transparent text-muted hover:text-fg')}>
      <StatusDot status={status} />
      {editing ? (
        <input autoFocus value={name} onChange={(e) => setName(e.target.value)} onBlur={commit}
          onKeyDown={(e) => { if (e.key === 'Enter') commit(); if (e.key === 'Escape') { setName(attack.name); setEditing(false) } }}
          className="w-40 rounded border border-line-strong bg-panel-2 px-1 text-[12px] focus:outline-none" aria-label="Attack name" />
      ) : (
        <button className="truncate" onClick={onSelect} onDoubleClick={() => setEditing(true)} title={`${attack.name} (double-click to rename)`}>{attack.name}</button>
      )}
      <button onClick={onDuplicate} className="rounded p-0.5 text-faint opacity-0 hover:bg-elevated hover:text-fg group-hover:opacity-100" title="Duplicate" aria-label="Duplicate"><Copy className="size-3" /></button>
      <button onClick={onClose} className="rounded p-0.5 text-faint opacity-60 hover:bg-elevated hover:text-fg group-hover:opacity-100" aria-label={`Close ${attack.name}`}><X className="size-3" /></button>
    </div>
  )
}

function StatusDot({ status }: { status: string }) {
  const tone = status === 'running' ? 'bg-ok pulse-dot' : status === 'paused' ? 'bg-warn' : status === 'failed' ? 'bg-bad'
    : status === 'finished' ? 'bg-accent' : status === 'interrupted' ? 'bg-warn' : 'bg-faint'
  return <span className={cn('size-1.5 shrink-0 rounded-full', tone)} title={status} />
}

function AttackView({ attack, projectId }: { attack: IntruderAttack; projectId: string }) {
  const qc = useQueryClient()
  const live = useAppStore((s) => s.intruderLive[attack.id])
  const status = live?.status ?? attack.status
  const running = RUNNING(status)

  // Editable local copies; autosaved when not running.
  const [raw, setRaw] = useState(attack.raw_template)
  const [config, setConfig] = useState<IntruderConfig>(attack.config)
  const rawRef = useRef(raw)
  const cfgRef = useRef(config)
  rawRef.current = raw
  cfgRef.current = config
  const saved = useRef({ raw: attack.raw_template, cfg: JSON.stringify(attack.config) })

  // Re-sync from server when switching to a different attack, or when a run
  // finished (names/counts change) and we have no pending local edits.
  useEffect(() => {
    if (running) return
    const cfgStr = JSON.stringify(attack.config)
    if (saved.current.raw === rawRef.current && saved.current.cfg === JSON.stringify(cfgRef.current)) {
      setRaw(attack.raw_template); setConfig(attack.config)
      saved.current = { raw: attack.raw_template, cfg: cfgStr }
    }
  }, [attack.id, attack.raw_template, attack.config, running])  

  const persist = useCallback((r: string, c: IntruderConfig) => {
    const cfgStr = JSON.stringify(c)
    if (saved.current.raw === r && saved.current.cfg === cfgStr) return
    saved.current = { raw: r, cfg: cfgStr }
    qc.setQueryData<IntruderAttack[]>(['intruder', projectId], (old) => old?.map((a) => (a.id === attack.id ? { ...a, raw_template: r, config: c } : a)))
    api.updateIntruder(attack.id, { raw_template: r, config: c }).catch(() => { saved.current.raw = '\u0000' })
  }, [qc, projectId, attack.id])

  useEffect(() => {
    if (running) return
    const t = setTimeout(() => persist(raw, config), 600)
    return () => clearTimeout(t)
  }, [raw, config, running, persist])
  useEffect(() => () => { if (!RUNNING(status)) persist(rawRef.current, cfgRef.current) }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const positions = countMarkers(raw)
  const balanced = markersBalanced(raw)
  const patchConfig = (p: Partial<IntruderConfig>) => setConfig((c) => ({ ...c, ...p }))
  const estimate = useMemo(() => estimateTotal(config.attack, positions, config.sets), [config.attack, positions, config.sets])

  const sent = live?.sent ?? attack.sent
  const total = live?.total ?? attack.total
  const errors = live?.errors ?? attack.errors

  const [actionErr, setActionErr] = useState('')
  const act = (fn: () => Promise<IntruderAttack>) => {
    setActionErr('')
    fn().then(() => qc.invalidateQueries({ queryKey: ['intruder', projectId] }))
      .catch((e) => setActionErr((e as Error).message))
  }
  const start = () => { persist(raw, config); setTimeout(() => act(() => api.startIntruder(attack.id)), 50) }

  return (
    <SplitPane id="intruder.main" direction="horizontal" initial={42} min={25} max={70} className="flex-1">
      {/* Config */}
      <div className="flex min-h-0 flex-1 flex-col border-r border-line">
        <ConfigTabs raw={raw} setRaw={setRaw} config={config} patchConfig={patchConfig}
          positions={positions} disabled={running} attack={config.attack} onAttack={(a: AttackType) => patchConfig({ attack: a })} />
      </div>
      {/* Results + control */}
      <div className="flex min-h-0 flex-1 flex-col">
        <ControlBar attack={attack} status={status} running={running} sent={sent} total={total} errors={errors}
          estimate={estimate} positions={positions} balanced={balanced} actionErr={actionErr}
          onStart={start} onPause={() => act(() => api.pauseIntruder(attack.id))} onResume={() => act(() => api.resumeIntruder(attack.id))}
          onStop={() => act(() => api.stopIntruder(attack.id))} />
        <ResultsPane attack={attack} status={status} />
      </div>
    </SplitPane>
  )
}

function ConfigTabs({ raw, setRaw, config, patchConfig, positions, disabled, attack, onAttack }: {
  raw: string; setRaw: (v: string) => void; config: IntruderConfig; patchConfig: (p: Partial<IntruderConfig>) => void
  positions: number; disabled: boolean; attack: AttackType; onAttack: (a: AttackType) => void
}) {
  return (
    <Tabs defaultValue="positions" className="flex min-h-0 flex-1 flex-col">
      <TabsList>
        <TabsTrigger value="positions">Positions</TabsTrigger>
        <TabsTrigger value="payloads">Payloads</TabsTrigger>
        <TabsTrigger value="resource">Resource</TabsTrigger>
        <TabsTrigger value="grep">Grep</TabsTrigger>
      </TabsList>
      <TabsContent value="positions" className="flex flex-col">
        <PositionsEditor raw={raw} onRaw={setRaw} attack={attack} onAttack={onAttack} positions={positions} disabled={disabled} />
      </TabsContent>
      <TabsContent value="payloads">
        <PayloadSets attack={config.attack} positions={positions} sets={config.sets} onChange={(sets) => patchConfig({ sets })} disabled={disabled} />
      </TabsContent>
      <TabsContent value="resource">
        <ResourcePanel config={config} onChange={patchConfig} disabled={disabled} />
      </TabsContent>
      <TabsContent value="grep">
        <GrepPanel match={config.match ?? []} extract={config.extract ?? []} anomaly={config.anomaly}
          onMatch={(m) => patchConfig({ match: m })} onExtract={(e) => patchConfig({ extract: e })} onAnomaly={(v) => patchConfig({ anomaly: v })} disabled={disabled} />
      </TabsContent>
    </Tabs>
  )
}

function ControlBar({ attack, status, running, sent, total, errors, estimate, positions, balanced, actionErr, onStart, onPause, onResume, onStop }: {
  attack: IntruderAttack; status: string; running: boolean; sent: number; total: number; errors: number
  estimate: number | null; positions: number; balanced: boolean; actionErr: string
  onStart: () => void; onPause: () => void; onResume: () => void; onStop: () => void
}) {
  const pct = total > 0 ? Math.min(100, (sent / total) * 100) : 0
  const startedAt = attack.started_at ? new Date(attack.started_at).getTime() : 0
  const rate = status === 'running' && startedAt && sent > 0 ? (sent / Math.max(1, (Date.now() - startedAt) / 1000)) : 0
  const eta = rate > 0 && total > sent ? (total - sent) / rate : 0
  const canStart = positions > 0 && balanced && (estimate === null || estimate > 0)

  return (
    <div className="shrink-0 border-b border-line bg-panel">
      <div className="flex h-10 items-center gap-2 px-3">
        {status === 'running' ? (
          <Button size="sm" variant="warn" onClick={onPause}><Pause /> Pause</Button>
        ) : status === 'paused' ? (
          <Button size="sm" onClick={onResume}><Play /> Resume</Button>
        ) : (
          <Button size="sm" onClick={onStart} disabled={!canStart} title={canStart ? 'Start the attack' : 'Mark at least one payload position first'}><Play /> Start</Button>
        )}
        {running && <Button size="sm" variant="danger" onClick={onStop}><Square /> Stop</Button>}
        {(status === 'interrupted' || status === 'stopped') && attack.result_count > 0 && attack.result_count < attack.total && (
          <Button size="sm" variant="secondary" onClick={onResume}><Play /> Resume</Button>
        )}
        <Badge tone={status === 'running' ? 'ok' : status === 'failed' ? 'bad' : 'neutral'}>{status}</Badge>
        <span className="text-[11.5px] text-muted tabular">
          {running || sent > 0 ? `${formatNumber(sent)} / ${formatNumber(total)}` : estimate === null ? 'size depends on wordlist' : `${formatNumber(estimate)} requests`}
          {errors > 0 && <span className="text-bad"> · {formatNumber(errors)} errors</span>}
        </span>
        {status === 'running' && rate > 0 && <span className="text-[11px] text-faint tabular">{rate.toFixed(0)} req/s · ETA {eta > 90 ? `${Math.round(eta / 60)}m` : `${Math.round(eta)}s`}</span>}
        <div className="ml-auto flex items-center gap-1">
          <Button size="xs" variant="ghost" disabled={!attack.result_count} onClick={() => api.exportIntruder(attack.id, 'csv')} title="Export CSV"><Download /> CSV</Button>
          <Button size="xs" variant="ghost" disabled={!attack.result_count} onClick={() => api.exportIntruder(attack.id, 'json')} title="Export JSON">JSON</Button>
        </div>
      </div>
      {(running || sent > 0) && (
        <div className="h-1 w-full bg-elevated"><div className="h-full bg-accent transition-[width]" style={{ width: `${pct}%` }} /></div>
      )}
      {actionErr && <p className="border-t border-line bg-bad/10 px-3 py-1 text-[11.5px] text-bad">{actionErr}</p>}
      {attack.error && !actionErr && <p className="border-t border-line bg-bad/10 px-3 py-1 text-[11.5px] text-bad">{attack.error}</p>}
    </div>
  )
}

function ResultsPane({ attack, status }: { attack: IntruderAttack; status: string }) {
  const [sort, setSort] = useState<Sort>({ sort: 'idx', order: 'asc' })
  const [selected, setSelected] = useState<number | null>(null)
  const [statusFilter, setStatusFilter] = useState('')
  const [search, setSearch] = useState('')
  const [onlyAnomaly, setOnlyAnomaly] = useState(false)
  const [onlyMatched, setOnlyMatched] = useState(false)

  const filter = useMemo(() => ({
    sort: sort.sort, order: sort.order, status: statusFilter || undefined, search: search || undefined,
    anomaly: onlyAnomaly || undefined, matched: onlyMatched || undefined, limit: 2000, page: 1,
  }), [sort, statusFilter, search, onlyAnomaly, onlyMatched])

  const results = useQuery({
    queryKey: ['intruder-results', attack.id, filter],
    queryFn: () => api.intruderResults(attack.id, filter),
    enabled: !!attack.id,
    refetchInterval: RUNNING(status) ? 1500 : false,
  })
  const rows = results.data?.items ?? []
  const payloadCount = Math.max(1, attack.positions || attack.config?.sets?.length || 1)

  if (!attack.result_count && !RUNNING(status) && status !== 'finished') {
    return <EmptyState icon={<Crosshair />} title="No results yet">Configure the attack on the left and press <b>Start</b>.</EmptyState>
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-panel px-3 py-1.5">
        <Input className="h-7 w-48 font-mono text-[11.5px]" placeholder="payload contains…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search payloads" />
        <Select className="h-7 w-28 text-[11.5px]" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Status filter">
          <option value="">Any status</option>
          {['2xx', '3xx', '4xx', '5xx'].map((s) => <option key={s} value={s}>{s}</option>)}
        </Select>
        <label className="flex items-center gap-1.5 text-[11.5px] text-muted"><Switch checked={onlyAnomaly} onChange={setOnlyAnomaly} label="Anomalies" /></label>
        <label className="flex items-center gap-1.5 text-[11.5px] text-muted"><Switch checked={onlyMatched} onChange={setOnlyMatched} label="Matched" /></label>
        <span className="ml-auto text-[11px] text-faint tabular">
          {results.data ? `${formatNumber(results.data.total)} result${results.data.total === 1 ? '' : 's'}` : ''}{results.isFetching && ' · updating…'}
        </span>
      </div>
      <SplitPane id="intruder.results" direction="vertical" initial={60} min={20} max={90} className="flex-1">
        <div className="flex min-h-0 flex-1 flex-col">
          {results.isLoading ? <div className="p-4"><Spinner /></div>
            : !rows.length ? <EmptyState title="No matching results" />
            : <ResultsTable rows={rows} matchNames={attack.match_names ?? []} extractNames={attack.extract_names ?? []}
                payloadCount={payloadCount} selected={selected} onSelect={setSelected} sort={sort} onSort={setSort} />}
        </div>
        {selected !== null ? (
          <div className="min-h-0 flex-1 border-t border-line bg-panel">
            <ResultDetail attackId={attack.id} idx={selected} label={attack.name} onClose={() => setSelected(null)} />
          </div>
        ) : null}
      </SplitPane>
    </div>
  )
}