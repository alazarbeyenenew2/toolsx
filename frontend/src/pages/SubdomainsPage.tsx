import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Bug, Copy, Download, Globe, Play, Plus, Radar, Search, Square, Trash2 } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { useSubdomainList, useSubdomainScan, useWordlists } from '@/lib/queries'
import {
  Badge, Button, Dialog, EmptyState, ErrorState, Field, Input, Select, Skeleton, Switch,
} from '@/components/ui'
import { SplitPane } from '@/components/layout/Resizable'
import { NoProject, PageHeader } from './common'
import { cn, formatNumber, relativeTime } from '@/lib/utils'
import type { SubResult, SubScan, SubStatus } from '@/lib/netmapTypes'
import { MAX_TARGETS, fromDefaults, type FormState } from '@/lib/scanConfig'

const STATUS_TONE: Record<SubStatus, 'info' | 'ok' | 'neutral' | 'warn'> = {
  running: 'info', completed: 'ok', stopped: 'neutral', interrupted: 'warn',
}
const SOURCE_LABEL: Record<string, string> = { ct: 'cert log', wordlist: 'wordlist', apex: 'apex' }
const MAX_NETMAP_HOSTS = 4096

export function SubdomainsPage() {
  const projectId = useAppStore((s) => s.projectId)
  const list = useSubdomainList(projectId)
  const [selected, setSelected] = useState('')
  const [creating, setCreating] = useState(false)
  const runs = list.data?.items

  useEffect(() => {
    if (!selected && runs?.length) setSelected(runs[0].id)
  }, [runs, selected])

  if (!projectId) return <NoProject />

  return (
    <div className="flex h-full min-h-0 flex-col">
      <PageHeader
        title="Subdomains"
        subtitle="Find subdomains from certificate logs and DNS brute force"
        actions={<Button size="sm" onClick={() => setCreating(true)}><Plus />New discovery</Button>}
      />
      <SplitPane id="subdomains.left" initial={260} min={180} max={480} unit="px" className="flex-1">
        <div className="flex min-h-0 flex-1 flex-col border-r border-line bg-panel">
          <div className="border-b border-line px-3 py-2 text-[11px] font-semibold uppercase tracking-wider text-muted">Runs</div>
          <div className="min-h-0 flex-1 overflow-auto">
            {list.isLoading && <div className="space-y-2 p-3"><Skeleton className="h-10" /><Skeleton className="h-10" /></div>}
            {list.error && <ErrorState error={list.error} retry={() => list.refetch()} />}
            {runs?.length === 0 && <p className="p-3 text-[12px] text-muted">No runs yet.</p>}
            {runs?.map((s) => (
              <button key={s.id} type="button" onClick={() => setSelected(s.id)}
                className={cn('flex w-full flex-col gap-1 border-b border-line px-3 py-2 text-left hover:bg-elevated', selected === s.id && 'bg-elevated')}>
                <span className="flex items-center gap-2">
                  <span className="truncate font-mono text-[12px] text-fg">{s.domain}</span>
                  <Badge tone={STATUS_TONE[s.status]} className="ml-auto shrink-0">{s.status}</Badge>
                </span>
                <span className="text-[11px] text-muted">{formatNumber(s.found)} found · {relativeTime(s.created_at)}</span>
              </button>
            ))}
          </div>
        </div>
        <div className="flex min-h-0 flex-1 flex-col">
          {selected ? <RunView id={selected} onDeleted={() => setSelected('')} /> : (
            <EmptyState icon={<Globe />} title="Discover subdomains"
              action={<Button onClick={() => setCreating(true)}><Plus />New discovery</Button>}>
              Enter a domain. ToolsX checks certificate transparency logs and tries common names over DNS, then you can port scan what it finds in Network Map.
            </EmptyState>
          )}
        </div>
      </SplitPane>
      <NewRunDialog open={creating} onOpenChange={setCreating} projectId={projectId} builtinSize={list.data?.builtin_size ?? 0}
        onCreated={setSelected} />
    </div>
  )
}

function NewRunDialog({ open, onOpenChange, projectId, builtinSize, onCreated }: {
  open: boolean; onOpenChange: (o: boolean) => void; projectId: string; builtinSize: number; onCreated: (id: string) => void
}) {
  const wordlists = useWordlists()
  const qc = useQueryClient()
  const notify = useAppStore((s) => s.notify)
  const [domain, setDomain] = useState('')
  const [wordlist, setWordlist] = useState('builtin')
  const [ct, setCt] = useState(true)
  const [concurrency, setConcurrency] = useState(50)

  const start = useMutation({
    mutationFn: () => api.startSubdomains(projectId, { domain, options: { wordlist, ct, concurrency } }),
    onSuccess: (s) => {
      qc.invalidateQueries({ queryKey: ['subdomains', projectId] })
      onCreated(s.id)
      onOpenChange(false)
      notify({ text: `Discovering subdomains of ${s.domain}`, tone: 'ok' })
    },
  })

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="New subdomain discovery"
      description="Uses the server's DNS resolver. Names that only hit a wildcard DNS record are filtered out.">
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); start.mutate() }}>
        <Field label="Domain">
          <Input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" className="font-mono" autoFocus aria-label="Domain" />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="DNS brute-force wordlist">
            <Select value={wordlist} onChange={(e) => setWordlist(e.target.value)} aria-label="Wordlist">
              <option value="builtin">Built-in ({formatNumber(builtinSize)} names)</option>
              <option value="none">None (certificate logs only)</option>
              {wordlists.data?.map((w) => <option key={w.id} value={w.id}>{w.name} ({formatNumber(w.entry_count)})</option>)}
            </Select>
          </Field>
          <Field label="Parallel lookups" hint="1–500">
            <Input type="number" min={1} max={500} value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value))} />
          </Field>
        </div>
        <Switch checked={ct} onChange={setCt} label="Certificate transparency (crt.sh)"
          hint="Finds names from issued TLS certificates. Sends the domain to crt.sh, a public third-party service." />
        {start.error && <ErrorState error={start.error} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button type="submit" disabled={!domain.trim() || start.isPending}><Play />{start.isPending ? 'Starting…' : 'Start'}</Button>
        </div>
      </form>
    </Dialog>
  )
}

function RunView({ id, onDeleted }: { id: string; onDeleted: () => void }) {
  const run = useSubdomainScan(id)
  const qc = useQueryClient()
  const navigate = useNavigate()
  const notify = useAppStore((s) => s.notify)
  const projectId = useAppStore((s) => s.projectId)
  const [filter, setFilter] = useState('')
  const [onlyResolved, setOnlyResolved] = useState(false)
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [spiderOpen, setSpiderOpen] = useState(false)

  useEffect(() => { setPicked(new Set()) }, [id])

  const stop = useMutation({ mutationFn: () => api.stopSubdomains(id), onSuccess: () => qc.invalidateQueries({ queryKey: ['subdomain-scan', id] }) })
  const del = useMutation({
    mutationFn: () => api.deleteSubdomains(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['subdomains', projectId] }); onDeleted() },
  })

  const results = useMemo(() => run.data?.results ?? [], [run.data])
  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase()
    return results.filter((r) => (!onlyResolved || r.ips.length > 0) &&
      (!q || r.name.includes(q) || r.ips.some((ip) => ip.includes(q)) || (r.cname ?? '').includes(q)))
  }, [results, filter, onlyResolved])
  const uniqueIPs = useMemo(() => new Set(results.flatMap((r) => r.ips)).size, [results])

  const portScan = useMutation({
    mutationFn: (names: string[]) => api.startNetmap(projectId, {
      name: `${run.data?.domain} subdomains`, targets: names.join('\n'), options: { ports: 'top100', concurrency: 200, timeout_ms: 1000 },
    }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['netmap', projectId] })
      navigate('/netmap')
    },
    onError: (e) => notify({ text: `Network Map: ${(e as Error).message}`, tone: 'bad' }),
  })

  if (run.isLoading) return <div className="space-y-2 p-4"><Skeleton className="h-16" /><Skeleton className="h-64" /></div>
  if (run.error) return <ErrorState error={run.error} retry={() => run.refetch()} />
  const s = run.data!
  const pct = s.total ? Math.round((s.done / s.total) * 100) : 0
  // Only names that resolve can be port scanned (Network Map resolves them again).
  const scannable = (list: SubResult[]) => list.filter((r) => r.ips.length > 0 && !r.name.includes('_')).map((r) => r.name)
  const chosen = picked.size ? rows.filter((r) => picked.has(r.name)) : rows
  const targets = scannable(chosen)
  const allPicked = rows.length > 0 && rows.every((r) => picked.has(r.name))

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-4 py-2.5">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h2 className="truncate font-mono text-[13px] font-semibold">{s.domain}</h2>
            <Badge tone={STATUS_TONE[s.status]}>{s.status}</Badge>
          </div>
          <p className="truncate text-[11px] text-muted">
            wordlist: {s.options.wordlist === 'builtin' || s.options.wordlist === 'none' ? s.options.wordlist : 'imported'}
            {' · '}cert logs {s.options.ct === false ? 'off' : 'on'} · {s.options.concurrency} parallel
          </p>
        </div>
        <Stat label="Found" value={formatNumber(s.found)} />
        <Stat label="Unique IPs" value={formatNumber(uniqueIPs)} />
        <Stat label="Checked" value={`${formatNumber(s.done)} / ${formatNumber(s.total)}`} />
        <div className="ml-auto flex items-center gap-2">
          <Button size="sm" variant="secondary" disabled={!rows.length} onClick={() => copyNames(chosen.map((r) => r.name), notify)}><Copy />Copy</Button>
          <Button size="sm" variant="secondary" disabled={!results.length} onClick={() => exportCSV(s)}><Download />CSV</Button>
          <Button size="sm" variant="secondary" disabled={!targets.length} onClick={() => setSpiderOpen(true)}
            title="Open these names as Spider targets">
            <Bug />Spider {picked.size ? 'selected' : 'all'} ({formatNumber(targets.length)})
          </Button>
          <Button size="sm" disabled={!targets.length || targets.length > MAX_NETMAP_HOSTS || portScan.isPending}
            title={targets.length > MAX_NETMAP_HOSTS ? `Network Map takes up to ${MAX_NETMAP_HOSTS} hosts; select fewer` : 'Port scan the resolved names (top 100 ports)'}
            onClick={() => portScan.mutate(targets)}>
            <Radar />Port scan {picked.size ? 'selected' : 'all'} ({formatNumber(targets.length)})
          </Button>
          {s.status === 'running'
            ? <Button size="sm" variant="warn" onClick={() => stop.mutate()} disabled={stop.isPending}><Square />Stop</Button>
            : <Button size="sm" variant="danger" onClick={() => { if (confirm('Delete this run and its results?')) del.mutate() }}><Trash2 />Delete</Button>}
        </div>
        {s.status === 'running' && (
          <div className="flex w-full items-center gap-2">
            <div className="h-1.5 flex-1 overflow-hidden rounded bg-elevated" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
              <div className="h-full bg-accent transition-[width]" style={{ width: `${pct}%` }} />
            </div>
            <span className="text-[11px] tabular-nums text-muted">{s.total ? `${pct}%` : 'Querying certificate logs…'}</span>
          </div>
        )}
        {s.notes.length > 0 && (
          <ul className="w-full space-y-0.5 text-[11px] text-muted">
            {s.notes.map((n, i) => <li key={i} className={cn(n.includes('failed') && 'text-warn')}>• {n}</li>)}
          </ul>
        )}
      </div>

      <SpiderDialog open={spiderOpen} onOpenChange={setSpiderOpen} names={targets} />
      <div className="flex items-center gap-3 border-b border-line px-4 py-1.5">
        <div className="relative w-64 max-w-full">
          <Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-faint" />
          <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter name, IP, CNAME…" className="h-6 pl-7 text-[11px]" aria-label="Filter subdomains" />
        </div>
        <label className="flex items-center gap-1.5 text-[11px] text-muted">
          <input type="checkbox" checked={onlyResolved} onChange={(e) => setOnlyResolved(e.target.checked)} />Only names that resolve
        </label>
        <span className="ml-auto text-[11px] text-muted">{picked.size ? `${picked.size} selected` : `${formatNumber(rows.length)} shown`}</span>
      </div>

      <div className="min-h-0 flex-1 overflow-auto">
        {rows.length === 0 ? (
          <EmptyState icon={<Globe />} title={s.status === 'running' ? 'Looking…' : 'No subdomains found'}>
            {s.status === 'running' ? 'Names appear here as they resolve.' : 'Try a bigger wordlist, or turn on certificate transparency.'}
          </EmptyState>
        ) : (
          <table className="w-full text-[12px]">
            <thead className="sticky top-0 bg-panel text-left text-[11px] text-muted">
              <tr>
                <th className="w-8 px-3 py-1.5">
                  <input type="checkbox" aria-label="Select all" checked={allPicked}
                    onChange={() => setPicked(allPicked ? new Set() : new Set(rows.map((r) => r.name)))} />
                </th>
                <th className="px-3 py-1.5 font-medium">Name</th>
                <th className="px-3 py-1.5 font-medium">Addresses</th>
                <th className="px-3 py-1.5 font-medium">CNAME</th>
                <th className="px-3 py-1.5 font-medium">Source</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.name} className="border-t border-line hover:bg-elevated">
                  <td className="px-3 py-1.5">
                    <input type="checkbox" aria-label={`Select ${r.name}`} checked={picked.has(r.name)} onChange={() => setPicked((p) => {
                      const n = new Set(p)
                      if (n.has(r.name)) n.delete(r.name)
                      else n.add(r.name)
                      return n
                    })} />
                  </td>
                  <td className="whitespace-nowrap px-3 py-1.5 font-mono text-fg">{r.name}</td>
                  <td className="px-3 py-1.5 font-mono text-muted">
                    {r.ips.length ? r.ips.slice(0, 4).join(', ') + (r.ips.length > 4 ? ` +${r.ips.length - 4}` : '') : <span className="text-faint">no longer resolves</span>}
                  </td>
                  <td className="max-w-64 truncate px-3 py-1.5 font-mono text-muted" title={r.cname}>{r.cname || '—'}</td>
                  <td className="px-3 py-1.5">
                    <div className="flex gap-1 whitespace-nowrap">{r.sources.map((src) => <Badge key={src} tone={src === 'ct' ? 'info' : 'neutral'}>{SOURCE_LABEL[src] ?? src}</Badge>)}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

// SpiderDialog turns discovered names into Spider targets. It fills the
// Spider form (keeping its other settings) and opens it for review, so the
// scans only start when the user presses Start there.
function SpiderDialog({ open, onOpenChange, names }: { open: boolean; onOpenChange: (o: boolean) => void; names: string[] }) {
  const projectId = useAppStore((s) => s.projectId)
  const draft = useAppStore((s) => s.spiderDrafts[projectId]) as FormState | undefined
  const setDraft = useAppStore((s) => s.setSpiderDraft)
  const notify = useAppStore((s) => s.notify)
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [scheme, setScheme] = useState<'https' | 'http' | 'both'>('https')
  const [mode, setMode] = useState<'replace' | 'append'>('replace')
  const [error, setError] = useState('')

  const urls = names.flatMap((n) => (scheme === 'both' ? [`https://${n}/`, `http://${n}/`] : [`${scheme}://${n}/`]))
  const existing = (draft?.targets ?? []).filter((t) => t.trim())
  const merged = mode === 'append' ? [...new Set([...existing, ...urls])] : urls
  const tooMany = merged.length > MAX_TARGETS

  const apply = async () => {
    setError('')
    try {
      const base = draft && Array.isArray(draft.targets)
        ? draft
        : fromDefaults((await qc.fetchQuery({ queryKey: ['spider-defaults'], queryFn: api.spiderDefaults })).defaults, '')
      setDraft(projectId, { ...base, targets: merged })
      onOpenChange(false)
      notify({ text: `${merged.length} Spider target${merged.length === 1 ? '' : 's'} ready: review the settings and press Start`, tone: 'ok' })
      navigate('/spider')
    } catch (e) {
      setError((e as Error).message)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Send to Spider"
      description="Fills the Spider form with these names. Each one becomes its own scan; nothing starts until you press Start on the Spider page.">
      <div className="flex flex-col gap-3">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Scheme">
            <Select value={scheme} onChange={(e) => setScheme(e.target.value as typeof scheme)} aria-label="Scheme">
              <option value="https">https://</option>
              <option value="http">http://</option>
              <option value="both">Both (2 targets per name)</option>
            </Select>
          </Field>
          <Field label="Existing Spider targets">
            <Select value={mode} onChange={(e) => setMode(e.target.value as typeof mode)} aria-label="Existing targets">
              <option value="replace">Replace them</option>
              <option value="append">Keep them and add these ({formatNumber(existing.length)} now)</option>
            </Select>
          </Field>
        </div>
        <pre className="max-h-40 overflow-auto rounded border border-line bg-panel-2 px-2.5 py-1.5 font-mono text-[11px] text-muted">
          {urls.slice(0, 50).join('\n')}{urls.length > 50 ? `\n… and ${urls.length - 50} more` : ''}
        </pre>
        {tooMany && <p className="text-[12px] text-warn">That makes {formatNumber(merged.length)} targets; the Spider takes up to {MAX_TARGETS} per batch. Select fewer names.</p>}
        {error && <ErrorState error={error} />}
        <div className="flex items-center justify-end gap-2">
          <span className="mr-auto text-[11px] text-muted">{formatNumber(merged.length)} target{merged.length === 1 ? '' : 's'}</span>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button disabled={!urls.length || tooMany} onClick={() => void apply()}><Bug />Open in Spider</Button>
        </div>
      </div>
    </Dialog>
  )
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-col">
      <span className="text-[10px] uppercase tracking-wider text-faint">{label}</span>
      <span className="text-[13px] font-semibold tabular-nums">{value}</span>
    </div>
  )
}

function copyNames(names: string[], notify: (t: { text: string; tone: 'ok' }) => void) {
  void navigator.clipboard.writeText(names.join('\n'))
  notify({ text: `Copied ${names.length} names`, tone: 'ok' })
}

function exportCSV(s: SubScan) {
  const esc = (v: string) => `"${v.replace(/"/g, '""')}"`
  const lines = ['name,ips,cname,sources', ...(s.results ?? []).map((r) => [r.name, r.ips.join(' '), r.cname ?? '', r.sources.join(' ')].map(esc).join(','))]
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv' }))
  a.download = `subdomains-${s.domain}.csv`
  a.click()
  URL.revokeObjectURL(a.href)
}
