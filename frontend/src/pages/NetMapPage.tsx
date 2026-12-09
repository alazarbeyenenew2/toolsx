import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Copy, Download, Lock, Play, Plus, Radar, Search, Square, Trash2 } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { useNetmapDefaults, useNetmapList, useNetmapScan } from '@/lib/queries'
import {
  Badge, Button, Dialog, EmptyState, ErrorState, Field, Input, Select, Skeleton, Switch, Tabs, TabsContent, TabsList, TabsTrigger, Textarea,
} from '@/components/ui'
import { SplitPane } from '@/components/layout/Resizable'
import { HostMap } from '@/components/netmap/HostMap'
import { KIND_COLOR, hostKind } from '@/components/netmap/kinds'
import { NoProject, PageHeader } from './common'
import { cn, formatNumber, relativeTime } from '@/lib/utils'
import type { NetHost, NetPort, NetScan, NetScanStatus } from '@/lib/netmapTypes'

const STATUS_TONE: Record<NetScanStatus, 'info' | 'ok' | 'neutral' | 'bad' | 'warn'> = {
  running: 'info', completed: 'ok', stopped: 'neutral', failed: 'bad', interrupted: 'warn',
}

const PRESETS: { value: string; label: string }[] = [
  { value: 'top20', label: 'Top 20 ports' },
  { value: 'top100', label: 'Top 100 ports' },
  { value: 'web', label: 'Web ports' },
  { value: 'all', label: 'All 65535 ports' },
  { value: 'custom', label: 'Custom…' },
]

function isWeb(p: NetPort) {
  return p.service === 'http' || p.service === 'https' || p.service === 'http-proxy'
}
function portURL(ip: string, p: NetPort) {
  const tls = p.service === 'https' || !!p.tls
  const host = ip.includes(':') ? `[${ip}]` : ip
  const def = tls ? 443 : 80
  return `${tls ? 'https' : 'http'}://${host}${p.port === def ? '' : `:${p.port}`}/`
}

export function NetMapPage() {
  const projectId = useAppStore((s) => s.projectId)
  const scans = useNetmapList(projectId)
  const [selected, setSelected] = useState('')
  const [creating, setCreating] = useState(false)

  useEffect(() => {
    if (!selected && scans.data?.length) setSelected(scans.data[0].id)
  }, [scans.data, selected])

  if (!projectId) return <NoProject />

  return (
    <div className="flex h-full min-h-0 flex-col">
      <PageHeader
        title="Network Map"
        subtitle="Find live hosts, open TCP ports and the services behind them"
        actions={<Button size="sm" onClick={() => setCreating(true)}><Plus />New scan</Button>}
      />
      <SplitPane id="netmap.left" initial={260} min={180} max={480} unit="px" className="flex-1">
        <div className="flex min-h-0 flex-1 flex-col border-r border-line bg-panel">
          <div className="border-b border-line px-3 py-2 text-[11px] font-semibold uppercase tracking-wider text-muted">Scans</div>
          <div className="min-h-0 flex-1 overflow-auto">
            {scans.isLoading && <div className="space-y-2 p-3"><Skeleton className="h-10" /><Skeleton className="h-10" /></div>}
            {scans.error && <ErrorState error={scans.error} retry={() => scans.refetch()} />}
            {scans.data?.length === 0 && (
              <p className="p-3 text-[12px] text-muted">No scans yet. Start one to map hosts and services.</p>
            )}
            {scans.data?.map((s) => (
              <button key={s.id} type="button" onClick={() => setSelected(s.id)}
                className={cn('flex w-full flex-col gap-1 border-b border-line px-3 py-2 text-left hover:bg-elevated',
                  selected === s.id && 'bg-elevated')}>
                <span className="flex items-center gap-2">
                  <span className="truncate font-mono text-[12px] text-fg">{s.name}</span>
                  <Badge tone={STATUS_TONE[s.status]} className="ml-auto shrink-0">{s.status}</Badge>
                </span>
                <span className="text-[11px] text-muted">
                  {formatNumber(s.up_hosts)} up · {formatNumber(s.open_ports)} open ports · {relativeTime(s.created_at)}
                </span>
              </button>
            ))}
          </div>
        </div>
        <div className="flex min-h-0 flex-1 flex-col">
          {selected ? <ScanView id={selected} onDeleted={() => setSelected('')} /> : (
            <EmptyState icon={<Radar />} title="Map a network"
              action={<Button onClick={() => setCreating(true)}><Plus />New scan</Button>}>
              Enter IPs, CIDR ranges or hostnames. ToolsX finds which hosts answer, which TCP ports are open, and what runs on them.
              Only scan networks you are authorised to test.
            </EmptyState>
          )}
        </div>
      </SplitPane>
      <NewScanDialog open={creating} onOpenChange={setCreating} projectId={projectId} onCreated={(id) => setSelected(id)} />
    </div>
  )
}

function NewScanDialog({ open, onOpenChange, projectId, onCreated }: {
  open: boolean; onOpenChange: (o: boolean) => void; projectId: string; onCreated: (id: string) => void
}) {
  const defaults = useNetmapDefaults()
  const qc = useQueryClient()
  const notify = useAppStore((s) => s.notify)
  const [name, setName] = useState('')
  const [targets, setTargets] = useState('')
  const [preset, setPreset] = useState('top100')
  const [custom, setCustom] = useState('22,80,443,3389,8000-8100')
  const [discovery, setDiscovery] = useState(true)
  const [banners, setBanners] = useState(true)
  const [rdns, setRdns] = useState(true)
  const [concurrency, setConcurrency] = useState(200)
  const [timeout, setTimeoutMs] = useState(1000)

  const start = useMutation({
    mutationFn: () => api.startNetmap(projectId, {
      name: name.trim() || undefined, targets,
      options: { ports: preset === 'custom' ? custom : preset, discovery, banners, reverse_dns: rdns, concurrency, timeout_ms: timeout },
    }),
    onSuccess: (s) => {
      qc.invalidateQueries({ queryKey: ['netmap', projectId] })
      onCreated(s.id)
      onOpenChange(false)
      notify({ text: `Scanning ${formatNumber(s.total_hosts)} host${s.total_hosts === 1 ? '' : 's'}`, tone: 'ok' })
    },
  })
  const d = defaults.data

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="New network scan"
      description="TCP connect scan: no root needed. Hosts count as up when any probe port accepts or refuses a connection.">
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); start.mutate() }}>
        <Field label="Targets" hint={`IPs, CIDRs (up to /16), ranges like 10.0.0.1-50, or hostnames. Max ${formatNumber(d?.limits.hosts ?? 4096)} hosts.`}>
          <Textarea rows={3} value={targets} onChange={(e) => setTargets(e.target.value)} placeholder="192.168.1.0/24, 10.0.0.5, nas.lan"
            className="font-mono" autoFocus aria-label="Targets" />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Ports">
            <Select value={preset} onChange={(e) => setPreset(e.target.value)} aria-label="Port preset">
              {PRESETS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
            </Select>
          </Field>
          <Field label="Name (optional)">
            <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Office LAN" />
          </Field>
        </div>
        {preset === 'custom' && (
          <Field label="Custom ports" hint="Comma-separated ports and ranges; preset names like top20 also work.">
            <Input value={custom} onChange={(e) => setCustom(e.target.value)} className="font-mono" aria-label="Custom ports" />
          </Field>
        )}
        <div className="grid grid-cols-2 gap-3">
          <Field label="Parallel connections" hint={`1–${d?.limits.concurrency ?? 1000}`}>
            <Input type="number" min={1} max={d?.limits.concurrency ?? 1000} value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value))} />
          </Field>
          <Field label="Connect timeout (ms)" hint="Raise it for slow or distant networks">
            <Input type="number" min={100} max={d?.limits.timeout_ms ?? 10000} step={100} value={timeout} onChange={(e) => setTimeoutMs(Number(e.target.value))} />
          </Field>
        </div>
        <div className="grid grid-cols-1 gap-1 sm:grid-cols-3">
          <Switch checked={discovery} onChange={setDiscovery} label="Host discovery" hint="Skip hosts that don't answer" />
          <Switch checked={banners} onChange={setBanners} label="Service detection" hint="Grab banners and TLS certs" />
          <Switch checked={rdns} onChange={setRdns} label="Reverse DNS" hint="Look up host names" />
        </div>
        {d && (
          <p className="rounded border border-line bg-panel-2 px-2.5 py-1.5 text-[11px] text-muted">
            Private networks are {d.allow_private_networks ? 'allowed' : 'blocked'} on this server
            {d.allow_private_networks ? '' : ' (set WSW_NETMAP_ALLOW_PRIVATE_NETWORKS=true)'}. Link-local and cloud metadata addresses are always blocked.
          </p>
        )}
        {start.error && <ErrorState error={start.error} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button type="submit" disabled={!targets.trim() || start.isPending}><Play />{start.isPending ? 'Starting…' : 'Start scan'}</Button>
        </div>
      </form>
    </Dialog>
  )
}

function ScanView({ id, onDeleted }: { id: string; onDeleted: () => void }) {
  const scan = useNetmapScan(id)
  const qc = useQueryClient()
  const projectId = useAppStore((s) => s.projectId)
  const [host, setHost] = useState('')
  const [filter, setFilter] = useState('')
  const [service, setService] = useState('')

  const stop = useMutation({ mutationFn: () => api.stopNetmap(id), onSuccess: () => qc.invalidateQueries({ queryKey: ['netmap-scan', id] }) })
  const del = useMutation({
    mutationFn: () => api.deleteNetmap(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['netmap', projectId] }); onDeleted() },
  })

  const hosts = useMemo(() => scan.data?.hosts ?? [], [scan.data])
  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase()
    return hosts.filter((h) => (!service || h.ports.some((p) => p.service === service)) && (!q ||
      h.ip.includes(q) || (h.hostname ?? '').toLowerCase().includes(q) ||
      h.ports.some((p) => String(p.port) === q || p.service.includes(q) || (p.product ?? '').toLowerCase().includes(q) || (p.banner ?? '').toLowerCase().includes(q))))
  }, [hosts, filter, service])
  const highlight = useMemo(() => (filter || service ? new Set(filtered.map((h) => h.ip)) : undefined), [filter, service, filtered])
  const services = useMemo(() => {
    const m = new Map<string, { hosts: Set<string>; ports: Set<number>; products: Set<string> }>()
    for (const h of hosts) for (const p of h.ports) {
      if (!m.has(p.service)) m.set(p.service, { hosts: new Set(), ports: new Set(), products: new Set() })
      const e = m.get(p.service)!
      e.hosts.add(h.ip); e.ports.add(p.port)
      if (p.product) e.products.add(p.product)
    }
    return [...m.entries()].sort((a, b) => b[1].hosts.size - a[1].hosts.size)
  }, [hosts])

  if (scan.isLoading) return <div className="space-y-2 p-4"><Skeleton className="h-16" /><Skeleton className="h-64" /></div>
  if (scan.error) return <ErrorState error={scan.error} retry={() => scan.refetch()} />
  const s = scan.data!
  const current = hosts.find((h) => h.ip === host)
  const pct = s.total_hosts ? Math.round((s.done_hosts / s.total_hosts) * 100) : 0

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-4 py-2.5">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h2 className="truncate font-mono text-[13px] font-semibold">{s.name}</h2>
            <Badge tone={STATUS_TONE[s.status]}>{s.status}</Badge>
          </div>
          <p className="truncate text-[11px] text-muted">
            ports: {s.options.ports} · timeout {s.options.timeout_ms} ms · {s.options.concurrency} parallel
            {s.options.discovery === false && ' · no discovery'}
          </p>
        </div>
        <Stat label="Hosts up" value={`${formatNumber(s.up_hosts)} / ${formatNumber(s.total_hosts)}`} />
        <Stat label="Open ports" value={formatNumber(s.open_ports)} />
        <Stat label="Services" value={formatNumber(services.length)} />
        <div className="ml-auto flex items-center gap-2">
          <Button size="sm" variant="secondary" disabled={!hosts.length} onClick={() => exportCSV(s)}><Download />CSV</Button>
          {s.status === 'running'
            ? <Button size="sm" variant="warn" onClick={() => stop.mutate()} disabled={stop.isPending}><Square />Stop</Button>
            : <Button size="sm" variant="danger" onClick={() => { if (confirm('Delete this scan and its results?')) del.mutate() }}><Trash2 />Delete</Button>}
        </div>
        {s.status === 'running' && (
          <div className="flex w-full items-center gap-2">
            <div className="h-1.5 flex-1 overflow-hidden rounded bg-elevated" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
              <div className="h-full bg-accent transition-[width]" style={{ width: `${pct}%` }} />
            </div>
            <span className="text-[11px] tabular-nums text-muted">{formatNumber(s.done_hosts)} / {formatNumber(s.total_hosts)} hosts scanned</span>
          </div>
        )}
        {s.error && <p className="w-full text-[11px] text-warn">{s.error}</p>}
      </div>

      <div className="flex min-h-0 flex-1">
        <Tabs defaultValue="map" className="flex min-h-0 min-w-0 flex-1 flex-col">
          <TabsList className="whitespace-nowrap">
            <TabsTrigger value="map">Map</TabsTrigger>
            <TabsTrigger value="hosts">Hosts ({formatNumber(filtered.length)})</TabsTrigger>
            <TabsTrigger value="services">Services ({formatNumber(services.length)})</TabsTrigger>
            <div className="ml-auto flex min-w-0 shrink items-center gap-2 pb-1 pl-2">
              {service && <Badge tone="accent" className="cursor-pointer" onClick={() => setService('')}>service: {service} ✕</Badge>}
              <div className="relative min-w-0">
                <Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-faint" />
                <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter IP, port, service, banner…"
                  className="h-6 w-56 max-w-full pl-7 text-[11px]" aria-label="Filter hosts" />
              </div>
            </div>
          </TabsList>
          <TabsContent value="map" className="overflow-hidden">
            {hosts.length ? <HostMap hosts={hosts} selected={host} onSelect={setHost} highlight={highlight} /> : (
              <EmptyState icon={<Radar />} title={s.status === 'running' ? 'Scanning…' : 'No live hosts found'}>
                {s.status === 'running' ? 'Hosts appear here as soon as they answer.' : 'Nothing answered on the probed ports. Try disabling host discovery, a longer timeout, or more ports.'}
              </EmptyState>
            )}
          </TabsContent>
          <TabsContent value="hosts">
            <HostTable hosts={filtered} selected={host} onSelect={setHost} />
          </TabsContent>
          <TabsContent value="services">
            <table className="w-full text-[12px]">
              <thead className="sticky top-0 bg-panel text-left text-[11px] text-muted">
                <tr><th className="px-3 py-1.5 font-medium">Service</th><th className="px-3 py-1.5 font-medium">Hosts</th><th className="px-3 py-1.5 font-medium">Ports</th><th className="px-3 py-1.5 font-medium">Products</th></tr>
              </thead>
              <tbody>
                {services.map(([name, e]) => (
                  <tr key={name} className="cursor-pointer border-t border-line hover:bg-elevated" onClick={() => setService(name === service ? '' : name)}>
                    <td className="px-3 py-1.5 font-mono text-fg">{name}</td>
                    <td className="px-3 py-1.5 tabular-nums">{e.hosts.size}</td>
                    <td className="px-3 py-1.5 font-mono text-muted">{[...e.ports].sort((a, b) => a - b).join(', ')}</td>
                    <td className="px-3 py-1.5 text-muted">{[...e.products].slice(0, 4).join(' · ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TabsContent>
        </Tabs>
        {current && <HostDetail host={current} onClose={() => setHost('')} />}
      </div>
    </div>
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

function HostTable({ hosts, selected, onSelect }: { hosts: NetHost[]; selected: string; onSelect: (ip: string) => void }) {
  if (!hosts.length) return <EmptyState title="No hosts match" />
  return (
    <table className="w-full text-[12px]">
      <thead className="sticky top-0 bg-panel text-left text-[11px] text-muted">
        <tr>
          <th className="px-3 py-1.5 font-medium">Address</th><th className="px-3 py-1.5 font-medium">Hostname</th>
          <th className="px-3 py-1.5 font-medium">Latency</th><th className="px-3 py-1.5 font-medium">Open ports</th>
        </tr>
      </thead>
      <tbody>
        {hosts.map((h) => (
          <tr key={h.ip} onClick={() => onSelect(h.ip)}
            className={cn('cursor-pointer border-t border-line hover:bg-elevated', selected === h.ip && 'bg-elevated')}>
            <td className="whitespace-nowrap px-3 py-1.5 font-mono text-fg">
              <span className="mr-2 inline-block size-2 rounded-full" style={{ background: KIND_COLOR[hostKind(h)] }} />{h.ip}
            </td>
            <td className="max-w-56 truncate px-3 py-1.5 text-muted">{h.hostname || '—'}</td>
            <td className="whitespace-nowrap px-3 py-1.5 tabular-nums text-muted">{h.latency_ms.toFixed(1)} ms</td>
            <td className="px-3 py-1.5">
              <div className="flex flex-wrap gap-1">
                {h.ports.length ? h.ports.map((p) => <Badge key={p.port} tone={isWeb(p) ? 'info' : 'neutral'} className="font-mono">{p.port}/{p.service}</Badge>)
                  : <span className="text-faint">none</span>}
              </div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function HostDetail({ host, onClose }: { host: NetHost; onClose: () => void }) {
  const notify = useAppStore((s) => s.notify)
  const copy = (t: string) => { void navigator.clipboard.writeText(t); notify({ text: `Copied ${t}`, tone: 'ok' }) }
  return (
    <aside className="flex w-[320px] shrink-0 flex-col border-l border-line bg-panel">
      <div className="flex items-start gap-2 border-b border-line px-3 py-2">
        <div className="min-w-0">
          <p className="font-mono text-[13px] font-semibold">{host.ip}</p>
          <p className="truncate text-[11px] text-muted">{host.hostname || 'no reverse DNS'} · {host.latency_ms.toFixed(1)} ms</p>
        </div>
        <Button size="xs" variant="ghost" className="ml-auto" onClick={onClose} aria-label="Close host details">✕</Button>
      </div>
      <div className="min-h-0 flex-1 space-y-2 overflow-auto p-3">
        {host.ports.length === 0 && <p className="text-[12px] text-muted">Host answered, but none of the scanned ports are open.</p>}
        {host.ports.map((p) => (
          <div key={p.port} className="rounded border border-line bg-panel-2">
            <div className="flex items-center gap-2 px-2.5 py-1.5">
              <span className="font-mono text-[12px] font-semibold">{p.port}/tcp</span>
              <Badge tone={isWeb(p) ? 'info' : 'neutral'}>{p.service}</Badge>
              {p.tls && <Lock className="size-3 text-ok" aria-label="TLS" />}
              {isWeb(p) && (
                <Button size="xs" variant="ghost" className="ml-auto" onClick={() => copy(portURL(host.ip, p))} title="Copy URL"><Copy />URL</Button>
              )}
            </div>
            {p.product && <p className="px-2.5 pb-1 text-[11px] text-fg">{p.product}</p>}
            {p.tls && (
              <div className="space-y-0.5 border-t border-line px-2.5 py-1.5 text-[11px] text-muted">
                <p>{p.tls.version}{p.tls.self_signed && <span className="ml-1 text-warn">· self-signed</span>}</p>
                <p className="truncate" title={p.tls.subject}>Subject: {p.tls.subject || '—'}</p>
                <p className="truncate" title={p.tls.issuer}>Issuer: {p.tls.issuer || '—'}</p>
                {p.tls.dns_names?.length ? <p className="break-all">SAN: {p.tls.dns_names.join(', ')}</p> : null}
                <p className={cn(new Date(p.tls.not_after) < new Date() && 'text-bad')}>Expires: {new Date(p.tls.not_after).toLocaleDateString()}</p>
              </div>
            )}
            {p.banner && (
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all border-t border-line px-2.5 py-1.5 font-mono text-[10.5px] text-muted">{p.banner}</pre>
            )}
          </div>
        ))}
      </div>
    </aside>
  )
}

function exportCSV(s: NetScan) {
  const esc = (v: string | number) => `"${String(v).replace(/"/g, '""')}"`
  const rows = [['ip', 'hostname', 'latency_ms', 'port', 'service', 'product', 'tls_subject', 'banner']]
  for (const h of s.hosts ?? []) {
    if (!h.ports.length) rows.push([h.ip, h.hostname ?? '', String(h.latency_ms), '', '', '', '', ''])
    for (const p of h.ports) rows.push([h.ip, h.hostname ?? '', String(h.latency_ms), String(p.port), p.service, p.product ?? '', p.tls?.subject ?? '', p.banner ?? ''])
  }
  const blob = new Blob([rows.map((r) => r.map(esc).join(',')).join('\n')], { type: 'text/csv' })
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = `netmap-${s.name.replace(/[^\w.-]+/g, '_').slice(0, 40)}.csv`
  a.click()
  URL.revokeObjectURL(a.href)
}
