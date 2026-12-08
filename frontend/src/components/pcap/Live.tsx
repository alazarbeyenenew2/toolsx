import { useEffect, useMemo, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Activity, AlertTriangle, Camera, Circle, Info, Pause, Play, Radio, Square, Trash2 } from 'lucide-react'
import { Badge, Button, Card, CardHeader, Field, Input, Select, Spinner, Switch } from '@/components/ui'
import { api } from '@/lib/api'
import { useLiveEnv } from '@/lib/queries'
import { useAppStore } from '@/store/app'
import { cn, formatBytes } from '@/lib/utils'
import type { LiveInfo, LiveOptions, LivePkt, PcapCapture } from '@/lib/pcapTypes'
import { protoColor } from '@/components/pcap/colors'

const MAX_ROWS = 5000

// ---------------------------------------------------------------------------
// Start form

export function LiveStartCard({ projectId, onStarted }: { projectId: string; onStarted: (l: LiveInfo) => void }) {
  const env = useLiveEnv(true)
  const notify = useAppStore((s) => s.notify)
  const [o, setO] = useState<LiveOptions>({ iface: '', promisc: false, filter: '', max_packets: 0, max_seconds: 0, max_mb: 0, name: '' })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const ifaces = env.data?.interfaces ?? []
  const iface = o.iface || ifaces.find((i) => i.up && !i.loopback && i.name !== 'any')?.name || 'any'
  const sel = ifaces.find((i) => i.name === iface)
  const set = <K extends keyof LiveOptions>(k: K, v: LiveOptions[K]) => setO((p) => ({ ...p, [k]: v }))

  const start = async () => {
    setBusy(true)
    setErr('')
    try {
      const l = await api.startLive(projectId, { ...o, iface })
      notify({ text: `Capturing on ${l.options.iface} (${l.backend})`, tone: 'ok' })
      onStarted(l)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card>
      <CardHeader title="Live capture" icon={<Radio className="size-4 text-bad" />}
        actions={env.data && (
          <span className="text-[11px] text-faint">
            backend: {env.data.native ? 'AF_PACKET (native)' : env.data.tools?.[0] ?? 'none'}
          </span>
        )} />
      <div className="flex flex-col gap-3 p-3">
        {env.isLoading ? <Spinner /> : env.error ? <p className="text-[12px] text-bad">{(env.error as Error).message}</p> : !env.data?.enabled ? (
          <p className="text-[12px] text-muted">Live capture is disabled on this server (<code>pcap.live_capture=false</code>).</p>
        ) : (
          <>
            <Field label="Interface">
              <Select value={iface} onChange={(e) => set('iface', e.target.value)}>
                {ifaces.map((i) => (
                  <option key={i.name} value={i.name}>
                    {i.name === 'any' ? 'any — all interfaces (cooked)' : `${i.name}${i.up ? '' : ' (down)'}${i.addrs.length ? ' — ' + i.addrs.slice(0, 2).join(', ') : ''}`}
                  </option>
                ))}
              </Select>
            </Field>
            {sel && sel.name !== 'any' && (
              <p className="-mt-1 font-mono text-[11px] text-faint">
                {sel.mac && <>mac {sel.mac} · </>}mtu {sel.mtu}{sel.loopback && ' · loopback'}
              </p>
            )}
            <Field label="Capture filter (BPF)" hint={env.data.filter ? 'e.g. tcp port 443 or host 10.0.0.5 — uses ' + (env.data.tools?.[0] ?? 'dumpcap') + ' when set.' : 'Needs dumpcap or tcpdump on the server.'}>
              <Input value={o.filter} disabled={!env.data.filter} placeholder="optional" className="font-mono"
                onChange={(e) => set('filter', e.target.value)} />
            </Field>
            <div className="grid grid-cols-3 gap-2">
              <Field label="Max packets"><Input type="number" min={0} value={o.max_packets || ''} placeholder="∞" onChange={(e) => set('max_packets', Number(e.target.value) || 0)} /></Field>
              <Field label="Max seconds"><Input type="number" min={0} value={o.max_seconds || ''} placeholder="∞" onChange={(e) => set('max_seconds', Number(e.target.value) || 0)} /></Field>
              <Field label="Max MB"><Input type="number" min={0} max={1024} value={o.max_mb || ''} placeholder="1024" onChange={(e) => set('max_mb', Number(e.target.value) || 0)} /></Field>
            </div>
            <Field label="Name"><Input value={o.name} placeholder={`live-${iface}-<time>.pcap`} onChange={(e) => set('name', e.target.value)} /></Field>
            <Switch checked={o.promisc} onChange={(v) => set('promisc', v)} label="Promiscuous mode" hint="Also capture frames not addressed to this host." />
            {env.data.hint && (
              <p className="flex gap-1.5 rounded bg-warn/10 p-2 text-[11.5px] text-warn"><Info className="mt-0.5 size-3.5 shrink-0" />{env.data.hint}</p>
            )}
            {err && <p className="flex gap-1.5 rounded bg-bad/10 p-2 text-[11.5px] text-bad"><AlertTriangle className="mt-0.5 size-3.5 shrink-0" />{err}</p>}
            <Button onClick={start} disabled={busy}>{busy ? <Spinner className="size-3.5" /> : <Play />} Start capture</Button>
            <p className="text-[11px] text-faint">
              Captures run on the API server's interfaces. In Docker that is the container's network unless it uses <code>network_mode: host</code>.
            </p>
          </>
        )}
      </div>
    </Card>
  )
}

// ---------------------------------------------------------------------------
// Running session

export function LiveSession({ id, active, onCapture, onClose }: {
  id: string
  active: boolean
  /** A capture (final or snapshot) was produced; final=true when the session is over. */
  onCapture: (c: { id: string; name: string }, final: boolean) => void
  onClose: () => void
}) {
  const qc = useQueryClient()
  const notify = useAppStore((s) => s.notify)
  const [info, setInfo] = useState<LiveInfo | null>(null)
  const [rows, setRows] = useState<LivePkt[]>([])
  const [error, setError] = useState('')
  const [follow, setFollow] = useState(true)
  const [paused, setPaused] = useState(false)
  const [q, setQ] = useState('')
  const [busy, setBusy] = useState<'' | 'stop' | 'snap' | 'discard'>('')
  const [rate, setRate] = useState({ pps: 0, bps: 0 })
  const cursor = useRef(0)
  const last = useRef<{ t: number; p: number; b: number } | null>(null)
  const pausedRef = useRef(paused)
  pausedRef.current = paused
  const handled = useRef(false)
  const scroller = useRef<HTMLDivElement>(null)
  const cb = useRef({ onCapture, onClose })
  cb.current = { onCapture, onClose }

  useEffect(() => {
    let alive = true
    let timer = 0
    const tick = async () => {
      try {
        const v = await api.getLive(id, cursor.current)
        if (!alive) return
        const { tail, ...rest } = v
        setInfo(rest)
        setError('')
        if (tail.length) {
          cursor.current = tail[tail.length - 1].seq
          if (!pausedRef.current) setRows((r) => { const n = r.concat(tail); return n.length > MAX_ROWS ? n.slice(n.length - MAX_ROWS) : n })
        }
        const now = performance.now()
        if (last.current && now > last.current.t) {
          const dt = (now - last.current.t) / 1000
          setRate({ pps: Math.max(0, (v.packets - last.current.p) / dt), bps: Math.max(0, (v.bytes - last.current.b) / dt) })
        }
        last.current = { t: now, p: v.packets, b: v.bytes }
        if (v.status === 'done' && v.capture_id && !handled.current) {
          handled.current = true
          qc.invalidateQueries({ queryKey: ['pcap', v.project_id] })
          notify({ text: `Analysed ${v.name}: ${v.packets.toLocaleString()} packets`, tone: 'ok' })
          api.discardLive(id).catch(() => {})
          cb.current.onCapture({ id: v.capture_id, name: v.name }, true)
          return
        }
        if (v.status === 'error' || v.status === 'discarded') return
      } catch (e) {
        if (!alive) return
        setError((e as Error).message)
        if ((e as { status?: number }).status === 404) return
      }
      timer = window.setTimeout(tick, 1000)
    }
    tick()
    return () => { alive = false; window.clearTimeout(timer) }
  }, [id, qc, notify])

  useEffect(() => {
    if (follow && active && scroller.current) scroller.current.scrollTop = scroller.current.scrollHeight
  }, [rows, follow, active])

  const shown = useMemo(() => {
    const t = q.trim().toLowerCase()
    if (!t) return rows
    return rows.filter((r) => r.p.toLowerCase().includes(t) || r.src.includes(t) || r.dst.includes(t) || r.n.toLowerCase().includes(t)
      || String(r.sp) === t || String(r.dp) === t)
  }, [rows, q])

  const act = async (k: 'stop' | 'snap' | 'discard') => {
    setBusy(k)
    try {
      if (k === 'stop') setInfo(await api.stopLive(id))
      if (k === 'snap') {
        const c: PcapCapture = await api.snapshotLive(id)
        qc.invalidateQueries({ queryKey: ['pcap', c.project_id] })
        notify({ text: `Snapshot ${c.file_name}: ${c.packets.toLocaleString()} packets`, tone: 'ok' })
        onCapture({ id: c.id, name: c.file_name }, false)
      }
      if (k === 'discard') {
        await api.discardLive(id)
        qc.invalidateQueries({ queryKey: ['live'] })
        onClose()
      }
    } catch (e) {
      notify({ text: (e as Error).message, tone: 'bad' })
    } finally {
      setBusy('')
    }
  }

  if (!info) {
    return error
      ? <div className="flex flex-col items-start gap-3 p-6 text-[12px] text-bad">{error}<Button variant="secondary" onClick={onClose}>Close tab</Button></div>
      : <div className="flex items-center gap-2 p-6 text-[12px] text-muted"><Spinner /> Connecting…</div>
  }
  const running = info.status === 'running'
  const lim = info.options
  const totalP = info.protocols.reduce((a, p) => a + p.packets, 0) || 1

  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line bg-panel px-3 py-2 text-[12px]">
        <span className={cn('flex items-center gap-1.5 font-medium', running ? 'text-bad' : info.status === 'error' ? 'text-bad' : 'text-muted')}>
          {running ? <Circle className="size-2.5 animate-pulse fill-current" /> : info.status === 'analyzing' ? <Spinner className="size-3" /> : <Square className="size-3" />}
          {running ? 'Recording' : info.status === 'analyzing' ? 'Analysing…' : info.status === 'error' ? 'Failed' : info.status}
        </span>
        <Stat k="iface" v={info.options.iface} mono />
        <Stat k="via" v={info.backend} mono />
        {info.options.filter && <Stat k="filter" v={info.options.filter} mono />}
        <Stat k="time" v={fmtDur(info.elapsed) + (lim.max_seconds ? ` / ${fmtDur(lim.max_seconds)}` : '')} />
        <Stat k="packets" v={info.packets.toLocaleString() + (lim.max_packets ? ` / ${lim.max_packets.toLocaleString()}` : '')} />
        <Stat k="data" v={formatBytes(info.bytes)} />
        {running && <Stat k="rate" v={`${Math.round(rate.pps).toLocaleString()} pkt/s · ${formatBytes(rate.bps)}/s`} />}
        <Stat k="file" v={`${formatBytes(info.file_bytes)} / ${formatBytes(lim.max_mb * 1048576)}`} />
        <div className="ml-auto flex items-center gap-2">
          {running && (
            <>
              <Button variant="secondary" size="sm" disabled={!!busy || info.packets === 0} onClick={() => act('snap')}
                title="Analyse what has been captured so far in a new tab; recording continues">
                {busy === 'snap' ? <Spinner className="size-3.5" /> : <Camera />} Analyse snapshot
              </Button>
              <Button size="sm" disabled={!!busy} onClick={() => act('stop')}>
                {busy === 'stop' ? <Spinner className="size-3.5" /> : <Square />} Stop &amp; analyse
              </Button>
            </>
          )}
          <Button variant="ghost" size="sm" disabled={!!busy || info.status === 'analyzing'} onClick={() => act('discard')}
            title={running ? 'Stop without saving' : 'Close'}>
            <Trash2 /> {running ? 'Discard' : 'Close'}
          </Button>
        </div>
      </div>
      {(info.error || error) && (
        <p className="flex items-center gap-1.5 border-b border-line bg-bad/10 px-3 py-1.5 text-[12px] text-bad">
          <AlertTriangle className="size-3.5 shrink-0" />{info.error || error}
        </p>
      )}

      <div className="flex min-h-0 flex-1">
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="flex items-center gap-2 border-b border-line px-3 py-1.5">
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Quick search: protocol, address, port or info" className="h-7 max-w-md text-[12px]" />
            <span className="text-[11px] text-faint">{shown.length.toLocaleString()} of last {rows.length.toLocaleString()} shown</span>
            <div className="ml-auto flex items-center gap-1">
              <Button variant={paused ? 'secondary' : 'ghost'} size="sm" onClick={() => setPaused((p) => !p)} title="Freeze the view (recording continues)">
                {paused ? <Play /> : <Pause />} {paused ? 'Resume view' : 'Pause view'}
              </Button>
              <Button variant={follow ? 'secondary' : 'ghost'} size="sm" onClick={() => setFollow((f) => !f)}>
                <Activity /> Follow
              </Button>
            </div>
          </div>
          <div ref={scroller} className="min-h-0 flex-1 overflow-auto font-mono text-[11.5px]"
            onWheel={(e) => { if (e.deltaY < 0 && follow) setFollow(false) }}>
            <table className="w-full table-fixed border-collapse">
              <thead className="sticky top-0 z-10 bg-panel text-left text-[10.5px] uppercase tracking-wide text-faint">
                <tr>
                  <th className="w-14 px-2 py-1 font-medium">No.</th>
                  <th className="w-20 px-2 py-1 font-medium">Time</th>
                  <th className="w-[19%] px-2 py-1 font-medium">Source</th>
                  <th className="w-[19%] px-2 py-1 font-medium">Destination</th>
                  <th className="w-20 px-2 py-1 font-medium">Protocol</th>
                  <th className="w-14 px-2 py-1 text-right font-medium">Len</th>
                  <th className="px-2 py-1 font-medium">Info</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.seq} className="border-b border-line/40 hover:bg-elevated">
                    <td className="px-2 py-0.5 text-faint">{r.seq}</td>
                    <td className="px-2 py-0.5 text-muted">{r.t.toFixed(3)}</td>
                    <td className="truncate px-2 py-0.5">{r.src}{r.sp ? <span className="text-faint">:{r.sp}</span> : null}</td>
                    <td className="truncate px-2 py-0.5">{r.dst}{r.dp ? <span className="text-faint">:{r.dp}</span> : null}</td>
                    <td className="px-2 py-0.5"><span style={{ color: protoColor(r.p) }}>{r.p}</span></td>
                    <td className="px-2 py-0.5 text-right text-muted">{r.l}</td>
                    <td className="truncate px-2 py-0.5 text-muted" title={r.n}>{r.n}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.length === 0 && running && (
              <div className="flex items-center gap-2 p-6 font-sans text-[12px] text-muted"><Spinner /> Waiting for packets…</div>
            )}
          </div>
        </div>
        <aside className="hidden w-60 shrink-0 overflow-auto border-l border-line p-3 lg:block">
          <p className="mb-2 text-[11px] font-medium uppercase tracking-wide text-muted">Protocols</p>
          <div className="flex flex-col gap-1.5">
            {info.protocols.slice(0, 16).map((p) => (
              <div key={p.name} className="text-[11.5px]">
                <div className="flex justify-between"><span style={{ color: protoColor(p.name) }}>{p.name}</span><span className="text-faint">{p.packets.toLocaleString()}</span></div>
                <div className="mt-0.5 h-1 rounded bg-elevated"><div className="h-1 rounded" style={{ width: `${(p.packets / totalP) * 100}%`, background: protoColor(p.name) }} /></div>
              </div>
            ))}
            {info.protocols.length === 0 && <p className="text-[11.5px] text-faint">Nothing yet.</p>}
          </div>
          {!!info.snapshots?.length && (
            <>
              <p className="mb-1 mt-4 text-[11px] font-medium uppercase tracking-wide text-muted">Snapshots</p>
              <Badge>{info.snapshots.length} analysed</Badge>
            </>
          )}
        </aside>
      </div>
    </div>
  )
}

function Stat({ k, v, mono }: { k: string; v: string; mono?: boolean }) {
  return <span className="flex items-baseline gap-1"><span className="text-faint">{k}</span><span className={cn('text-fg', mono && 'font-mono')}>{v}</span></span>
}

function fmtDur(s: number): string {
  s = Math.floor(s)
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60
  return (h ? `${h}:${String(m).padStart(2, '0')}` : `${m}`) + `:${String(x).padStart(2, '0')}`
}
