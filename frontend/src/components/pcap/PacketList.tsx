// Virtualized packet list (handles hundreds of thousands of rows) with a
// dissection tree and a hex view where hovering a field highlights its bytes.
import { useEffect, useMemo, useRef, useState } from 'react'
import { ChevronDown, ChevronRight, GitBranch, Waypoints } from 'lucide-react'
import { Button, ErrorState, Spinner } from '@/components/ui'
import { ResizeHandle, usePersistentSize } from '@/components/layout/Resizable'
import { usePcapPacket } from '@/lib/queries'
import { cn } from '@/lib/utils'
import type { PcapField, PcapHost, PcapPkt } from '@/lib/pcapTypes'
import { protoColor } from './colors'

const ROW_H = 22

function rowTone(p: PcapPkt): string {
  if (p.re) return 'text-[#fca5a5]'
  if (p.tf?.includes('R')) return 'bg-[#f87171]/10'
  if (p.tf?.includes('S') || p.tf?.includes('F')) return 'bg-white/[0.035]'
  return ''
}

export function PacketList({ captureId, packets, rows, hosts, selected, onSelect, onFollow, onLadder }: {
  captureId: string
  packets: PcapPkt[]
  rows: number[] // indices into packets, filtered
  hosts: PcapHost[]
  selected: number // frame number, 0 none
  onSelect: (frame: number) => void
  onFollow: (flow: number) => void
  onLadder: (flow: number) => void
}) {
  const scrollRef = useRef<HTMLDivElement>(null)
  const [scrollTop, setScrollTop] = useState(0)
  const [viewH, setViewH] = useState(400)
  const [detailH, setDetailH, resetDetailH] = usePersistentSize('pcap.detail', 300, 120, 700)

  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const ro = new ResizeObserver(([e]) => setViewH(e.contentRect.height))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const rowOfFrame = useMemo(() => {
    const m = new Map<number, number>()
    rows.forEach((ix, r) => m.set(packets[ix].i, r))
    return m
  }, [rows, packets])

  // Keep the selection in view.
  useEffect(() => {
    const r = rowOfFrame.get(selected)
    const el = scrollRef.current
    if (r === undefined || !el) return
    const top = r * ROW_H
    if (top < el.scrollTop || top + ROW_H > el.scrollTop + el.clientHeight) el.scrollTop = top - el.clientHeight / 3
  }, [selected, rowOfFrame])

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== 'PageDown' && e.key !== 'PageUp') return
    e.preventDefault()
    const cur = rowOfFrame.get(selected) ?? -1
    const step = e.key.startsWith('Page') ? Math.floor(viewH / ROW_H) : 1
    const next = Math.max(0, Math.min(rows.length - 1, cur + (e.key === 'ArrowDown' || e.key === 'PageDown' ? step : -step)))
    if (rows[next] !== undefined) onSelect(packets[rows[next]].i)
  }

  const first = Math.max(0, Math.floor(scrollTop / ROW_H) - 10)
  const last = Math.min(rows.length, Math.ceil((scrollTop + viewH) / ROW_H) + 10)
  const name = (i: number) => (i >= 0 ? hosts[i]?.addr ?? '?' : '')
  const selPkt = selected > 0 ? packets[selected - 1] : undefined

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="grid shrink-0 grid-cols-[64px_96px_minmax(120px,1fr)_minmax(120px,1fr)_80px_60px_minmax(200px,3fr)] gap-2 border-b border-line bg-panel px-3 py-1 text-[10.5px] font-semibold uppercase tracking-wider text-faint">
        <span>No.</span><span>Time</span><span>Source</span><span>Destination</span><span>Protocol</span><span className="text-right">Length</span><span>Info</span>
      </div>
      <div ref={scrollRef} tabIndex={0} onKeyDown={onKey} onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
        className="min-h-0 flex-1 overflow-auto focus:outline-none" role="grid" aria-rowcount={rows.length}>
        <div style={{ height: rows.length * ROW_H, position: 'relative' }}>
          {rows.slice(first, last).map((ix, k) => {
            const p = packets[ix]
            const sel = p.i === selected
            return (
              <div key={p.i} role="row" onClick={() => onSelect(p.i)}
                style={{ position: 'absolute', top: (first + k) * ROW_H, height: ROW_H, left: 0, right: 0 }}
                className={cn('grid cursor-default grid-cols-[64px_96px_minmax(120px,1fr)_minmax(120px,1fr)_80px_60px_minmax(200px,3fr)] items-center gap-2 px-3 font-mono text-[11px]',
                  sel ? 'bg-accent/20 text-fg' : cn('hover:bg-elevated', rowTone(p)))}>
                <span className="text-faint">{p.i}</span>
                <span className="tabular text-muted">{p.t.toFixed(6)}</span>
                <span className="truncate">{name(p.s)}{p.sp ? <span className="text-faint">:{p.sp}</span> : null}</span>
                <span className="truncate">{name(p.d)}{p.dp ? <span className="text-faint">:{p.dp}</span> : null}</span>
                <span className="flex items-center gap-1.5 truncate"><span className="inline-block h-2 w-2 shrink-0 rounded-full" style={{ background: protoColor(p.p) }} />{p.p}</span>
                <span className="text-right text-muted">{p.l}</span>
                <span className="truncate text-muted">{p.n}</span>
              </div>
            )
          })}
        </div>
        {rows.length === 0 && <div className="p-6 text-center text-[12px] text-muted">No packets match the filter.</div>}
      </div>
      {selPkt && (
        <>
          <ResizeHandle direction="vertical" size={detailH} onSize={setDetailH} onReset={resetDetailH} min={120} max={700} invert label="Resize packet details" />
          <div className="shrink-0 overflow-hidden border-t border-line" style={{ height: detailH }}>
            <PacketDetail captureId={captureId} pkt={selPkt} onFollow={onFollow} onLadder={onLadder} />
          </div>
        </>
      )}
    </div>
  )
}

export function PacketDetail({ captureId, pkt, onFollow, onLadder }: { captureId: string; pkt: PcapPkt; onFollow?: (f: number) => void; onLadder?: (f: number) => void }) {
  const q = usePcapPacket(captureId, pkt.i)
  const [open, setOpen] = useState<Record<number, boolean>>({})
  const [hi, setHi] = useState<{ start: number; end: number } | null>(null)
  const bytes = useMemo(() => {
    const h = q.data?.hex ?? ''
    const b = new Uint8Array(h.length / 2)
    for (let i = 0; i < b.length; i++) b[i] = parseInt(h.substr(i * 2, 2), 16)
    return b
  }, [q.data])
  if (q.isLoading) return <div className="p-3"><Spinner /></div>
  if (q.error) return <ErrorState error={q.error} />
  const layers = q.data?.layers ?? []
  const isOpen = (i: number) => open[i] ?? i === layers.length - 1

  return (
    <div className="grid h-full grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
      <div className="min-h-0 overflow-auto border-r border-line p-2 text-[11.5px]">
        {pkt.f >= 0 && (onFollow || onLadder) && (
          <div className="mb-1.5 flex items-center gap-1">
            {onFollow && <Button size="xs" variant="secondary" onClick={() => onFollow(pkt.f)}><Waypoints /> Follow stream</Button>}
            {onLadder && <Button size="xs" variant="ghost" onClick={() => onLadder(pkt.f)}><GitBranch /> Sequence diagram</Button>}
          </div>
        )}
        {layers.map((l, i) => (
          <div key={i} className="mb-0.5">
            <button className="flex w-full items-center gap-1 rounded px-1 py-0.5 text-left hover:bg-elevated"
              onClick={() => setOpen((o) => ({ ...o, [i]: !isOpen(i) }))}
              onMouseEnter={() => setHi({ start: l.start, end: l.end })} onMouseLeave={() => setHi(null)}>
              {isOpen(i) ? <ChevronDown className="size-3 text-faint" /> : <ChevronRight className="size-3 text-faint" />}
              <span className="shrink-0 whitespace-nowrap font-medium text-fg">{l.name}</span>
              {l.summary && <span className="truncate text-muted">, {l.summary}</span>}
            </button>
            {isOpen(i) && (l.fields ?? []).map((f: PcapField, j) => (
              <div key={j} className="ml-5 flex cursor-default gap-2 rounded px-1 font-mono text-[11px] hover:bg-accent/10"
                onMouseEnter={() => f.end > f.start && setHi({ start: f.start, end: f.end })} onMouseLeave={() => setHi(null)}>
                <span className="shrink-0 text-muted">{f.name}:</span>
                <span className="break-all text-fg">{f.value}</span>
              </div>
            ))}
          </div>
        ))}
      </div>
      <HexView bytes={bytes} hi={hi} />
    </div>
  )
}

function HexView({ bytes, hi }: { bytes: Uint8Array; hi: { start: number; end: number } | null }) {
  const rows: number[] = []
  for (let o = 0; o < bytes.length; o += 16) rows.push(o)
  const inHi = (i: number) => !!hi && i >= hi.start && i < hi.end
  return (
    <div className="min-h-0 overflow-auto p-2 font-mono text-[11px] leading-[1.55]">
      {rows.map((o) => (
        <div key={o} className="flex gap-3 whitespace-pre">
          <span className="text-faint">{o.toString(16).padStart(4, '0')}</span>
          <span>
            {Array.from(bytes.subarray(o, o + 16), (b, k) => (
              <span key={k} className={cn(inHi(o + k) ? 'bg-accent/35 text-fg' : 'text-muted')}>{b.toString(16).padStart(2, '0')}{k === 7 ? '  ' : ' '}</span>
            ))}
          </span>
          <span>
            {Array.from(bytes.subarray(o, o + 16), (b, k) => (
              <span key={k} className={cn(inHi(o + k) ? 'bg-accent/35 text-fg' : 'text-faint')}>{b >= 32 && b < 127 ? String.fromCharCode(b) : '.'}</span>
            ))}
          </span>
        </div>
      ))}
    </div>
  )
}
