// Network map: the scanner sits in the middle, each subnet (/24 for IPv4,
// /64 for IPv6) is a hub around it, and live hosts are packed around their
// hub on a golden-angle spiral. Node size follows the number of open ports;
// colour flags web services and commonly exposed risky services.
import { useMemo, useRef, useState } from 'react'
import { Maximize2, Minus, Plus } from 'lucide-react'
import { Button } from '@/components/ui'
import type { NetHost } from '@/lib/netmapTypes'
import { KIND_COLOR, KIND_LABEL, hostKind, subnetOf, type HostKind } from './kinds'

interface Placed { host: NetHost; x: number; y: number; r: number }
interface Hub { subnet: string; x: number; y: number; count: number; radius: number }

const GOLDEN = Math.PI * (3 - Math.sqrt(5))

function layout(hosts: NetHost[]) {
  const groups = new Map<string, NetHost[]>()
  for (const h of hosts) {
    const k = subnetOf(h.ip)
    if (!groups.has(k)) groups.set(k, [])
    groups.get(k)!.push(h)
  }
  const keys = [...groups.keys()].sort()
  const clusterR = (n: number) => 34 + 16 * Math.sqrt(n)
  const maxR = Math.max(0, ...keys.map((k) => clusterR(groups.get(k)!.length)))
  const ring = keys.length > 1 ? Math.max(150, (maxR + 30) / Math.sin(Math.PI / keys.length)) : 0
  const hubs: Hub[] = []
  const placed: Placed[] = []
  keys.forEach((k, i) => {
    const a = (i / keys.length) * Math.PI * 2 - Math.PI / 2
    const hx = Math.cos(a) * ring
    const hy = Math.sin(a) * ring
    const list = groups.get(k)!
    hubs.push({ subnet: k, x: hx, y: hy, count: list.length, radius: clusterR(list.length) })
    list.forEach((h, j) => {
      const rr = 30 + 16 * Math.sqrt(j + 0.5)
      const t = j * GOLDEN
      placed.push({ host: h, x: hx + Math.cos(t) * rr, y: hy + Math.sin(t) * rr, r: 4 + Math.min(h.ports.length, 12) * 0.6 })
    })
  })
  const pad = 40
  const xs = [0, ...placed.map((p) => p.x), ...hubs.map((h) => h.x)]
  const ys = [0, ...placed.map((p) => p.y), ...hubs.map((h) => h.y)]
  // Never zoom in further than a 700×450 window, so a handful of hosts keeps
  // a readable scale instead of filling the screen.
  const minW = 700
  const minH = 450
  const cx = (Math.min(...xs) + Math.max(...xs)) / 2
  const cy = (Math.min(...ys) + Math.max(...ys)) / 2
  const w = Math.max(minW, Math.max(...xs) - Math.min(...xs) + pad * 2)
  const h = Math.max(minH, Math.max(...ys) - Math.min(...ys) + pad * 2)
  const box = { x: cx - w / 2, y: cy - h / 2, w, h }
  return { hubs, placed, box, multi: keys.length > 1 }
}

export function HostMap({ hosts, selected, onSelect, highlight }: {
  hosts: NetHost[]
  selected: string
  onSelect: (ip: string) => void
  highlight?: Set<string>
}) {
  const { hubs, placed, box, multi } = useMemo(() => layout(hosts), [hosts])
  const [view, setView] = useState<{ k: number; x: number; y: number }>({ k: 1, x: 0, y: 0 })
  const drag = useRef<{ x: number; y: number; vx: number; vy: number; moved: boolean } | null>(null)
  const svgRef = useRef<SVGSVGElement>(null)

  const vb = (() => {
    const w = box.w / view.k
    const h = box.h / view.k
    return { x: box.x + (box.w - w) / 2 + view.x, y: box.y + (box.h - h) / 2 + view.y, w, h }
  })()
  const zoom = (f: number) => setView((v) => ({ ...v, k: Math.min(12, Math.max(0.5, v.k * f)) }))
  const unitsPerPx = () => {
    const el = svgRef.current
    if (!el) return 1
    const r = el.getBoundingClientRect()
    return Math.max(vb.w / r.width, vb.h / r.height)
  }
  const showLabels = placed.length <= 60 || view.k >= 2

  return (
    <div className="relative h-full min-h-0 w-full overflow-hidden bg-bg">
      <svg
        ref={svgRef}
        role="img"
        aria-label={`Network map of ${hosts.length} hosts`}
        className="h-full w-full cursor-grab select-none active:cursor-grabbing"
        viewBox={`${vb.x} ${vb.y} ${vb.w} ${vb.h}`}
        onWheel={(e) => zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15)}
        onPointerDown={(e) => {
          drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false }
        }}
        onPointerMove={(e) => {
          const d = drag.current
          if (!d) return
          const dx = e.clientX - d.x
          const dy = e.clientY - d.y
          if (Math.abs(dx) + Math.abs(dy) > 3) d.moved = true
          const u = unitsPerPx()
          setView((v) => ({ ...v, x: d.vx - dx * u, y: d.vy - dy * u }))
        }}
        onPointerUp={() => { setTimeout(() => { drag.current = null }, 0) }}
        onPointerLeave={() => { drag.current = null }}
      >
        {/* scanner → subnet hubs */}
        {multi && hubs.map((h) => (
          <line key={'l' + h.subnet} x1={0} y1={0} x2={h.x} y2={h.y} stroke="var(--color-line-strong)" strokeWidth={1.2} />
        ))}
        {hubs.map((h) => (
          <g key={h.subnet}>
            <circle cx={h.x} cy={h.y} r={h.radius} fill="var(--color-panel)" stroke="var(--color-line)" strokeDasharray="3 4" />
            <text x={h.x} y={h.y - h.radius - 8} textAnchor="middle" fontSize={11} fill="var(--color-muted)" fontFamily="ui-monospace, monospace">
              {h.subnet} · {h.count}
            </text>
          </g>
        ))}
        {placed.map((p) => {
          const hub = hubs.find((h) => h.subnet === subnetOf(p.host.ip))!
          return <line key={'e' + p.host.ip} x1={hub.x} y1={hub.y} x2={p.x} y2={p.y} stroke="var(--color-line)" strokeWidth={0.6} />
        })}
        {multi ? (
          <g>
            <circle cx={0} cy={0} r={13} fill="var(--color-elevated)" stroke="var(--color-accent)" strokeWidth={1.5} />
            <text x={0} y={4} textAnchor="middle" fontSize={10} fill="var(--color-accent)" fontWeight={600}>you</text>
          </g>
        ) : hubs.map((h) => (
          <circle key={'c' + h.subnet} cx={h.x} cy={h.y} r={4} fill="var(--color-line-strong)" />
        ))}
        {placed.map((p) => {
          const kind = hostKind(p.host)
          const sel = p.host.ip === selected
          const dim = highlight && highlight.size > 0 && !highlight.has(p.host.ip)
          return (
            <g key={p.host.ip} opacity={dim ? 0.2 : 1} className="cursor-pointer"
              onClick={() => { if (!drag.current?.moved) onSelect(p.host.ip) }}>
              <title>{`${p.host.ip}${p.host.hostname ? ` (${p.host.hostname})` : ''}\n${p.host.ports.length} open: ${p.host.ports.map((x) => `${x.port}/${x.service}`).join(', ') || '—'}`}</title>
              {sel && <circle cx={p.x} cy={p.y} r={p.r + 5} fill="none" stroke="var(--color-fg)" strokeWidth={1.5} />}
              <circle cx={p.x} cy={p.y} r={p.r} fill={KIND_COLOR[kind]} fillOpacity={kind === 'none' ? 0.5 : 0.9}
                stroke="var(--color-bg)" strokeWidth={1} />
              {(showLabels || sel) && (
                <text x={p.x} y={p.y + p.r + 10} textAnchor="middle" fontSize={9} fill={sel ? 'var(--color-fg)' : 'var(--color-muted)'}
                  fontFamily="ui-monospace, monospace" style={{ pointerEvents: 'none' }}>
                  {p.host.hostname ? p.host.hostname.split('.')[0] : p.host.ip.split(/[.:]/).slice(-1)[0]}
                </text>
              )}
            </g>
          )
        })}
      </svg>
      <div className="absolute right-2 top-2 flex flex-col gap-1">
        <Button size="icon" variant="secondary" onClick={() => zoom(1.3)} aria-label="Zoom in"><Plus /></Button>
        <Button size="icon" variant="secondary" onClick={() => zoom(1 / 1.3)} aria-label="Zoom out"><Minus /></Button>
        <Button size="icon" variant="secondary" onClick={() => setView({ k: 1, x: 0, y: 0 })} aria-label="Fit to view"><Maximize2 /></Button>
      </div>
      <div className="absolute bottom-2 left-2 flex flex-wrap gap-x-3 gap-y-1 rounded border border-line bg-panel/90 px-2 py-1 text-[11px] text-muted">
        {(Object.keys(KIND_COLOR) as HostKind[]).map((k) => (
          <span key={k} className="flex items-center gap-1.5">
            <span className="inline-block size-2.5 rounded-full" style={{ background: KIND_COLOR[k] }} />{KIND_LABEL[k]}
          </span>
        ))}
      </div>
    </div>
  )
}
