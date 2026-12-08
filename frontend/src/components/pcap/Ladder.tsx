// Sequence ("ladder") diagram of one conversation: client and server are
// vertical lifelines and each packet is an arrow between them, so handshakes,
// data exchange, retransmissions and teardown read top to bottom.
import { useEffect, useMemo, useRef, useState } from 'react'
import { Button } from '@/components/ui'
import { cn } from '@/lib/utils'
import type { PcapFlow, PcapHost, PcapPkt } from '@/lib/pcapTypes'
import { protoColor } from './colors'

const ROW = 30
const PAGE = 400

function arrowColor(p: PcapPkt, app: string) {
  if (p.re) return '#f87171'
  if (p.tf?.includes('R')) return '#f87171'
  if (p.tf?.includes('S')) return '#34d399'
  if (p.tf?.includes('F')) return '#fbbf24'
  if ((p.pl ?? 0) > 0) return protoColor(app === 'TCP' || app === 'UDP' ? p.p : app)
  return '#5c6576'
}

function label(p: PcapPkt) {
  if (p.tf !== undefined) {
    const flags = p.tf.split('').map((c) => ({ S: 'SYN', A: 'ACK', F: 'FIN', R: 'RST', P: 'PSH', U: 'URG' } as Record<string, string>)[c]).filter(Boolean).join(',')
    let s = `[${flags}] Seq=${p.sq ?? 0}`
    if (p.tf.includes('A')) s += ` Ack=${p.ak ?? 0}`
    if (p.pl) s += ` Len=${p.pl}`
    return s
  }
  return `${p.p} Len=${p.pl ?? p.l}`
}

export function Ladder({ flow, hosts, packets, selected, onSelect }: {
  flow: PcapFlow
  hosts: PcapHost[]
  packets: PcapPkt[]
  selected?: number
  onSelect: (frame: number) => void
}) {
  const [timeScale, setTimeScale] = useState(false)
  const [limit, setLimit] = useState(PAGE)
  const rows = useMemo(() => packets.filter((p) => p.f === flow.id), [packets, flow.id])
  const shown = rows.slice(0, limit)
  const boxRef = useRef<HTMLDivElement>(null)
  const [boxW, setBoxW] = useState(760)
  useEffect(() => {
    const el = boxRef.current
    if (!el) return
    const ro = new ResizeObserver(([e]) => setBoxW(e.contentRect.width))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  const W = Math.max(520, Math.min(980, boxW - 8))
  const side = Math.min(170, Math.max(90, W * 0.2)) // room for payload labels
  const xa = 150, xb = W - side
  const t0 = shown[0]?.t ?? 0
  const span = Math.max((shown[shown.length - 1]?.t ?? 0) - t0, 1e-6)
  // Real-time mode compresses long idle gaps with a log-ish scale.
  const yOf = (p: PcapPkt, i: number) => (timeScale ? 40 + Math.sqrt((p.t - t0) / span) * Math.max(shown.length * ROW, 200) : 40 + i * ROW)
  const H = (shown.length ? yOf(shown[shown.length - 1], shown.length - 1) : 40) + 40
  const A = hosts[flow.a], B = hosts[flow.b]

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex shrink-0 items-center gap-2 border-b border-line px-3 py-1.5 text-[11.5px] text-muted">
        <span>{rows.length.toLocaleString()} packets</span>
        {flow.rtt !== undefined && flow.rtt > 0 ? <span>· handshake RTT {flow.rtt < 1 ? flow.rtt.toFixed(3) : flow.rtt.toFixed(1)} ms</span> : null}
        {flow.retrans > 0 && <span className="text-bad">· {flow.retrans} retransmission{flow.retrans === 1 ? '' : 's'}</span>}
        <div className="ml-auto flex items-center gap-1">
          <Button size="xs" variant={!timeScale ? 'secondary' : 'ghost'} onClick={() => setTimeScale(false)}>Even spacing</Button>
          <Button size="xs" variant={timeScale ? 'secondary' : 'ghost'} onClick={() => setTimeScale(true)}>Time-scaled</Button>
        </div>
      </div>
      <div ref={boxRef} className="min-h-0 flex-1 overflow-auto">
        <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} className="mx-auto block font-mono" role="img" aria-label="Packet sequence diagram">
          <defs>
            {['#34d399', '#fbbf24', '#f87171', '#5c6576', '#3987e5', '#d95926', '#199e70', '#c98500', '#d55181', '#008300', '#9085e9', '#e66767'].map((c) => (
              <marker key={c} id={`ah${c.slice(1)}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M0,0 L10,5 L0,10 z" fill={c} />
              </marker>
            ))}
          </defs>
          {/* lifelines */}
          <text x={xa} y={16} textAnchor="middle" className="fill-fg" fontSize={11}>{A?.addr}:{flow.ap ?? ''}</text>
          <text x={xa} y={29} textAnchor="middle" className="fill-faint" fontSize={9.5}>client {A?.names[0] ? `· ${A.names[0]}` : ''}</text>
          <text x={xb} y={16} textAnchor="middle" className="fill-fg" fontSize={11}>{B?.addr}:{flow.bp ?? ''}</text>
          <text x={xb} y={29} textAnchor="middle" className="fill-faint" fontSize={9.5}>server {B?.names[0] ? `· ${B.names[0]}` : ''}</text>
          <line x1={xa} x2={xa} y1={34} y2={H - 10} stroke="#2e3542" strokeWidth={2} />
          <line x1={xb} x2={xb} y1={34} y2={H - 10} stroke="#2e3542" strokeWidth={2} />
          {shown.map((p, i) => {
            const y = yOf(p, i)
            const fromA = !p.r
            const x1 = fromA ? xa : xb, x2 = fromA ? xb : xa
            const col = arrowColor(p, flow.app)
            const sel = p.i === selected
            return (
              <g key={p.i} onClick={() => onSelect(p.i)} className="cursor-pointer">
                <rect x={0} y={y - 13} width={W} height={ROW - 2} fill={sel ? 'rgba(45,212,191,0.10)' : 'transparent'} />
                <text x={8} y={y + 4} fontSize={9.5} className="fill-faint">{(p.t - t0).toFixed(6)}</text>
                <text x={78} y={y + 4} fontSize={9.5} className="fill-faint">#{p.i}</text>
                <line x1={x1} y1={y - 4} x2={x2} y2={y + 6} stroke={col} strokeWidth={sel ? 2.4 : 1.6} strokeDasharray={p.re ? '4 3' : undefined}
                  markerEnd={`url(#ah${col.slice(1)})`} />
                <text x={(xa + xb) / 2} y={y - 6} textAnchor="middle" fontSize={10} className={cn(sel ? 'fill-fg' : 'fill-muted')}>
                  {p.re ? '⟲ ' : ''}{label(p)}
                </text>
                {(p.pl ?? 0) > 0 && p.p !== 'TCP' && (
                  <text x={xb + 8} y={y + 4} textAnchor="start" fontSize={9.5} fill={col}>
                    {fromA ? '→ ' : '← '}{p.n.length > Math.floor(side / 6.2) ? p.n.slice(0, Math.floor(side / 6.2) - 1) + '…' : p.n}
                  </text>
                )}
              </g>
            )
          })}
        </svg>
        {rows.length > limit && (
          <div className="flex justify-center p-3">
            <Button size="sm" variant="secondary" onClick={() => setLimit((l) => l + PAGE)}>Show {Math.min(PAGE, rows.length - limit)} more packets</Button>
          </div>
        )}
      </div>
      <div className="flex shrink-0 flex-wrap gap-3 border-t border-line px-3 py-1.5 text-[10.5px] text-faint">
        <span><span className="mr-1 inline-block h-0.5 w-4 align-middle" style={{ background: '#34d399' }} />SYN</span>
        <span><span className="mr-1 inline-block h-0.5 w-4 align-middle" style={{ background: '#fbbf24' }} />FIN</span>
        <span><span className="mr-1 inline-block h-0.5 w-4 align-middle" style={{ background: '#f87171' }} />RST / retransmission (dashed)</span>
        <span><span className="mr-1 inline-block h-0.5 w-4 align-middle" style={{ background: '#5c6576' }} />pure ACK</span>
        <span>colored = payload, by protocol</span>
      </div>
    </div>
  )
}
