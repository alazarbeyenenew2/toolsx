// Animated network map: hosts are nodes, conversations are edges, and the
// capture is replayed in time — every packet travels as a dot from its sender
// to its receiver, colored by protocol. Canvas-rendered so a few hundred thousand
// packets stay smooth; layout is a small force simulation run in-place.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Pause, Play, RotateCcw, Maximize2, Tag, SkipForward, Split, Orbit } from 'lucide-react'
import { Button, Select } from '@/components/ui'
import { cn, formatBytes } from '@/lib/utils'
import type { PcapFlow, PcapHost, PcapPkt } from '@/lib/pcapTypes'
import { FAMILY, familyOf, protoColor } from './colors'

const MAX_NODES = 160
const MAX_PARTICLES = 2500
const TRAVEL = 0.9 // seconds of real time a packet takes to cross an edge

interface Node {
  host: PcapHost
  x: number; y: number; vx: number; vy: number
  r: number
  fixed: boolean
  bytes: number
  glow: number
}
interface Edge { a: number; b: number; bytes: number; pkts: number; app: string; flows: number[]; act: number }

export interface MapSelection { host?: number; pair?: [number, number] }

function hostLabel(h: PcapHost) {
  return h.names[0] ?? h.hostname ?? h.addr
}

function scopeColor(s: PcapHost['scope']) {
  switch (s) {
    case 'public': return '#60a5fa'
    case 'private': case 'loopback': case 'local': return '#2dd4bf'
    default: return '#8a94a6'
  }
}

export function NetworkMap({
  hosts, flows, packets, visible, duration, selection, onSelect,
}: {
  hosts: PcapHost[]
  flows: PcapFlow[]
  packets: PcapPkt[]
  visible: Uint8Array | null // 1 = packet passes the active filter
  duration: number
  selection: MapSelection
  onSelect: (s: MapSelection) => void
}) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const scrubRef = useRef<HTMLCanvasElement>(null)
  const [size, setSize] = useState({ w: 800, h: 500 })
  const [playing, setPlaying] = useState(false)
  const fitSpeed = Math.max(duration / 30, 0.0005)
  const [speedSel, setSpeedSel] = useState('fit')
  const speed = speedSel === 'fit' ? fitSpeed : Number(speedSel)
  const [layout, setLayout] = useState<'force' | 'split'>('split')
  const [labels, setLabels] = useState(true)
  const [hover, setHover] = useState<{ x: number; y: number; node?: number; edge?: number } | null>(null)
  const [clock, setClock] = useState(0) // UI copy of the playhead (throttled)
  const [ticker, setTicker] = useState<PcapPkt[]>([])

  const timeRef = useRef(0)
  const viewRef = useRef({ k: 1, tx: 0, ty: 0 })
  const dirtyRef = useRef(true)
  const heatRef = useRef(1)

  // --- graph model ---------------------------------------------------------
  const model = useMemo(() => {
    const ranked = hosts
      .filter((h) => h.pkts_in + h.pkts_out > 0)
      .sort((a, b) => b.bytes_in + b.bytes_out - (a.bytes_in + a.bytes_out))
    const keep = ranked.slice(0, MAX_NODES)
    const nodeOf = new Int32Array(hosts.length).fill(-1)
    const nodes: Node[] = keep.map((h, i) => {
      nodeOf[h.id] = i
      const bytes = h.bytes_in + h.bytes_out
      const ang = (i / Math.max(keep.length, 1)) * Math.PI * 2
      const rad = 120 + 8 * Math.sqrt(i)
      return { host: h, x: Math.cos(ang) * rad, y: Math.sin(ang) * rad, vx: 0, vy: 0, r: Math.min(22, 4 + 2.2 * Math.log10(bytes + 10)), fixed: false, bytes, glow: 0 }
    })
    const edgeIdx = new Map<string, number>()
    const edges: Edge[] = []
    const appBytes: Map<string, number>[] = []
    for (const f of flows) {
      const a = nodeOf[f.a] ?? -1, b = nodeOf[f.b] ?? -1
      if (a < 0 || b < 0 || a === b) continue
      const key = a < b ? `${a}-${b}` : `${b}-${a}`
      let ei = edgeIdx.get(key)
      if (ei === undefined) {
        ei = edges.length
        edgeIdx.set(key, ei)
        edges.push({ a: Math.min(a, b), b: Math.max(a, b), bytes: 0, pkts: 0, app: f.app, flows: [], act: 0 })
        appBytes.push(new Map())
      }
      const e = edges[ei]
      const fb = f.bytes_ab + f.bytes_ba
      e.bytes += fb
      e.pkts += f.pkts_ab + f.pkts_ba
      e.flows.push(f.id)
      const m = appBytes[ei]
      m.set(f.app, (m.get(f.app) ?? 0) + fb)
    }
    edges.forEach((e, i) => {
      let best = '', bv = -1
      for (const [k, v] of appBytes[i]) if (v > bv) { best = k; bv = v }
      e.app = best
    })
    // Per-packet lookups so the render loop does no hashing.
    const ps = new Int32Array(packets.length)
    const pd = new Int32Array(packets.length)
    const pe = new Int32Array(packets.length)
    const pc: string[] = new Array(packets.length)
    for (let i = 0; i < packets.length; i++) {
      const p = packets[i]
      const a = p.s >= 0 ? nodeOf[p.s] : -1
      const b = p.d >= 0 ? nodeOf[p.d] : -1
      ps[i] = a
      pd[i] = b
      pe[i] = a >= 0 && b >= 0 && a !== b ? edgeIdx.get(a < b ? `${a}-${b}` : `${b}-${a}`) ?? -1 : -1
      const f = p.f >= 0 ? flows[p.f] : undefined
      pc[i] = protoColor(p.p === 'TCP' || p.p === 'UDP' ? f?.app ?? p.p : p.p)
    }
    return { nodes, edges, nodeOf, ps, pd, pe, pc, hidden: ranked.length - keep.length }
  }, [hosts, flows, packets])

  // Nodes/edges touched by the filtered packets (others are dimmed).
  const active = useMemo(() => {
    if (!visible) return null
    const n = new Uint8Array(model.nodes.length)
    const e = new Uint8Array(model.edges.length)
    for (let i = 0; i < visible.length; i++) {
      if (!visible[i]) continue
      if (model.ps[i] >= 0) n[model.ps[i]] = 1
      if (model.pd[i] >= 0) n[model.pd[i]] = 1
      if (model.pe[i] >= 0) e[model.pe[i]] = 1
    }
    return { n, e }
  }, [visible, model])

  const families = useMemo(() => {
    const seen = new Set<string>()
    for (const e of model.edges) seen.add(familyOf(e.app))
    return FAMILY.filter((f) => seen.has(f.key))
  }, [model])

  // --- force simulation ----------------------------------------------------
  const tick = useCallback((alpha: number) => {
    const { nodes, edges } = model
    const n = nodes.length
    for (let i = 0; i < n; i++) {
      const a = nodes[i]
      for (let j = i + 1; j < n; j++) {
        const b = nodes[j]
        let dx = a.x - b.x, dy = a.y - b.y
        let d2 = dx * dx + dy * dy
        if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1 }
        const minD = a.r + b.r + 14
        const f = (2600 / d2 + (d2 < minD * minD ? 0.8 : 0)) * alpha
        const d = Math.sqrt(d2)
        a.vx += (dx / d) * f; a.vy += (dy / d) * f
        b.vx -= (dx / d) * f; b.vy -= (dy / d) * f
      }
    }
    for (const e of edges) {
      const a = nodes[e.a], b = nodes[e.b]
      const dx = b.x - a.x, dy = b.y - a.y
      const d = Math.sqrt(dx * dx + dy * dy) || 1
      const want = 70 + a.r + b.r
      const k = 0.02 * alpha * (d - want) / d
      a.vx += dx * k; a.vy += dy * k
      b.vx -= dx * k; b.vy -= dy * k
    }
    for (const nd of nodes) {
      let gx = 0, gy = 0
      if (layout === 'split') {
        const s = nd.host.scope
        gx = s === 'public' ? 260 : s === 'private' || s === 'loopback' || s === 'local' ? -260 : 0
        gy = s === 'multicast' || s === 'broadcast' ? -240 : 0
        nd.vx += (gx - nd.x) * 0.012 * alpha
        nd.vy += (gy - nd.y) * 0.006 * alpha
      } else {
        nd.vx += -nd.x * 0.004 * alpha
        nd.vy += -nd.y * 0.004 * alpha
      }
      if (nd.fixed) { nd.vx = nd.vy = 0; continue }
      nd.vx *= 0.6; nd.vy *= 0.6
      nd.x += Math.max(-30, Math.min(30, nd.vx))
      nd.y += Math.max(-30, Math.min(30, nd.vy))
    }
  }, [model, layout])

  const fit = useCallback(() => {
    const { nodes } = model
    if (!nodes.length) return
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity
    for (const n of nodes) {
      x0 = Math.min(x0, n.x - n.r); x1 = Math.max(x1, n.x + n.r)
      y0 = Math.min(y0, n.y - n.r); y1 = Math.max(y1, n.y + n.r)
    }
    const pad = 60
    const k = Math.min((size.w - pad * 2 - 80) / Math.max(x1 - x0, 1), (size.h - pad * 2 - 40) / Math.max(y1 - y0, 1), 2.2)
    viewRef.current = { k, tx: size.w / 2 + 40 - ((x0 + x1) / 2) * k, ty: (size.h - 40) / 2 - ((y0 + y1) / 2) * k }
    dirtyRef.current = true
  }, [model, size])

  // Settle the layout up front, then fit.
  useEffect(() => {
    const n = model.nodes.length
    const iters = n > 120 ? 220 : 320
    for (let i = 0; i < iters; i++) tick(1 - i / iters + 0.05)
    heatRef.current = 0.15
    fit()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [model, layout])

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const ro = new ResizeObserver(([e]) => setSize({ w: Math.max(200, e.contentRect.width), h: Math.max(200, e.contentRect.height) }))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  useEffect(() => { fit() }, [size.w, size.h]) // eslint-disable-line react-hooks/exhaustive-deps

  // --- render loop ---------------------------------------------------------
  const stateRef = useRef({ playing, speed, labels, selection, hover, visible, active })
  stateRef.current = { playing, speed, labels, selection, hover, visible, active }
  useEffect(() => { dirtyRef.current = true }, [labels, selection, hover, visible, active, size])

  useEffect(() => {
    let raf = 0
    let last = performance.now()
    let lastUI = 0
    const canvas = canvasRef.current!
    const ctx = canvas.getContext('2d')!
    const { nodes, edges, ps, pd, pe, pc } = model
    const lowerBound = (t: number) => {
      let lo = 0, hi = packets.length
      while (lo < hi) {
        const m = (lo + hi) >> 1
        if (packets[m].t < t) lo = m + 1
        else hi = m
      }
      return lo
    }
    const frame = (now: number) => {
      raf = requestAnimationFrame(frame)
      const st = stateRef.current
      const dt = Math.min(0.1, (now - last) / 1000)
      last = now
      if (st.playing) {
        timeRef.current += dt * st.speed
        if (timeRef.current > duration + TRAVEL * st.speed) {
          timeRef.current = duration + TRAVEL * st.speed
          setPlaying(false)
        }
        dirtyRef.current = true
      }
      if (heatRef.current > 0.01) {
        tick(heatRef.current)
        heatRef.current *= 0.96
        dirtyRef.current = true
      }
      if (!dirtyRef.current) return
      dirtyRef.current = false

      const dpr = window.devicePixelRatio || 1
      const W = size.w, H = size.h
      if (canvas.width !== Math.round(W * dpr)) { canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr) }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      ctx.clearRect(0, 0, W, H)
      const v = viewRef.current
      ctx.setTransform(dpr * v.k, 0, 0, dpr * v.k, dpr * v.tx, dpr * v.ty)

      const sel = st.selection
      const selNode = sel.host !== undefined ? model.nodeOf[sel.host] : -1
      const selPair = sel.pair ? [model.nodeOf[sel.pair[0]], model.nodeOf[sel.pair[1]]] : null
      const t = timeRef.current
      const trail = TRAVEL * st.speed

      // Activity decay
      for (const e of edges) e.act *= 0.9
      for (const n of nodes) n.glow *= 0.88

      // Particles (computed first so edge/node activity is current)
      const showParticles = st.playing || t > 0
      const parts: number[] = []
      if (showParticles && packets.length) {
        const lo = lowerBound(t - trail)
        const hi = lowerBound(t)
        const count = hi - lo
        const stride = Math.max(1, Math.ceil(count / MAX_PARTICLES))
        for (let i = lo; i < hi; i += stride) {
          if (st.visible && !st.visible[i]) continue
          const a = ps[i], b = pd[i]
          if (a < 0 || b < 0 || a === b) continue
          parts.push(i)
          const frac = (t - packets[i].t) / trail
          if (pe[i] >= 0) edges[pe[i]].act = Math.min(1, edges[pe[i]].act + 0.25)
          if (frac < 0.2) nodes[a].glow = 1
          if (frac > 0.85) nodes[b].glow = Math.max(nodes[b].glow, 0.6)
        }
      }

      // Edges
      ctx.lineCap = 'round'
      for (let i = 0; i < edges.length; i++) {
        const e = edges[i]
        const a = nodes[e.a], b = nodes[e.b]
        const dim = (st.active && !st.active.e[i]) || (selNode >= 0 && e.a !== selNode && e.b !== selNode)
        const isSel = selPair && ((e.a === selPair[0] && e.b === selPair[1]) || (e.a === selPair[1] && e.b === selPair[0]))
        const hov = st.hover?.edge === i
        ctx.strokeStyle = protoColor(e.app)
        ctx.globalAlpha = dim ? 0.06 : isSel || hov ? 0.95 : 0.22 + 0.6 * e.act
        ctx.lineWidth = (0.6 + Math.log10(e.bytes + 10) * 0.55 + (isSel || hov ? 1.5 : 0)) / Math.sqrt(v.k)
        ctx.beginPath()
        ctx.moveTo(a.x, a.y)
        ctx.lineTo(b.x, b.y)
        ctx.stroke()
      }
      ctx.globalAlpha = 1

      // Packets in flight, each on its own lane (curved by direction)
      for (const i of parts) {
        const a = nodes[ps[i]], b = nodes[pd[i]]
        const frac = Math.min(1, Math.max(0, (t - packets[i].t) / trail))
        const dx = b.x - a.x, dy = b.y - a.y
        const d = Math.sqrt(dx * dx + dy * dy) || 1
        const off = Math.min(26, d * 0.12)
        const cx = (a.x + b.x) / 2 + (-dy / d) * off
        const cy = (a.y + b.y) / 2 + (dx / d) * off
        const q = (s: number) => {
          const u = 1 - s
          return [u * u * a.x + 2 * u * s * cx + s * s * b.x, u * u * a.y + 2 * u * s * cy + s * s * b.y]
        }
        const [x, y] = q(frac)
        const [tx0, ty0] = q(Math.max(0, frac - 0.08))
        const rad = (1.6 + Math.log2(packets[i].l + 1) / 4) / Math.sqrt(v.k)
        ctx.strokeStyle = pc[i]
        ctx.globalAlpha = 0.35
        ctx.lineWidth = rad
        ctx.beginPath(); ctx.moveTo(tx0, ty0); ctx.lineTo(x, y); ctx.stroke()
        ctx.globalAlpha = 1
        ctx.fillStyle = pc[i]
        ctx.beginPath(); ctx.arc(x, y, rad, 0, Math.PI * 2); ctx.fill()
        if (packets[i].re || packets[i].tf?.includes('R')) {
          ctx.strokeStyle = '#f87171'; ctx.lineWidth = 1 / v.k
          ctx.beginPath(); ctx.arc(x, y, rad + 2 / v.k, 0, Math.PI * 2); ctx.stroke()
        }
      }

      // Nodes
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i]
        const dim = (st.active && !st.active.n[i]) || (selNode >= 0 && i !== selNode && !edges.some((e) => (e.a === selNode && e.b === i) || (e.b === selNode && e.a === i)))
        const col = scopeColor(n.host.scope)
        ctx.globalAlpha = dim ? 0.18 : 1
        if (n.glow > 0.05 && !dim) {
          ctx.fillStyle = col
          ctx.globalAlpha = 0.25 * n.glow
          ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 7 * n.glow + 2, 0, Math.PI * 2); ctx.fill()
          ctx.globalAlpha = 1
        }
        ctx.fillStyle = '#0f1217'
        ctx.strokeStyle = col
        ctx.lineWidth = (i === selNode || st.hover?.node === i ? 3 : 1.6) / Math.sqrt(v.k)
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2); ctx.fill(); ctx.stroke()
        // inner fill proportional to outbound share
        const out = n.host.bytes_out / Math.max(1, n.bytes)
        ctx.fillStyle = col
        ctx.globalAlpha = (dim ? 0.1 : 0.55)
        ctx.beginPath(); ctx.arc(n.x, n.y, Math.max(1.5, n.r * 0.62 * Math.sqrt(out)), 0, Math.PI * 2); ctx.fill()
        ctx.globalAlpha = dim ? 0.25 : 1
        if (st.labels && (v.k > 0.55 || n.r > 12 || i === selNode || st.hover?.node === i)) {
          const fs = 10.5 / v.k
          ctx.font = `${fs}px Inter, ui-sans-serif, system-ui, sans-serif`
          ctx.fillStyle = '#d7dde8'
          ctx.textAlign = 'center'
          const lbl = hostLabel(n.host)
          ctx.fillText(lbl.length > 28 ? lbl.slice(0, 27) + '…' : lbl, n.x, n.y + n.r + fs + 1 / v.k)
        }
        ctx.globalAlpha = 1
      }

      // throttled UI copies
      if (now - lastUI > 120) {
        lastUI = now
        setClock(timeRef.current)
        const recent: PcapPkt[] = []
        for (let j = parts.length - 1; j >= 0 && recent.length < 6; j--) recent.push(packets[parts[j]])
        setTicker(recent)
        drawScrub()
      }
    }
    raf = requestAnimationFrame(frame)
    return () => cancelAnimationFrame(raf)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [model, size, tick, packets, duration])

  // --- scrubber (packet-rate histogram + playhead) ------------------------
  const histo = useMemo(() => {
    const bins = 300
    const all = new Float32Array(bins)
    const vis = new Float32Array(bins)
    const span = Math.max(duration, 1e-6)
    for (let i = 0; i < packets.length; i++) {
      const b = Math.min(bins - 1, Math.floor((packets[i].t / span) * bins))
      all[b]++
      if (!visible || visible[i]) vis[b]++
    }
    let max = 1
    for (const x of all) max = Math.max(max, x)
    return { bins, all, vis, max }
  }, [packets, visible, duration])

  const drawScrub = useCallback(() => {
    const c = scrubRef.current
    if (!c) return
    const ctx = c.getContext('2d')!
    const dpr = window.devicePixelRatio || 1
    const W = c.clientWidth, H = c.clientHeight
    if (c.width !== Math.round(W * dpr)) { c.width = Math.round(W * dpr); c.height = Math.round(H * dpr) }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.clearRect(0, 0, W, H)
    const bw = W / histo.bins
    const sc = (x: number) => (Math.sqrt(x) / Math.sqrt(histo.max)) * (H - 4)
    for (let i = 0; i < histo.bins; i++) {
      if (histo.all[i]) {
        ctx.fillStyle = '#2e3542'
        const h = sc(histo.all[i])
        ctx.fillRect(i * bw, H - h, Math.max(1, bw - 0.5), h)
      }
      if (histo.vis[i] && visible) {
        ctx.fillStyle = '#2dd4bf'
        const h = sc(histo.vis[i])
        ctx.fillRect(i * bw, H - h, Math.max(1, bw - 0.5), h)
      }
    }
    if (!visible) {
      ctx.fillStyle = '#5c6576'
      for (let i = 0; i < histo.bins; i++) if (histo.all[i]) { const h = sc(histo.all[i]); ctx.fillRect(i * bw, H - h, Math.max(1, bw - 0.5), h) }
    }
    const span = Math.max(duration, 1e-6)
    const x = Math.min(W, (timeRef.current / span) * W)
    const trailW = Math.min(x, ((TRAVEL * stateRef.current.speed) / span) * W)
    ctx.fillStyle = 'rgba(45,212,191,0.15)'
    ctx.fillRect(x - trailW, 0, trailW, H)
    ctx.fillStyle = '#2dd4bf'
    ctx.fillRect(x - 1, 0, 2, H)
  }, [histo, duration, visible])
  useEffect(() => { drawScrub() }, [drawScrub, clock])

  const seekFromEvent = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const r = e.currentTarget.getBoundingClientRect()
    timeRef.current = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * duration
    dirtyRef.current = true
    setClock(timeRef.current)
  }

  // --- pointer interaction -------------------------------------------------
  const dragRef = useRef<{ mode: 'pan' | 'node'; node?: number; sx: number; sy: number; tx: number; ty: number; moved: boolean } | null>(null)
  const toWorld = (cx: number, cy: number) => {
    const v = viewRef.current
    return [(cx - v.tx) / v.k, (cy - v.ty) / v.k]
  }
  const pick = (cx: number, cy: number): { node?: number; edge?: number } => {
    const [x, y] = toWorld(cx, cy)
    const { nodes, edges } = model
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i]
      if ((n.x - x) ** 2 + (n.y - y) ** 2 <= (n.r + 4 / viewRef.current.k) ** 2) return { node: i }
    }
    let best = -1, bd = 6 / viewRef.current.k
    for (let i = 0; i < edges.length; i++) {
      const a = nodes[edges[i].a], b = nodes[edges[i].b]
      const dx = b.x - a.x, dy = b.y - a.y
      const l2 = dx * dx + dy * dy || 1
      const s = Math.max(0, Math.min(1, ((x - a.x) * dx + (y - a.y) * dy) / l2))
      const d = Math.hypot(a.x + s * dx - x, a.y + s * dy - y)
      if (d < bd) { bd = d; best = i }
    }
    return best >= 0 ? { edge: best } : {}
  }
  const local = (e: React.PointerEvent | React.WheelEvent) => {
    const r = canvasRef.current!.getBoundingClientRect()
    return [e.clientX - r.left, e.clientY - r.top]
  }
  const onPointerDown = (e: React.PointerEvent) => {
    const [cx, cy] = local(e)
    const hit = pick(cx, cy)
    ;(e.target as Element).setPointerCapture(e.pointerId)
    dragRef.current = hit.node !== undefined
      ? { mode: 'node', node: hit.node, sx: cx, sy: cy, tx: 0, ty: 0, moved: false }
      : { mode: 'pan', sx: cx, sy: cy, tx: viewRef.current.tx, ty: viewRef.current.ty, moved: false }
  }
  const onPointerMove = (e: React.PointerEvent) => {
    const [cx, cy] = local(e)
    const d = dragRef.current
    if (d) {
      if (Math.hypot(cx - d.sx, cy - d.sy) > 3) d.moved = true
      if (d.mode === 'pan') {
        viewRef.current = { ...viewRef.current, tx: d.tx + cx - d.sx, ty: d.ty + cy - d.sy }
      } else if (d.node !== undefined && d.moved) {
        const [x, y] = toWorld(cx, cy)
        const n = model.nodes[d.node]
        n.x = x; n.y = y; n.fixed = true
        heatRef.current = Math.max(heatRef.current, 0.08)
      }
      dirtyRef.current = true
      return
    }
    const hit = pick(cx, cy)
    setHover(hit.node !== undefined || hit.edge !== undefined ? { x: cx, y: cy, ...hit } : null)
  }
  const onPointerUp = (e: React.PointerEvent) => {
    const d = dragRef.current
    dragRef.current = null
    if (!d || d.moved) return
    const [cx, cy] = local(e)
    const hit = pick(cx, cy)
    if (hit.node !== undefined) onSelect({ host: model.nodes[hit.node].host.id })
    else if (hit.edge !== undefined) {
      const ed = model.edges[hit.edge]
      onSelect({ pair: [model.nodes[ed.a].host.id, model.nodes[ed.b].host.id] })
    } else onSelect({})
  }
  const onWheel = (e: React.WheelEvent) => {
    const [cx, cy] = local(e)
    const v = viewRef.current
    const k = Math.max(0.1, Math.min(8, v.k * Math.exp(-e.deltaY * 0.0015)))
    viewRef.current = { k, tx: cx - ((cx - v.tx) * k) / v.k, ty: cy - ((cy - v.ty) * k) / v.k }
    dirtyRef.current = true
  }

  const togglePlay = () => {
    if (!playing && timeRef.current >= duration) timeRef.current = 0
    setPlaying((p) => !p)
  }
  const restart = () => { timeRef.current = 0; setClock(0); dirtyRef.current = true }
  const stepNext = () => {
    // Jump to the next visible packet after the playhead.
    const t = timeRef.current
    let i = packets.findIndex((p, idx) => p.t > t + 1e-9 && (!visible || visible[idx]))
    if (i < 0) i = packets.length - 1
    if (i >= 0) { timeRef.current = packets[i].t + TRAVEL * speed * 0.5; setClock(timeRef.current); dirtyRef.current = true }
  }

  // keyboard: space play/pause, → step
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return
      if (!wrapRef.current?.offsetParent) return
      if (e.code === 'Space') { e.preventDefault(); togglePlay() }
      if (e.code === 'ArrowRight' && e.shiftKey) { e.preventDefault(); stepNext() }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  })

  const hovNode = hover?.node !== undefined ? model.nodes[hover.node] : undefined
  const hovEdge = hover?.edge !== undefined ? model.edges[hover.edge] : undefined

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div ref={wrapRef} className="relative min-h-0 flex-1 overflow-hidden bg-bg">
        <canvas
          ref={canvasRef}
          style={{ width: size.w, height: size.h }}
          className={cn('block touch-none', hover ? 'cursor-pointer' : 'cursor-grab')}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerLeave={() => setHover(null)}
          onWheel={onWheel}
          role="img"
          aria-label={`Network map of ${model.nodes.length} hosts and ${model.edges.length} host pairs`}
        />

        {/* Legend */}
        <div className="pointer-events-none absolute bottom-3 left-3 rounded-md border border-line bg-panel/90 px-2.5 py-2 text-[11px] backdrop-blur">
          <div className="mb-1 font-semibold uppercase tracking-wider text-faint" style={{ fontSize: 10 }}>Protocols</div>
          {families.map((f) => (
            <div key={f.key} className="flex items-center gap-1.5 text-muted">
              <span className="inline-block h-2 w-2 rounded-full" style={{ background: f.color }} />{f.label}
            </div>
          ))}
          <div className="mt-1.5 mb-1 font-semibold uppercase tracking-wider text-faint" style={{ fontSize: 10 }}>Hosts</div>
          <div className="flex items-center gap-1.5 text-muted"><span className="inline-block h-2 w-2 rounded-full border-2" style={{ borderColor: '#2dd4bf' }} />Local / private</div>
          <div className="flex items-center gap-1.5 text-muted"><span className="inline-block h-2 w-2 rounded-full border-2" style={{ borderColor: '#60a5fa' }} />Internet</div>
          <div className="flex items-center gap-1.5 text-muted"><span className="inline-block h-2 w-2 rounded-full border-2" style={{ borderColor: '#8a94a6' }} />Multicast / broadcast</div>
          <div className="mt-1 text-faint">Inner dot = share sent · red ring = RST/retransmit</div>
        </div>

        {/* Controls */}
        <div className="absolute right-3 top-3 flex items-center gap-1 rounded-md border border-line bg-panel/90 p-1 backdrop-blur">
          <Button size="xs" variant={layout === 'split' ? 'secondary' : 'ghost'} onClick={() => setLayout('split')} title="Local network left, internet right"><Split /> Local ⇄ Internet</Button>
          <Button size="xs" variant={layout === 'force' ? 'secondary' : 'ghost'} onClick={() => setLayout('force')} title="Free force-directed layout"><Orbit /> Force</Button>
          <Button size="xs" variant={labels ? 'secondary' : 'ghost'} onClick={() => setLabels((l) => !l)} title="Toggle labels"><Tag /></Button>
          <Button size="xs" variant="ghost" onClick={fit} title="Fit to view"><Maximize2 /></Button>
        </div>
        {model.hidden > 0 && (
          <div className="absolute right-3 top-12 rounded bg-panel/90 px-2 py-1 text-[11px] text-faint">
            Showing top {MAX_NODES} hosts by volume · {model.hidden} smaller hidden
          </div>
        )}

        {/* Live ticker */}
        {ticker.length > 0 && (
          <div className="pointer-events-none absolute bottom-3 right-3 w-[min(460px,60%)] space-y-0.5 rounded-md border border-line bg-panel/90 p-2 font-mono text-[10.5px] backdrop-blur">
            {ticker.map((p) => (
              <div key={p.i} className="flex gap-2 truncate">
                <span className="w-12 shrink-0 text-right text-faint">#{p.i}</span>
                <span className="w-14 shrink-0" style={{ color: protoColor(p.p) }}>{p.p}</span>
                <span className="truncate text-muted">{p.n}</span>
              </div>
            ))}
          </div>
        )}

        {/* Hover card */}
        {hover && (hovNode || hovEdge) && (
          <div className="pointer-events-none absolute z-10 max-w-[320px] rounded-md border border-line-strong bg-elevated px-2.5 py-2 text-[11.5px] shadow-xl shadow-black/40"
            style={{ left: Math.min(hover.x + 14, size.w - 330), top: Math.min(hover.y + 14, size.h - 150) }}>
            {hovNode && (
              <>
                <div className="font-mono text-fg">{hovNode.host.addr}</div>
                {(hovNode.host.names.length > 0 || hovNode.host.hostname) && <div className="truncate text-accent">{[hovNode.host.hostname, ...hovNode.host.names].filter(Boolean).slice(0, 3).join(', ')}</div>}
                <div className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 text-muted">
                  <span>Sent</span><span className="tabular text-fg">{formatBytes(hovNode.host.bytes_out)} · {hovNode.host.pkts_out.toLocaleString()} pkts</span>
                  <span>Received</span><span className="tabular text-fg">{formatBytes(hovNode.host.bytes_in)} · {hovNode.host.pkts_in.toLocaleString()} pkts</span>
                  <span>Peers</span><span className="text-fg">{hovNode.host.peers}</span>
                  {hovNode.host.ports.length > 0 && <><span>Serving</span><span className="text-fg">{hovNode.host.ports.slice(0, 8).join(', ')}</span></>}
                </div>
                <div className="mt-1 text-faint">{hovNode.host.protocols.slice(0, 8).join(' · ')}</div>
              </>
            )}
            {hovEdge && (
              <>
                <div className="text-fg">{hostLabel(model.nodes[hovEdge.a].host)} ⇄ {hostLabel(model.nodes[hovEdge.b].host)}</div>
                <div className="mt-1 text-muted">{formatBytes(hovEdge.bytes)} · {hovEdge.pkts.toLocaleString()} packets · {hovEdge.flows.length} conversation{hovEdge.flows.length === 1 ? '' : 's'}</div>
                <div className="text-faint">Mostly {hovEdge.app} — click for details</div>
              </>
            )}
          </div>
        )}
      </div>

      {/* Transport bar */}
      <div className="flex shrink-0 items-center gap-2 border-t border-line bg-panel px-3 py-2">
        <Button size="icon" onClick={togglePlay} title={playing ? 'Pause (Space)' : 'Play (Space)'} aria-label={playing ? 'Pause' : 'Play'}>{playing ? <Pause /> : <Play />}</Button>
        <Button size="icon" variant="ghost" onClick={restart} title="Back to start" aria-label="Back to start"><RotateCcw /></Button>
        <Button size="icon" variant="ghost" onClick={stepNext} title="Jump to next packet (Shift+→)" aria-label="Next packet"><SkipForward /></Button>
        <Select value={speedSel} onChange={(e) => setSpeedSel(e.target.value)} className="h-7 w-auto text-[11.5px]" aria-label="Playback speed">
          <option value="fit">Whole capture in 30 s ({fitSpeed >= 1 ? `${fitSpeed.toFixed(0)}×` : `${fitSpeed.toFixed(3)}×`})</option>
          <option value="0.01">0.01× (slow motion)</option>
          <option value="0.1">0.1×</option>
          <option value="1">1× real time</option>
          <option value="10">10×</option>
          <option value="100">100×</option>
          <option value="1000">1000×</option>
        </Select>
        <span className="tabular w-36 shrink-0 text-right font-mono text-[11px] text-muted">{clock.toFixed(3)}s / {duration.toFixed(3)}s</span>
        <canvas
          ref={scrubRef}
          className="h-9 min-w-0 flex-1 cursor-ew-resize rounded bg-bg"
          onPointerDown={(e) => { e.currentTarget.setPointerCapture(e.pointerId); seekFromEvent(e) }}
          onPointerMove={(e) => { if (e.buttons & 1) seekFromEvent(e) }}
          role="slider"
          aria-label="Playback position"
          aria-valuemin={0}
          aria-valuemax={duration}
          aria-valuenow={clock}
        />
      </div>
    </div>
  )
}
