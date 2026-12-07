import { useEffect, useRef, useState } from 'react'
import { ArrowDown, ArrowUp } from 'lucide-react'
import { StatusBadge } from '@/components/badges'
import { cn, formatBytes, formatMs } from '@/lib/utils'
import type { IntruderResultRow } from '@/lib/intruderTypes'

export interface Sort { sort: string; order: 'asc' | 'desc' }

interface Props {
  rows: IntruderResultRow[]
  matchNames: string[]
  extractNames: string[]
  payloadCount: number
  selected: number | null
  onSelect: (idx: number) => void
  sort: Sort
  onSort: (s: Sort) => void
}

const ROW_H = 26
const OVERSCAN = 8

/** Windowed results table: only the visible rows are in the DOM, so tens of
 *  thousands of results scroll smoothly without a virtualization library. */
export function ResultsTable({ rows, matchNames, extractNames, payloadCount, selected, onSelect, sort, onSort }: Props) {
  const ref = useRef<HTMLDivElement>(null)
  const [scroll, setScroll] = useState(0)
  const [height, setHeight] = useState(400)

  useEffect(() => {
    const el = ref.current
    if (!el) return
    const ro = new ResizeObserver(() => setHeight(el.clientHeight))
    ro.observe(el)
    setHeight(el.clientHeight)
    return () => ro.disconnect()
  }, [])

  const total = rows.length
  const first = Math.max(0, Math.floor(scroll / ROW_H) - OVERSCAN)
  const visible = Math.ceil(height / ROW_H) + OVERSCAN * 2
  const last = Math.min(total, first + visible)
  const slice = rows.slice(first, last)

  const cols: { key: string; label: string; w: string; sortable?: boolean }[] = [
    { key: 'idx', label: '#', w: 'w-14', sortable: true },
    ...Array.from({ length: payloadCount }, (_, i) => ({ key: `p${i}`, label: payloadCount > 1 ? `Payload ${i + 1}` : 'Payload', w: 'w-40' })),
    { key: 'status', label: 'Status', w: 'w-16', sortable: true },
    { key: 'length', label: 'Length', w: 'w-20', sortable: true },
    { key: 'words', label: 'Words', w: 'w-16', sortable: true },
    { key: 'lines', label: 'Lines', w: 'w-14', sortable: true },
    { key: 'duration', label: 'Time', w: 'w-16', sortable: true },
    ...matchNames.map((n) => ({ key: `m${n}`, label: n, w: 'w-16' })),
    ...extractNames.map((n) => ({ key: `e${n}`, label: n, w: 'w-32' })),
    { key: 'error', label: '', w: 'flex-1' },
  ]

  const clickSort = (key: string) => onSort({ sort: key, order: sort.sort === key && sort.order === 'asc' ? 'desc' : 'asc' })

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* Header */}
      <div className="flex shrink-0 border-b border-line bg-panel-2 text-[10.5px] font-semibold uppercase tracking-wider text-faint">
        {cols.map((c) => (
          <div key={c.key} className={cn('flex h-7 items-center gap-1 px-2', c.w)}>
            {c.sortable ? (
              <button className={cn('inline-flex items-center gap-1 hover:text-fg', sort.sort === c.key && 'text-fg')} onClick={() => clickSort(c.key)}>
                {c.label}{sort.sort === c.key && (sort.order === 'desc' ? <ArrowDown className="size-3" /> : <ArrowUp className="size-3" />)}
              </button>
            ) : c.label}
          </div>
        ))}
      </div>
      {/* Body */}
      <div ref={ref} className="min-h-0 flex-1 overflow-auto" onScroll={(e) => setScroll(e.currentTarget.scrollTop)}>
        <div style={{ height: total * ROW_H, position: 'relative' }}>
          <div style={{ transform: `translateY(${first * ROW_H}px)` }}>
            {slice.map((r) => (
              <div key={r.idx} onClick={() => onSelect(r.idx)} style={{ height: ROW_H }}
                className={cn('flex cursor-pointer items-center border-b border-line/50 text-[11.5px]',
                  r.idx === selected ? 'bg-accent/15' : r.anomaly > 0 ? 'bg-warn/5 hover:bg-panel-2' : 'hover:bg-panel-2')}>
                <div className="w-14 px-2 font-mono text-faint tabular">{r.idx === 0 ? 'base' : r.idx}</div>
                {Array.from({ length: payloadCount }, (_, i) => (
                  <div key={i} className="w-40 truncate px-2 font-mono text-[11px]" title={r.payloads[i]}>{r.payloads[i] ?? ''}</div>
                ))}
                <div className="w-16 px-2"><StatusBadge status={r.status} error={r.error} /></div>
                <div className="w-20 px-2 font-mono text-muted tabular">{formatBytes(r.length)}</div>
                <div className="w-16 px-2 font-mono text-muted tabular">{r.words}</div>
                <div className="w-14 px-2 font-mono text-muted tabular">{r.lines}</div>
                <div className="w-16 px-2 font-mono text-muted tabular">{formatMs(r.duration_ms)}</div>
                {matchNames.map((_, i) => (
                  <div key={i} className="w-16 px-2">{r.matches[i] ? <span className="text-ok">✓</span> : <span className="text-faint">·</span>}</div>
                ))}
                {extractNames.map((_, i) => (
                  <div key={i} className="w-32 truncate px-2 font-mono text-[11px] text-info" title={r.extracts[i]}>{r.extracts[i] ?? ''}</div>
                ))}
                <div className="flex-1 truncate px-2 text-[11px] text-bad" title={r.error}>{r.error}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
