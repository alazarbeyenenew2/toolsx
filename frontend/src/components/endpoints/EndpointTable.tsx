import { ArrowDown, ArrowUp } from 'lucide-react'
import { MethodLabel, StatusBadge, TypeBadge } from '@/components/badges'
import { cn, formatBytes, formatMs, formatTime } from '@/lib/utils'
import type { Endpoint } from '@/lib/types'

export interface SortState {
  sort: string
  order: 'asc' | 'desc'
}

const columns: { key: string; label: string; className?: string; sortable?: boolean }[] = [
  { key: 'method', label: 'Method', className: 'w-16' },
  { key: 'url', label: 'URL' },
  { key: 'type', label: 'Type', className: 'w-24' },
  { key: 'status', label: 'Status', className: 'w-16' },
  { key: 'content_type', label: 'Content type', className: 'w-36' },
  { key: 'request_size', label: 'Req', className: 'w-16 text-right' },
  { key: 'response_size', label: 'Resp', className: 'w-20 text-right' },
  { key: 'duration', label: 'Time', className: 'w-20 text-right' },
  { key: 'source', label: 'Source', className: 'w-28' },
  { key: 'discovered', label: 'Discovered', className: 'w-32' },
]

export function EndpointTable({ items, sort, onSort, selectedId, onSelect, showHost = true, onRowContextMenu, onRowKeyDown }: {
  items: Endpoint[]
  onRowContextMenu?: (e: React.MouseEvent, endpoint: Endpoint) => void
  /** Extra key handling for a focused row (e.g. send-to shortcuts). */
  onRowKeyDown?: (e: React.KeyboardEvent, endpoint: Endpoint) => void
  showHost?: boolean
  sort: SortState
  onSort: (s: SortState) => void
  selectedId: string
  onSelect: (id: string) => void
}) {
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
    e.preventDefault()
    const i = items.findIndex((x) => x.id === selectedId)
    const next = e.key === 'ArrowDown' ? Math.min(items.length - 1, i + 1) : Math.max(0, i - 1)
    if (items[next]) onSelect(items[next].id)
  }

  return (
    <table className="w-full table-fixed border-collapse text-[12px]" onKeyDown={onKey}>
      <thead className="sticky top-0 z-10 bg-panel-2">
        <tr className="border-b border-line">
          {columns.map((c) => {
            const active = sort.sort === c.key
            return (
              <th key={c.key} className={cn('h-7 px-2 text-left text-[10.5px] font-semibold uppercase tracking-wider text-faint', c.className)}>
                <button
                  className={cn('inline-flex items-center gap-1 hover:text-fg', active && 'text-fg')}
                  onClick={() => onSort({ sort: c.key, order: active && sort.order === 'desc' ? 'asc' : 'desc' })}
                  aria-label={`Sort by ${c.label}`}
                >
                  {c.label}
                  {active && (sort.order === 'desc' ? <ArrowDown className="size-3" /> : <ArrowUp className="size-3" />)}
                </button>
              </th>
            )
          })}
        </tr>
      </thead>
      <tbody>
        {items.map((e) => (
          <tr
            key={e.id}
            tabIndex={0}
            onClick={() => onSelect(e.id)}
            onContextMenu={(ev) => { onSelect(e.id); onRowContextMenu?.(ev, e) }}
            onKeyDown={(ev) => { onRowKeyDown?.(ev, e); if (!ev.defaultPrevented && ev.key === 'Enter') onSelect(e.id) }}
            className={cn(
              'h-7 cursor-pointer border-b border-line/60 outline-none transition-colors',
              e.id === selectedId ? 'bg-accent/10' : 'hover:bg-panel-2 focus:bg-panel-2',
            )}
            aria-selected={e.id === selectedId}
          >
            <td className="px-2"><MethodLabel method={e.method} inferred={e.method_inferred} /></td>
            <td className="truncate px-2 font-mono text-[11.5px]" title={e.url}>
              {(showHost || e.scheme.startsWith('ws')) && <span className="text-faint">{e.scheme}://{e.host}</span>}
              <span className="text-fg">{e.path}</span>
              {e.query && <span className="text-warn/80">?{e.query}</span>}
            </td>
            <td className="px-2"><TypeBadge type={e.type} overridden={e.type_overridden} /></td>
            <td className="px-2"><StatusBadge status={e.status} error={e.error} /></td>
            <td className="truncate px-2 font-mono text-[11px] text-muted" title={e.content_type}>{e.content_type.split(';')[0] || '—'}</td>
            <td className="tabular px-2 text-right font-mono text-[11px] text-muted">{formatBytes(e.request_size)}</td>
            <td className="tabular px-2 text-right font-mono text-[11px] text-muted">{formatBytes(e.response_size)}</td>
            <td className="tabular px-2 text-right font-mono text-[11px] text-muted">{formatMs(e.duration_ms)}</td>
            <td className="truncate px-2 text-[11px] text-muted" title={e.source}>{e.source}</td>
            <td className="truncate px-2 text-[11px] text-faint">{formatTime(e.discovered_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
