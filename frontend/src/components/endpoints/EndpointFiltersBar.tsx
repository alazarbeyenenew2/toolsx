import { useEffect, useState } from 'react'
import { ChevronDown, FilterX, Search, SlidersHorizontal } from 'lucide-react'
import { Button, Input, Select } from '@/components/ui'
import { cn } from '@/lib/utils'
import { ENDPOINT_TYPES, emptyFilters, type EndpointFilters } from '@/lib/types'
import { ExtExcludeFilter } from '@/components/filters/ExtExcludeFilter'

const STATUS_GROUPS = ['2xx', '3xx', '4xx', '5xx']
const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']
const SOURCES = ['seed', 'html', 'javascript', 'form', 'css', 'sitemap', 'robots', 'openapi', 'redirect', 'header']

/** Multi-select rendered as compact toggle chips. */
function Chips({ options, value, onChange, label }: { options: string[]; value: string[]; onChange: (v: string[]) => void; label: string }) {
  return (
    <div className="flex flex-wrap items-center gap-1" role="group" aria-label={label}>
      <span className="mr-1 text-[10.5px] font-semibold uppercase tracking-wider text-faint">{label}</span>
      {options.map((o) => {
        const on = value.includes(o)
        return (
          <button
            key={o}
            type="button"
            aria-pressed={on}
            onClick={() => onChange(on ? value.filter((x) => x !== o) : [...value, o])}
            className={cn(
              'h-6 rounded border px-1.5 font-mono text-[11px] transition-colors',
              on ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line-strong text-muted hover:text-fg',
            )}
          >
            {o}
          </button>
        )
      })}
    </div>
  )
}

function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value)
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms)
    return () => clearTimeout(t)
  }, [value, ms])
  return v
}

function Range({ label, min, max, onMin, onMax, unit }: { label: string; min: string; max: string; onMin: (v: string) => void; onMax: (v: string) => void; unit: string }) {
  return (
    <div className="flex flex-col gap-1">
      <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">{label} ({unit})</span>
      <div className="flex items-center gap-1">
        <Input type="number" min={0} placeholder="min" value={min} onChange={(e) => onMin(e.target.value)} className="h-7" aria-label={`${label} minimum`} />
        <span className="text-faint">–</span>
        <Input type="number" min={0} placeholder="max" value={max} onChange={(e) => onMax(e.target.value)} className="h-7" aria-label={`${label} maximum`} />
      </div>
    </div>
  )
}

export function EndpointFiltersBar({ value, onChange, hosts, targets = [] }: { value: EndpointFilters; onChange: (f: EndpointFilters) => void; hosts: string[]; targets?: string[] }) {
  const [draft, setDraft] = useState(value)
  const [advanced, setAdvanced] = useState(false)
  const debounced = useDebounced(draft)

  useEffect(() => {
    if (JSON.stringify(debounced) !== JSON.stringify(value)) onChange(debounced)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debounced])

  const set = <K extends keyof EndpointFilters>(k: K, v: EndpointFilters[K]) => setDraft((d) => ({ ...d, [k]: v }))
  const activeCount = Object.entries(draft).filter(([, v]) => (Array.isArray(v) ? v.length : v !== '')).length

  return (
    <div className="border-b border-line bg-panel">
      <div className="flex flex-wrap items-center gap-2 px-3 py-2">
        <Select className="h-7 w-64 font-mono text-[11.5px]" aria-label="Target" value={draft.target[0] ?? ''}
          onChange={(e) => set('target', e.target.value ? [e.target.value] : [])}>
          <option value="">All targets</option>
          {draft.target[0] && !targets.includes(draft.target[0]) && <option value={draft.target[0]}>{draft.target[0]}</option>}
          {targets.map((t) => <option key={t} value={t}>{t}</option>)}
        </Select>
        <div className="relative w-72">
          <Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-faint" />
          <Input value={draft.url_contains} onChange={(e) => set('url_contains', e.target.value)} placeholder="URL contains…" className="h-7 pl-7 font-mono" aria-label="URL contains" />
        </div>
        <Chips label="Status" options={STATUS_GROUPS} value={draft.status} onChange={(v) => set('status', v)} />
        <Chips label="Type" options={['api', 'webpage', 'javascript', 'static']} value={draft.type} onChange={(v) => set('type', v)} />
        <Button size="xs" variant="ghost" onClick={() => setAdvanced((a) => !a)} aria-expanded={advanced}>
          <SlidersHorizontal /> Filters{activeCount ? ` (${activeCount})` : ''}
          <ChevronDown className={cn('transition-transform', advanced && 'rotate-180')} />
        </Button>
        {activeCount > 0 && (
          <Button size="xs" variant="ghost" onClick={() => setDraft(emptyFilters)}>
            <FilterX /> Clear
          </Button>
        )}
      </div>
      {advanced && (
        <div className="grid grid-cols-1 gap-3 border-t border-line px-3 py-3 md:grid-cols-2 xl:grid-cols-4">
          <div className="col-span-full flex flex-col gap-2">
            <Chips label="Method" options={METHODS} value={draft.method} onChange={(v) => set('method', v)} />
            <Chips label="Class" options={ENDPOINT_TYPES} value={draft.type} onChange={(v) => set('type', v)} />
            <Chips label="Source" options={SOURCES} value={draft.source} onChange={(v) => set('source', v)} />
            <Chips label="Auth" options={['accessible', 'auth_required', 'unknown']} value={draft.auth_status} onChange={(v) => set('auth_status', v)} />
          </div>
          <div className="flex flex-col gap-1">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Exact status codes</span>
            <Input className="h-7 font-mono" placeholder="200, 401, 500" value={draft.status.filter((s) => !s.endsWith('xx')).join(', ')}
              onChange={(e) => set('status', [...draft.status.filter((s) => s.endsWith('xx')), ...e.target.value.split(',').map((x) => x.trim()).filter((x) => /^\d{3}$/.test(x))])} />
          </div>
          <div className="flex flex-col gap-1">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">URL excludes</span>
            <Input className="h-7 font-mono" placeholder="/static/" value={draft.url_excludes} onChange={(e) => set('url_excludes', e.target.value)} />
          </div>
          <div className="flex flex-col gap-1">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Exclude extensions</span>
            <ExtExcludeFilter value={draft.ext_exclude} onChange={(v) => set('ext_exclude', v)} />
          </div>
          <div className="flex flex-col gap-1">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Exclude status codes</span>
            <Input className="h-7 font-mono" placeholder="404, 304, 3xx" value={draft.status_exclude} onChange={(e) => set('status_exclude', e.target.value)} />
          </div>
          <div className="flex flex-col gap-1">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Content type contains</span>
            <Input className="h-7 font-mono" placeholder="json" value={draft.content_type} onChange={(e) => set('content_type', e.target.value)} />
          </div>
          <div className="flex flex-col gap-1">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Host</span>
            <Select className="h-7" value={draft.host[0] ?? ''} onChange={(e) => set('host', e.target.value ? [e.target.value] : [])}>
              <option value="">All hosts</option>
              {hosts.map((h) => <option key={h} value={h}>{h}</option>)}
            </Select>
          </div>
          <Range label="Response size" unit="bytes" min={draft.min_response_size} max={draft.max_response_size} onMin={(v) => set('min_response_size', v)} onMax={(v) => set('max_response_size', v)} />
          <Range label="Request size" unit="bytes" min={draft.min_request_size} max={draft.max_request_size} onMin={(v) => set('min_request_size', v)} onMax={(v) => set('max_request_size', v)} />
          <Range label="Duration" unit="ms" min={draft.min_duration} max={draft.max_duration} onMin={(v) => set('min_duration', v)} onMax={(v) => set('max_duration', v)} />
          <div className="grid grid-cols-3 gap-2">
            {([['has_query', 'Query params'], ['has_body', 'Request body'], ['observed', 'Observed']] as const).map(([k, label]) => (
              <div key={k} className="flex flex-col gap-1">
                <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">{label}</span>
                <Select className="h-7" value={draft[k]} onChange={(e) => set(k, e.target.value as '' | 'true' | 'false')}>
                  <option value="">Any</option>
                  <option value="true">Yes</option>
                  <option value="false">No</option>
                </Select>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
