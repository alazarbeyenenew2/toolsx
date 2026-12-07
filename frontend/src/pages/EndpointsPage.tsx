import { useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Download, ListTree } from 'lucide-react'
import { useAppStore, type ExplorerView } from '@/store/app'
import { api, filtersToQuery } from '@/lib/api'
import { useInfiniteEndpoints, useFacets, useTargets } from '@/lib/queries'
import { InfiniteSentinel } from '@/components/ui/InfiniteSentinel'
import { Button, EmptyState, ErrorState, Select, Skeleton } from '@/components/ui'
import { EndpointFiltersBar } from '@/components/endpoints/EndpointFiltersBar'
import { EndpointTable, type SortState } from '@/components/endpoints/EndpointTable'
import { EndpointDetailPanel } from '@/components/endpoints/EndpointDetailPanel'
import { emptyFilters } from '@/lib/types'
import { formatNumber } from '@/lib/utils'
import { NoProject, PageHeader } from './common'
import { SplitPane } from '@/components/layout/Resizable'
import { useQueryClient } from '@tanstack/react-query'
import { useContextMenu } from '@/components/ui/ContextMenu'
import { handleSendShortcut, useSendActions } from '@/lib/sendTo'
import { observationToRun } from '@/lib/compare'
import type { Endpoint } from '@/lib/types'

const defaultView: ExplorerView = { filters: emptyFilters, sort: { sort: 'discovered', order: 'desc' }, page: 1, limit: 50, selected: '' }

export function EndpointsPage() {
  const projectId = useAppStore((s) => s.projectId)
  // View state lives in the store so filters/selection survive navigation.
  const stored = useAppStore((s) => s.explorerViews[projectId])
  const saveView = useAppStore((s) => s.setExplorerView)
  const view: ExplorerView = stored ?? defaultView
  const { filters, sort, limit, selected } = view
  const update = (patch: Partial<ExplorerView>) => saveView(projectId, { ...view, ...patch })
  const setFilters = (f: typeof filters) => update({ filters: f, page: 1 })
  const setSort = (st: SortState) => update({ sort: st, page: 1 })
  const setLimit = (l: number) => update({ limit: l, page: 1 })
  const setSelected = (id: string) => update({ selected: id })

  // Deep link from the Targets panel: /endpoints?target=<url>
  const [params, setParams] = useSearchParams()
  const linkedTarget = params.get('target')
  useEffect(() => {
    if (!projectId || linkedTarget === null) return
    saveView(projectId, { ...(useAppStore.getState().explorerViews[projectId] ?? defaultView), filters: { ...emptyFilters, target: [linkedTarget] }, page: 1, selected: '' })
    setParams({}, { replace: true })
  }, [linkedTarget, projectId, saveView, setParams])

  const qc = useQueryClient()
  const sendActions = useSendActions()
  const rowMenu = useContextMenu()
  const rowActions = (e: Endpoint) => sendActions({
    repeater: e.scheme === 'http' || e.scheme === 'https' ? { from_endpoint: e.id } : undefined,
    intruder: e.scheme === 'http' || e.scheme === 'https' ? { from_endpoint: e.id } : undefined,
    compare: e.observation_count > 0 ? async () => {
      const d = await qc.fetchQuery({ queryKey: ['endpoint', e.id], queryFn: () => api.getEndpoint(e.id) })
      if (!d.latest_observation) throw new Error('no response recorded for this endpoint')
      return { tabId: '', runId: '', item: { label: `Endpoint · ${e.method} ${e.url}`, run: observationToRun(d.latest_observation, e.id) } }
    } : undefined,
  })
  const openRowMenu = (ev: React.MouseEvent, e: Endpoint) => rowMenu.open(ev, rowActions(e))
  const onRowKeyDown = (ev: React.KeyboardEvent, e: Endpoint) => { handleSendShortcut(ev, () => rowActions(e)) }
  const targets = useTargets(projectId)
  const [exporting, setExporting] = useState('')
  const [exportError, setExportError] = useState('')

  const query = useMemo(() => filtersToQuery(filters, { sort: sort.sort, order: sort.order, limit }), [filters, sort, limit])
  const endpoints = useInfiniteEndpoints(projectId, query, limit)
  const facets = useFacets(projectId)
  const items = useMemo(() => endpoints.data?.pages.flatMap((p) => p.items) ?? [], [endpoints.data])
  const scrollRef = useRef<HTMLDivElement>(null)

  if (!projectId) return <NoProject />

  const total = endpoints.data?.pages[0]?.total ?? 0

  const doExport = async (format: 'csv' | 'json') => {
    setExporting(format)
    setExportError('')
    try {
      await api.exportEndpoints(projectId, filtersToQuery(filters, { sort: sort.sort, order: sort.order }), format)
    } catch (e) {
      setExportError((e as Error).message)
    } finally {
      setExporting('')
    }
  }

  return (
    <>
      <PageHeader
        title="Endpoint Explorer"
        subtitle={facets.data ? `${formatNumber(facets.data.counts.total)} endpoints · ${formatNumber(facets.data.counts.api)} API · ${formatNumber(facets.data.counts.webpage)} pages` : undefined}
        actions={
          <>
            {exportError && <span className="text-[11px] text-bad">{exportError}</span>}
            <Button size="sm" variant="secondary" loading={exporting === 'csv'} onClick={() => doExport('csv')}><Download /> CSV</Button>
            <Button size="sm" variant="secondary" loading={exporting === 'json'} onClick={() => doExport('json')}><Download /> JSON</Button>
          </>
        }
      />
      <EndpointFiltersBar key={filters.target.join('\n')} value={filters} onChange={setFilters} hosts={facets.data?.hosts ?? []}
        targets={targets.data?.map((t) => t.target_url) ?? []} />

      <SplitPane id="endpoints.list" direction="vertical" initial={45} min={12} max={88} className="flex-1">
        <>
        <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto">
          {endpoints.error ? (
            <ErrorState error={endpoints.error} retry={() => endpoints.refetch()} />
          ) : endpoints.isLoading ? (
            <div className="space-y-1 p-3">{Array.from({ length: 12 }).map((_, i) => <Skeleton key={i} className="h-6" />)}</div>
          ) : !items.length ? (
            <EmptyState icon={<ListTree />} title={facets.data?.counts.total ? 'No endpoints match the filters' : 'No endpoints discovered yet'}>
              {facets.data?.counts.total ? 'Adjust or clear the filters.' : 'Run a scan from the Spider page; endpoints appear here live as they are found.'}
            </EmptyState>
          ) : (
            <>
              <EndpointTable items={items} sort={sort} onSort={setSort} selectedId={selected} onSelect={setSelected} onRowContextMenu={openRowMenu} onRowKeyDown={onRowKeyDown} showHost={(facets.data?.hosts.length ?? 0) !== 1} />
              <InfiniteSentinel hasMore={!!endpoints.hasNextPage} loading={endpoints.isFetchingNextPage} onLoadMore={() => endpoints.fetchNextPage()} root={scrollRef.current} />
            </>
          )}
        </div>

        <div className="flex h-7 shrink-0 items-center gap-3 border-t border-line bg-panel px-3 text-[11.5px] text-muted">
          <span className="tabular">{total ? `${formatNumber(items.length)} of ${formatNumber(total)} shown` : '0 results'}</span>
          {endpoints.isFetching && !endpoints.isFetchingNextPage && <span className="text-faint">updating…</span>}
          <Select className="ml-auto h-7 w-28" value={limit} onChange={(e) => setLimit(Number(e.target.value))} aria-label="Rows per batch">
            {[50, 100, 250, 500].map((n) => <option key={n} value={n}>{n} / batch</option>)}
          </Select>
        </div>

        </>
        {selected && (
          <div className="min-h-0 flex-1 bg-panel">
            <EndpointDetailPanel id={selected} onClose={() => setSelected('')} />
          </div>
        )}
      </SplitPane>
      {rowMenu.element}
    </>
  )
}
