import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Ban, FastForward, Hand, Repeat } from 'lucide-react'
import { api } from '@/lib/api'
import { Badge, Button, Card, CardHeader, EmptyState, Switch } from '@/components/ui'
import { CodeView } from '@/components/endpoints/CodeView'
import { MethodLabel } from '@/components/badges'
import { cn } from '@/lib/utils'
import type { PendingIntercept, ProxySettings } from '@/lib/types'
import { useProxyStatus, useSendToRepeater } from '@/lib/queries'
import { ResizeHandle, usePersistentSize } from '@/components/layout/Resizable'
import { useContextMenu, type MenuAction } from '@/components/ui/ContextMenu'
import { useSendActions } from '@/lib/sendTo'
import { requestToRun } from '@/lib/compare'

/** Interception toggles, the queue of held messages and the raw editor. */
export function InterceptPanel() {
  const qc = useQueryClient()
  const status = useProxyStatus()
  const items = useQuery({ queryKey: ['intercepts'], queryFn: api.listIntercepts, refetchInterval: 3000 })
  const [selected, setSelected] = useState('')
  const toRepeater = useSendToRepeater()
  const [draft, setDraft] = useState<Record<string, string>>({})
  const [listWidth, setListWidth, resetListWidth] = usePersistentSize('intercept.list', 256, 160, 560)
  const sendActions = useSendActions()
  const rowMenu = useContextMenu()
  const update = useMutation({
    mutationFn: (s: ProxySettings) => api.updateProxySettings(s),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['proxy-status'] }); qc.invalidateQueries({ queryKey: ['intercepts'] }) },
  })
  const resolve = useMutation({
    mutationFn: ({ id, action, raw }: { id: string; action: 'forward' | 'drop'; raw?: string }) => api.resolveIntercept(id, action, raw),
    onSuccess: (_, v) => {
      setDraft((d) => { const n = { ...d }; delete n[v.id]; return n })
      qc.invalidateQueries({ queryKey: ['intercepts'] })
    },
  })

  const list = useMemo(() => items.data ?? [], [items.data])
  // Keep a selection: the oldest message by default.
  useEffect(() => {
    if (!list.some((p) => p.id === selected)) setSelected(list[0]?.id ?? '')
  }, [list, selected])

  const st = status.data?.status
  const s = st?.settings
  const current = list.find((p) => p.id === selected)
  const set = (patch: Partial<ProxySettings>) => s && update.mutate({ ...s, ...patch })
  const raw = current ? (draft[current.id] ?? current.raw) : ''
  const edited = !!current && draft[current.id] !== undefined && draft[current.id] !== current.raw

  const actionsFor = (p: PendingIntercept): MenuAction[] => {
    const text = () => draft[p.id] ?? p.raw
    const changed = draft[p.id] !== undefined && draft[p.id] !== p.raw
    return sendActions({
      repeater: p.kind === 'request' && p.editable ? () => (changed ? { raw: text() } : { from_intercept: p.id }) : undefined,
      intruder: p.kind === 'request' && p.editable ? () => (changed ? { raw: text() } : { from_intercept: p.id }) : undefined,
      compare: p.editable ? () => ({ tabId: '', runId: '', item: { label: `Intercept ${p.kind} · ${p.method} ${p.url}`, run: { ...requestToRun(text()), error: `intercepted ${p.kind}` } } }) : undefined,
      part: 'request',
    })
  }

  const forward = (p: PendingIntercept) => resolve.mutate({ id: p.id, action: 'forward', raw: p.editable && draft[p.id] !== undefined && draft[p.id] !== p.raw ? draft[p.id] : undefined })

  return (
    <Card className="flex min-h-[420px] flex-col">
      <CardHeader title={`Intercept${list.length ? ` (${list.length} held)` : ''}`} icon={<Hand />}
        actions={list.length > 1 && (
          <Button size="xs" variant="ghost" onClick={() => list.forEach((p) => resolve.mutate({ id: p.id, action: 'forward' }))}><FastForward /> Forward all</Button>
        )} />
      {!st?.running ? (
        <EmptyState title="Proxy is not running">Start the proxy to intercept traffic.</EmptyState>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-x-6 border-b border-line px-3 py-2 md:grid-cols-2">
            <Switch checked={!!s?.intercept_requests} onChange={(v) => set({ intercept_requests: v })} label="Intercept requests" />
            <Switch checked={!!s?.intercept_responses} onChange={(v) => set({ intercept_responses: v })} label="Intercept responses" />
            <Switch checked={!!s?.intercept_in_scope_only} onChange={(v) => set({ intercept_in_scope_only: v })} label="Only in-scope hosts" />
            <Switch checked={!!s?.intercept_skip_static} onChange={(v) => set({ intercept_skip_static: v })} label="Skip static files" hint="Images, CSS, JS, fonts pass straight through" />
          </div>
          {!list.length ? (
            <EmptyState title={s?.intercept_requests || s?.intercept_responses ? 'Waiting for traffic…' : 'Interception is off'}>
              {s?.intercept_requests || s?.intercept_responses ? 'Matching requests/responses will be held here until you forward or drop them.' : 'Turn on request or response interception above.'}
            </EmptyState>
          ) : (
            <div className="flex min-h-0 flex-1">
              <ul className="shrink-0 overflow-auto" style={{ width: listWidth }}>
                {list.map((p) => (
                  <li key={p.id}>
                    <button onClick={() => setSelected(p.id)} onContextMenu={(e) => { setSelected(p.id); rowMenu.open(e, actionsFor(p)) }}
                      className={cn('flex w-full flex-col gap-0.5 px-2.5 py-1.5 text-left', p.id === selected ? 'bg-accent/10' : 'hover:bg-panel-2')}>
                      <span className="flex items-center gap-1.5">
                        <Badge tone={p.kind === 'request' ? 'info' : 'redirect'}>{p.kind}</Badge>
                        <MethodLabel method={p.method} />
                        {p.status ? <span className="font-mono text-[11px] text-muted">{p.status}</span> : null}
                      </span>
                      <span className="truncate font-mono text-[11px] text-muted" title={p.url}>{p.url}</span>
                    </button>
                  </li>
                ))}
              </ul>
              <ResizeHandle direction="horizontal" size={listWidth} onSize={setListWidth} onReset={resetListWidth} min={160} max={560} label="Resize intercept list" />
              {rowMenu.element}
              {current && (
                <div className="flex min-w-0 flex-1 flex-col">
                  <div className="flex items-center gap-2 border-b border-line px-3 py-1.5">
                    <span className="truncate font-mono text-[11.5px]" title={current.url}>{current.url}</span>
                    {edited && <Badge tone="warn">edited</Badge>}
                    <div className="ml-auto flex gap-1.5">
                      {edited && <Button size="xs" variant="ghost" onClick={() => setDraft((d) => { const n = { ...d }; delete n[current.id]; return n })}>Reset</Button>}
                      {current.kind === 'request' && current.editable && (
                        <Button size="sm" variant="secondary" title="Copy to a new Repeater tab (the held request stays held)"
                          loading={toRepeater.isPending} onClick={() => toRepeater.mutate(edited ? { raw } : { from_intercept: current.id })}>
                          <Repeat /> Repeater
                        </Button>
                      )}
                      <Button size="sm" variant="danger" onClick={() => resolve.mutate({ id: current.id, action: 'drop' })}><Ban /> Drop</Button>
                      <Button size="sm" onClick={() => forward(current)}><ArrowRight /> Forward</Button>
                    </div>
                  </div>
                  {current.note && <p className="border-b border-line px-3 py-1 text-[11.5px] text-warn">{current.note}</p>}
                  {resolve.error && <p className="border-b border-line px-3 py-1 text-[11.5px] text-bad">{resolve.error.message}</p>}
                  <div className="min-h-72 flex-1">
                    {current.editable ? (
                      <CodeView key={current.id} value={raw} language="plaintext" onChange={(v) => setDraft((d) => ({ ...d, [current.id]: v }))} actions={actionsFor(current)} />
                    ) : <EmptyState title="Binary message">It can be forwarded or dropped, not edited.</EmptyState>}
                  </div>
                </div>
              )}
            </div>
          )}
        </>
      )}
    </Card>
  )
}
