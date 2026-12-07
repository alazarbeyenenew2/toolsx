import { useMutation, useQueryClient } from '@tanstack/react-query'
import { FileText, Repeat, X } from 'lucide-react'
import { api } from '@/lib/api'
import { useAddToReport, useEndpointDetail, useObservations, useSendToRepeater } from '@/lib/queries'
import { Badge, Button, EmptyState, ErrorState, Select, Spinner, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui'
import { MethodLabel, StatusBadge, TypeBadge } from '@/components/badges'
import { formatBytes, formatMs, formatTime, languageFor } from '@/lib/utils'
import { ENDPOINT_TYPES, type EndpointDetail, type Observation } from '@/lib/types'
import { CodeView } from './CodeView'
import { ResponsePreview, isPreviewable } from './ResponsePreview'
import { ContextMenuArea, useContextMenu, type MenuAction } from '@/components/ui/ContextMenu'
import { useSendActions } from '@/lib/sendTo'
import { observationToRun } from '@/lib/compare'

export function EndpointDetailPanel({ id, onClose }: { id: string; onClose: () => void }) {
  const detail = useEndpointDetail(id)
  const toRepeater = useSendToRepeater()
  const toReport = useAddToReport()
  const sendActions = useSendActions()
  if (detail.isLoading) return <div className="flex h-full items-center justify-center"><Spinner /></div>
  if (detail.error) return <ErrorState error={detail.error} retry={() => detail.refetch()} />
  if (!detail.data) return null
  const d = detail.data
  const e = d.endpoint
  const obs = d.latest_observation
  const actions = sendActions({
    repeater: e.scheme === 'http' || e.scheme === 'https' ? { from_endpoint: e.id } : undefined,
    intruder: e.scheme === 'http' || e.scheme === 'https' ? { from_endpoint: e.id } : undefined,
    compare: obs ? { tabId: '', runId: '', item: { label: `Endpoint · ${e.method} ${e.url}`, run: observationToRun(obs, e.id) } } : undefined,
  })

  return (
    <ContextMenuArea items={actions} className="flex h-full min-h-0 flex-col">
      <div className="flex h-9 shrink-0 items-center gap-2 border-b border-line px-3">
        <MethodLabel method={e.method} inferred={e.method_inferred} />
        <span className="truncate font-mono text-[12px]" title={e.url}>{e.url}</span>
        <StatusBadge status={e.status} error={e.error} />
        <TypeBadge type={e.type} overridden={e.type_overridden} />
        <Button size="xs" variant="secondary" className="ml-auto" disabled={e.scheme !== 'http' && e.scheme !== 'https'} loading={toRepeater.isPending}
          title="Open a request for this endpoint in Repeater" onClick={() => toRepeater.mutate({ from_endpoint: e.id })}>
          <Repeat /> Send to Repeater
        </Button>
        <Button size="xs" variant="secondary" loading={toReport.isPending} title="Create a finding for this endpoint" onClick={() => toReport.mutate({ from_endpoint: e.id })}>
          <FileText /> Add to report
        </Button>
        {(toRepeater.error ?? toReport.error) && <span className="text-[11px] text-bad">{(toRepeater.error ?? toReport.error)?.message}</span>}
        <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close details"><X /></Button>
      </div>
      <Tabs defaultValue="overview" className="flex min-h-0 flex-1 flex-col">
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="request">Request</TabsTrigger>
          <TabsTrigger value="response">Response</TabsTrigger>
          <TabsTrigger value="preview" disabled={!obs || !isPreviewable(obs.content_type)}>Preview</TabsTrigger>
          <TabsTrigger value="headers">Headers</TabsTrigger>
          <TabsTrigger value="params">Parameters ({d.parameters.length})</TabsTrigger>
          <TabsTrigger value="sources">Discovery sources ({d.sources.length})</TabsTrigger>
          <TabsTrigger value="history">History ({e.observation_count})</TabsTrigger>
        </TabsList>
        <TabsContent value="overview"><Overview d={d} /></TabsContent>
        <TabsContent value="request"><RequestView d={d} actions={actions} /></TabsContent>
        <TabsContent value="response" className="flex flex-col"><ResponseView obs={d.latest_observation} actions={actions} /></TabsContent>
        <TabsContent value="preview" className="flex flex-col"><ResponsePreview body={obs?.response_body} contentType={obs?.content_type} url={obs?.url ?? e.url} /></TabsContent>
        <TabsContent value="headers"><HeadersView obs={d.latest_observation} /></TabsContent>
        <TabsContent value="params"><ParamsView d={d} /></TabsContent>
        <TabsContent value="sources"><SourcesView d={d} /></TabsContent>
        <TabsContent value="history"><HistoryView id={id} endpoint={e} /></TabsContent>
      </Tabs>
    </ContextMenuArea>
  )
}

function KV({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted">{k}</dt>
      <dd className="min-w-0 break-all font-mono text-[11.5px]">{children}</dd>
    </>
  )
}

function Overview({ d }: { d: EndpointDetail }) {
  const e = d.endpoint
  const qc = useQueryClient()
  const override = useMutation({
    mutationFn: (c: string) => api.overrideClassification(e.id, c),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['endpoint', e.id] })
      qc.invalidateQueries({ queryKey: ['endpoints'] })
      qc.invalidateQueries({ queryKey: ['facets'] })
    },
  })
  return (
    <div className="grid gap-4 p-3 lg:grid-cols-2">
      <dl className="grid grid-cols-[140px_1fr] gap-x-3 gap-y-1.5 text-[12px]">
        <KV k="URL">{e.url}</KV>
        <KV k="Host">{e.host}</KV>
        <KV k="Path">{e.path}</KV>
        <KV k="Query">{e.query || '—'}</KV>
        <KV k="Method">{e.method}{e.method_inferred && <span className="ml-2 font-sans text-[11px] text-warn">inferred — not sent automatically</span>}</KV>
        <KV k="Status">{e.status ?? (e.observation_count ? 'no response' : 'not requested')}</KV>
        <KV k="Content type">{e.content_type || '—'}</KV>
        <KV k="Request / response">{formatBytes(e.request_size)} / {formatBytes(e.response_size)}</KV>
        <KV k="Response time">{formatMs(e.duration_ms)}</KV>
        <KV k="Redirect">{e.redirect_url || '—'}</KV>
        <KV k="Auth status">{e.auth_status}</KV>
        <KV k="Observations">{e.observation_count}</KV>
        <KV k="First discovered">{formatTime(e.discovered_at)}</KV>
        <KV k="Last observed">{formatTime(e.last_observed_at)}</KV>
        {e.error && <KV k="Error"><span className="text-bad">{e.error}</span></KV>}
      </dl>
      <div className="flex flex-col gap-3">
        <div className="rounded-md border border-line bg-panel-2 p-3">
          <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-muted">Classification</h4>
          <div className="flex items-center gap-3 text-[12px]">
            <span>Detected: <TypeBadge type={e.detected_type} /></span>
            <span className="text-muted">confidence {(e.confidence * 100).toFixed(0)}%</span>
          </div>
          <div className="mt-1 h-1 overflow-hidden rounded bg-elevated"><div className="h-full bg-accent" style={{ width: `${e.confidence * 100}%` }} /></div>
          <div className="mt-3 flex items-center gap-2">
            <span className="text-[12px] text-muted">Override</span>
            <Select className="h-7 w-40" value={e.type_overridden ? e.type : ''} disabled={override.isPending}
              onChange={(ev) => override.mutate(ev.target.value)} aria-label="Override classification">
              <option value="">(automatic)</option>
              {ENDPOINT_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
            </Select>
            {override.error && <span className="text-[11px] text-bad">{override.error.message}</span>}
          </div>
        </div>
        {d.forms.length > 0 && (
          <div className="rounded-md border border-line bg-panel-2 p-3">
            <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-muted">Forms ({d.forms.length}) — recorded, never submitted</h4>
            {d.forms.map((f) => (
              <div key={f.id} className="mb-2 text-[12px]">
                <p className="font-mono text-[11px] text-muted">{f.method} {f.action_url} · {f.content_type}</p>
                <p className="font-mono text-[11px] text-faint">on page {f.page_url}</p>
                <div className="mt-1 flex flex-wrap gap-1">
                  {f.fields.map((fl) => (
                    <Badge key={fl.name + fl.type} tone={fl.required ? 'warn' : 'neutral'} title={fl.options?.length ? `options: ${fl.options.join(', ')}` : undefined}>
                      {fl.name}<span className="opacity-60">:{fl.type}</span>{fl.required && '*'}
                    </Badge>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

function RequestView({ d, actions }: { d: EndpointDetail; actions: MenuAction[] }) {
  const o = d.latest_observation
  if (!o) {
    return (
      <EmptyState title="No request sent">
        {d.endpoint.method_inferred || d.endpoint.method !== 'GET'
          ? 'This endpoint uses a state-changing or inferred method, so the spider recorded it without sending it.'
          : 'This endpoint was discovered but not fetched (scope, robots.txt, limits or templated URL).'}
      </EmptyState>
    )
  }
  const u = new URL(o.url)
  const raw = [`${o.method} ${u.pathname}${u.search} HTTP/1.1`, `Host: ${u.host}`, ...Object.entries(o.request_headers).map(([k, v]) => `${k}: ${v}`)].join('\n')
  return <div className="h-full min-h-60"><CodeView value={raw} language="plaintext" actions={actions} /></div>
}

function ResponseView({ obs, actions }: { obs: Observation | null; actions: MenuAction[] }) {
  if (!obs) return <EmptyState title="No response recorded" />
  const head = [`HTTP ${obs.status ?? '—'}  ·  ${formatBytes(obs.response_size)}  ·  ${formatMs(obs.duration_ms)}`]
  return (
    <>
      <div className="flex items-center gap-2 border-b border-line px-3 py-1.5 text-[11.5px] text-muted">
        <StatusBadge status={obs.status} error={obs.error} />
        <span className="font-mono">{head}</span>
        {obs.body_truncated && <Badge tone="warn">body truncated (retention limit)</Badge>}
        {obs.error && <span className="text-bad">{obs.error}</span>}
      </div>
      <div className="min-h-60 flex-1">
        {obs.response_body ? (
          <CodeView value={obs.response_body} language={languageFor(obs.content_type)} actions={actions} />
        ) : (
          <EmptyState title="No body stored">Bodies are stored only for text content types and up to the retention limit.</EmptyState>
        )}
      </div>
    </>
  )
}

function HeaderTable({ title, headers }: { title: string; headers: Record<string, string> }) {
  const entries = Object.entries(headers ?? {}).sort(([a], [b]) => a.localeCompare(b))
  return (
    <div>
      <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-muted">{title}</h4>
      {entries.length === 0 ? <p className="text-[12px] text-faint">None</p> : (
        <table className="w-full text-[11.5px]">
          <tbody>
            {entries.map(([k, v]) => (
              <tr key={k} className="border-b border-line/60 align-top">
                <td className="w-56 py-1 pr-3 font-mono text-accent/90">{k}</td>
                <td className="break-all py-1 font-mono text-fg">{v}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}

function HeadersView({ obs }: { obs: Observation | null }) {
  if (!obs) return <EmptyState title="No observation yet" />
  return (
    <div className="grid gap-4 p-3 xl:grid-cols-2">
      <HeaderTable title="Request headers" headers={obs.request_headers} />
      <HeaderTable title="Response headers" headers={obs.response_headers} />
    </div>
  )
}

function ParamsView({ d }: { d: EndpointDetail }) {
  if (!d.parameters.length) return <EmptyState title="No parameters known" />
  return (
    <table className="m-3 w-[calc(100%-24px)] text-[12px]">
      <thead><tr className="text-left text-[10.5px] uppercase tracking-wider text-faint"><th className="py-1">Name</th><th>Location</th><th>Type</th><th>Required</th></tr></thead>
      <tbody>
        {d.parameters.map((p) => (
          <tr key={p.id} className="border-t border-line/60">
            <td className="py-1 font-mono">{p.parameter_name}</td>
            <td><Badge>{p.parameter_location}</Badge></td>
            <td className="font-mono text-muted">{p.parameter_type || '—'}</td>
            <td>{p.required ? <Badge tone="warn">required</Badge> : <span className="text-faint">no</span>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function SourcesView({ d }: { d: EndpointDetail }) {
  if (!d.sources.length) return <EmptyState title="No sources recorded" />
  return (
    <table className="m-3 w-[calc(100%-24px)] text-[12px]">
      <thead><tr className="text-left text-[10.5px] uppercase tracking-wider text-faint"><th className="w-40 py-1">Source</th><th>Found on</th><th className="w-40">When</th></tr></thead>
      <tbody>
        {d.sources.map((s) => (
          <tr key={s.id} className="border-t border-line/60">
            <td className="py-1"><Badge tone="accent">{s.source_type}</Badge></td>
            <td className="truncate font-mono text-[11px] text-muted" title={s.source_url}>{s.source_url || '—'}{s.detail && <span className="ml-2 text-faint">({s.detail})</span>}</td>
            <td className="text-[11px] text-faint">{formatTime(s.discovered_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function HistoryView({ id, endpoint }: { id: string; endpoint: EndpointDetail['endpoint'] }) {
  const obs = useObservations(id)
  const sendActions = useSendActions()
  const menu = useContextMenu()
  if (obs.isLoading) return <div className="p-4"><Spinner /></div>
  if (obs.error) return <ErrorState error={obs.error} />
  if (!obs.data?.length) return <EmptyState title="Never observed">The endpoint has been discovered but no HTTP exchange was recorded.</EmptyState>
  return (
    <>
    <table className="m-3 w-[calc(100%-24px)] text-[12px]">
      <thead><tr className="text-left text-[10.5px] uppercase tracking-wider text-faint"><th className="py-1">Observed</th><th>Status</th><th>Content type</th><th className="text-right">Req</th><th className="text-right">Resp</th><th className="text-right">Time</th><th>Context</th><th>Redirect / error</th></tr></thead>
      <tbody>
        {obs.data.map((o) => (
          <tr key={o.id} className="border-t border-line/60 hover:bg-panel-2"
            onContextMenu={(ev) => menu.open(ev, sendActions({
              repeater: endpoint.scheme === 'http' || endpoint.scheme === 'https' ? { from_endpoint: endpoint.id } : undefined,
              intruder: endpoint.scheme === 'http' || endpoint.scheme === 'https' ? { from_endpoint: endpoint.id } : undefined,
              compare: { tabId: '', runId: '', item: { label: `Endpoint · ${o.method} ${o.url} @ ${formatTime(o.observed_at)}`, run: observationToRun(o, endpoint.id) } },
            }))}>
            <td className="py-1 text-[11px] text-muted">{formatTime(o.observed_at)}</td>
            <td><StatusBadge status={o.status} error={o.error} /></td>
            <td className="font-mono text-[11px] text-muted">{o.content_type.split(';')[0] || '—'}</td>
            <td className="tabular text-right font-mono text-[11px]">{formatBytes(o.request_size)}</td>
            <td className="tabular text-right font-mono text-[11px]">{formatBytes(o.response_size)}</td>
            <td className="tabular text-right font-mono text-[11px]">{formatMs(o.duration_ms)}</td>
            <td className="text-[11px] text-muted">{o.auth_context}</td>
            <td className="truncate font-mono text-[11px]">{o.error ? <span className="text-bad">{o.error}</span> : o.redirect_url || '—'}</td>
          </tr>
        ))}
      </tbody>
    </table>
    {menu.element}
    </>
  )
}
