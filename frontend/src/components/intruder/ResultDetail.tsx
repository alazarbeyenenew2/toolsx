import { useQuery } from '@tanstack/react-query'
import { X } from 'lucide-react'
import { api } from '@/lib/api'
import { Badge, Button, EmptyState, Spinner, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui'
import { StatusBadge } from '@/components/badges'
import { CodeView } from '@/components/endpoints/CodeView'
import { ContextMenuArea } from '@/components/ui/ContextMenu'
import { SplitPane } from '@/components/layout/Resizable'
import { useSendActions } from '@/lib/sendTo'
import { requestToRun } from '@/lib/compare'
import { cn, formatBytes, formatMs, languageFor } from '@/lib/utils'
import type { IntruderResult } from '@/lib/intruderTypes'

/** Request/response of one Intruder result, with send-to actions. */
export function ResultDetail({ attackId, idx, label, onClose }: { attackId: string; idx: number; label: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ['intruder-result', attackId, idx], queryFn: () => api.intruderResult(attackId, idx), staleTime: Infinity })
  const sendActions = useSendActions()

  if (q.isLoading) return <div className="flex h-full items-center justify-center"><Spinner /></div>
  if (q.error) return <p className="p-3 text-[12px] text-bad">{(q.error as Error).message}</p>
  const r = q.data as IntruderResult

  const ct = Object.entries(r.response_headers ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1]?.[0] ?? ''
  const headerText = Object.entries(r.response_headers ?? {}).sort(([a], [b]) => a.localeCompare(b)).flatMap(([k, vs]) => vs.map((v) => `${k}: ${v}`)).join('\n')
  const respHead = r.status ? `HTTP ${r.status}` : r.error ? `No response: ${r.error}` : ''
  const bodyText = r.response_body ? (r.response_body.encoding === 'text' ? r.response_body.data : `[binary body, base64]\n${r.response_body.data}`) : ''

  const actions = sendActions({
    repeater: { raw: r.raw_request, name: `${label} #${idx}` },
    intruder: { raw: r.raw_request, name: `Intruder: ${label} #${idx}` },
    compare: { tabId: '', runId: '', item: { label: `${label} #${idx}`, run: { ...requestToRun(r.raw_request), status: r.status, response_headers: r.response_headers, response_body: r.response_body, response_size: r.length, final_url: r.final_url, error: r.error } } },
  })

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex h-9 shrink-0 items-center gap-2 border-b border-line px-3">
        <span className="font-mono text-[11.5px] text-muted">#{idx === 0 ? 'baseline' : idx}</span>
        {r.payloads.map((p, i) => <Badge key={i} tone="accent" title={p}>{p || '(empty)'}</Badge>)}
        <StatusBadge status={r.status} error={r.error} />
        <span className="font-mono text-[11px] text-muted">{formatBytes(r.length)} · {formatMs(r.duration_ms)}{r.anomaly > 0 ? ` · anomaly ${r.anomaly}` : ''}</span>
        <Button variant="ghost" size="icon" className="ml-auto" onClick={onClose} aria-label="Close"><X /></Button>
      </div>
      <SplitPane id="intruder.detail" direction="vertical" initial={45} min={15} max={85} className="flex-1">
        <section className="flex min-h-0 flex-1 flex-col">
          <div className="border-b border-line bg-panel-2 px-3 py-1 text-[10.5px] uppercase tracking-wider text-faint">Request</div>
          <div className="min-h-0 flex-1"><CodeView value={r.raw_request} language="plaintext" actions={actions} /></div>
        </section>
        <section className="flex min-h-0 flex-1 flex-col">
          {!r.response_body && !r.status ? (
            <EmptyState title={r.error ? 'No response' : 'Response body not stored'}>
              {r.error || 'Bodies are kept per the attack’s storage setting. Change it to “All responses” and re-run to keep every body.'}
            </EmptyState>
          ) : (
            <Tabs defaultValue="response" className="flex min-h-0 flex-1 flex-col">
              <TabsList>
                <TabsTrigger value="response">Response</TabsTrigger>
                <TabsTrigger value="headers">Headers</TabsTrigger>
              </TabsList>
              <TabsContent value="response" className={cn('flex flex-col')}>
                <div className="grid min-h-0 flex-1 grid-rows-[auto_1fr]">
                  <ContextMenuArea items={actions}>
                    <pre className="max-h-28 overflow-auto border-b border-line px-3 py-1.5 font-mono text-[11px] text-muted">{respHead}</pre>
                  </ContextMenuArea>
                  <div className="min-h-0">{bodyText ? <CodeView value={bodyText} language={languageFor(ct)} actions={actions} /> : <EmptyState title="Empty or unstored body" />}</div>
                </div>
              </TabsContent>
              <TabsContent value="headers">
                <ContextMenuArea items={actions}><pre className="p-3 font-mono text-[11px] text-fg">{headerText || '—'}</pre></ContextMenuArea>
              </TabsContent>
            </Tabs>
          )}
        </section>
      </SplitPane>
    </div>
  )
}
