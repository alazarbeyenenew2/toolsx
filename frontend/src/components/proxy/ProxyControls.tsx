import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Copy, Globe, Play, Square } from 'lucide-react'
import { useState } from 'react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { useProjects, useProxyStatus } from '@/lib/queries'
import { Badge, Button, Card, CardHeader, ErrorState, Field, Select, Skeleton, Switch } from '@/components/ui'
import { formatNumber } from '@/lib/utils'
import type { ProxySettings } from '@/lib/types'

/** Start/stop the listener and edit its settings. */
export function ProxyControls() {
  const qc = useQueryClient()
  const projectId = useAppStore((s) => s.projectId)
  const projects = useProjects()
  const status = useProxyStatus()
  const [copied, setCopied] = useState(false)
  const done = () => qc.invalidateQueries({ queryKey: ['proxy-status'] })
  const start = useMutation({ mutationFn: (s: Partial<ProxySettings>) => api.startProxy(s), onSuccess: done })
  const stop = useMutation({ mutationFn: api.stopProxy, onSuccess: done })
  const update = useMutation({ mutationFn: (s: ProxySettings) => api.updateProxySettings(s), onSuccess: done })

  if (status.error) return <Card><ErrorState error={status.error} retry={() => status.refetch()} /></Card>
  if (!status.data) return <Card className="p-3"><Skeleton className="h-40" /></Card>

  const st = status.data.status
  const s = st.settings
  const running = st.running
  const boundProject = projects.data?.find((p) => p.id === s.project_id)
  const otherProject = running && s.project_id !== projectId
  const caReady = st.ca.exists
  const err = start.error ?? stop.error ?? update.error
  const set = (patch: Partial<ProxySettings>) => {
    const next = { ...s, ...patch }
    if (running) update.mutate(next)
    else qc.setQueryData(['proxy-status'], { ...status.data, status: { ...st, settings: next } })
  }

  return (
    <Card>
      <CardHeader title="Proxy listener" icon={<Globe />}
        actions={running ? <Badge tone="ok"><span className="pulse-dot inline-block size-1.5 rounded-full bg-ok" /> running</Badge> : <Badge>stopped</Badge>} />
      <div className="flex flex-col gap-3 p-3 text-[12px]">
        <div className="flex flex-wrap items-center gap-3">
          <div>
            <p className="text-[11px] uppercase tracking-wider text-faint">Browser proxy (HTTP and HTTPS)</p>
            <p className="font-mono text-[15px] text-fg">{status.data.browser_proxy}</p>
          </div>
          <Button size="xs" variant="ghost" onClick={() => { navigator.clipboard?.writeText(status.data.browser_proxy); setCopied(true); setTimeout(() => setCopied(false), 1200) }}>
            <Copy /> {copied ? 'Copied' : 'Copy'}
          </Button>
          <div className="ml-auto flex gap-2">
            {running ? (
              <Button variant="danger" loading={stop.isPending} onClick={() => stop.mutate()}><Square /> Stop proxy</Button>
            ) : (
              <Button disabled={!projectId} loading={start.isPending} onClick={() => start.mutate({ ...s, project_id: projectId })}><Play /> Start proxy</Button>
            )}
          </div>
        </div>
        {running && (
          <p className="text-muted">
            Recording into <b className="text-fg">{boundProject?.name ?? 'project'}</b> · {formatNumber(st.requests)} requests · {formatNumber(st.errors)} errors
            {otherProject && <span className="ml-1 text-warn">(not the project selected in the sidebar: stop and start again to switch)</span>}
          </p>
        )}
        {err && <p className="text-bad">{err.message}</p>}

        <div className="grid grid-cols-1 gap-x-6 gap-y-1 md:grid-cols-2">
          <Switch checked={s.inspect_https && caReady} disabled={!caReady} onChange={(v) => set({ inspect_https: v })}
            label="Inspect HTTPS" hint={caReady ? 'Decrypts HTTPS with the ToolsX CA (install it in the browser first)' : 'Generate the CA below to enable; HTTPS is tunnelled blindly until then'} />
          <Switch checked={s.verify_upstream_tls} onChange={(v) => set({ verify_upstream_tls: v })}
            label="Verify upstream TLS" hint="Off by default so self-signed lab targets work" />
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <Field label="Add to Endpoint Explorer" hint="New URLs become endpoints automatically (source: proxy)">
            <Select value={s.inventory_scope} onChange={(e) => set({ inventory_scope: e.target.value as ProxySettings['inventory_scope'] })}>
              <option value="in_scope">In-scope hosts only</option>
              <option value="all">All traffic</option>
            </Select>
          </Field>
          <Field label="HTTP history keeps">
            <Select value={s.history_scope} onChange={(e) => set({ history_scope: e.target.value as ProxySettings['history_scope'] })}>
              <option value="all">All traffic</option>
              <option value="in_scope">In-scope hosts only</option>
            </Select>
          </Field>
        </div>
        <div>
          <p className="mb-1 text-[11px] uppercase tracking-wider text-faint">In scope</p>
          {running ? (
            st.scope_hosts?.length ? (
              <div className="flex flex-wrap gap-1">{st.scope_hosts.map((h) => <Badge key={h} className="font-mono">{h}</Badge>)}</div>
            ) : <p className="text-warn">Nothing is in scope yet. Add scope hosts to the project or scan a target; until then only history is recorded.</p>
          ) : <p className="text-faint">Project scope entries plus every target scanned in the project (evaluated when the proxy starts).</p>}
        </div>
        <details className="rounded-md border border-line bg-panel-2 px-3 py-2 text-muted">
          <summary className="cursor-pointer text-fg">Browser setup</summary>
          <ol className="mt-2 list-decimal space-y-1 pl-5">
            <li>Use a dedicated browser profile for testing.</li>
            <li>Firefox: Settings → Network Settings → Manual proxy: HTTP proxy <code className="font-mono">{status.data.browser_proxy.split(':')[0]}</code>, port <code className="font-mono">{status.data.browser_proxy.split(':')[1]}</code>, tick "Also use this proxy for HTTPS".</li>
            <li>Chrome: start a separate profile with <code className="font-mono">--proxy-server=http://{status.data.browser_proxy} --user-data-dir=/tmp/toolsx-chrome</code>.</li>
            <li>For HTTPS inspection, install the CA certificate below and trust it for websites.</li>
          </ol>
        </details>
      </div>
    </Card>
  )
}
