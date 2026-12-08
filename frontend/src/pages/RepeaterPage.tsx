import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from 'react-router-dom'
import { ChevronLeft, ChevronRight, Diff, ExternalLink, FileText, Plus, Repeat, Send, X } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { useAddToReport, useRepeaterTabs } from '@/lib/queries'
import { Badge, Button, EmptyState, ErrorState, Skeleton, Spinner, Switch, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui'
import { StatusBadge } from '@/components/badges'
import { CodeView } from '@/components/endpoints/CodeView'
import { ResponsePreview, isPreviewable } from '@/components/endpoints/ResponsePreview'
import { cn, formatBytes, formatMs, formatTime, languageFor } from '@/lib/utils'
import type { RepeaterRun, RepeaterTab } from '@/lib/types'
import { NoProject, PageHeader } from './common'
import { SplitPane, useMediaQuery } from '@/components/layout/Resizable'
import { ContextMenuArea } from '@/components/ui/ContextMenu'
import { useSendActions } from '@/lib/sendTo'
import { requestToRun } from '@/lib/compare'

export function RepeaterPage() {
  const projectId = useAppStore((s) => s.projectId)
  const active = useAppStore((s) => s.repeaterActive[projectId] ?? '')
  const setActive = useAppStore((s) => s.setRepeaterActive)
  const tabs = useRepeaterTabs(projectId)
  const qc = useQueryClient()

  const create = useMutation({
    mutationFn: () => api.createRepeater(projectId, {}),
    onSuccess: (t) => {
      qc.setQueryData<RepeaterTab[]>(['repeater', projectId], (old) => [...(old ?? []), t])
      setActive(projectId, t.id)
      qc.invalidateQueries({ queryKey: ['repeater', projectId] })
    },
  })
  const close = useMutation({
    mutationFn: (id: string) => api.deleteRepeater(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['repeater', projectId] }),
  })

  // Keep the active tab valid.
  // Keep the active tab valid, but never while the list is refetching: a
  // tab that was just created may not be in the cached list yet.
  useEffect(() => {
    if (!tabs.data || tabs.isFetching) return
    if (!tabs.data.some((t) => t.id === active)) setActive(projectId, tabs.data[0]?.id ?? '')
  }, [tabs.data, tabs.isFetching, active, projectId, setActive])

  if (!projectId) return <NoProject />
  const current = tabs.data?.find((t) => t.id === active)

  return (
    <>
      <PageHeader title="Repeater" subtitle="Edit and resend requests. Send items here from HTTP History, the Endpoint Explorer or the intercept queue." />
      <div className="flex h-9 shrink-0 items-end gap-0.5 overflow-x-auto border-b border-line bg-panel px-2">
        {tabs.isLoading && <Skeleton className="mb-1 h-6 w-40" />}
        {tabs.data?.map((t) => (
          <TabButton key={t.id} tab={t} active={t.id === active} onSelect={() => setActive(projectId, t.id)}
            onClose={() => close.mutate(t.id)} projectId={projectId} />
        ))}
        <Button size="icon" variant="ghost" className="mb-1" title="New tab" aria-label="New Repeater tab" loading={create.isPending} onClick={() => create.mutate()}>
          <Plus />
        </Button>
      </div>
      {tabs.error ? <ErrorState error={tabs.error} retry={() => tabs.refetch()} />
        : !tabs.isLoading && !tabs.data?.length ? (
          <EmptyState icon={<Repeat />} title="No Repeater tabs"
            action={<Button onClick={() => create.mutate()}><Plus /> New request</Button>}>
            Use <b>Send to Repeater</b> on an HTTP History entry, an endpoint in the Endpoint Explorer or a held request, or start from a blank request.
          </EmptyState>
        ) : current ? <RepeaterTabView key={current.id} tab={current} projectId={projectId} /> : null}
    </>
  )
}

function TabButton({ tab, active, onSelect, onClose, projectId }: { tab: RepeaterTab; active: boolean; onSelect: () => void; onClose: () => void; projectId: string }) {
  const qc = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [name, setName] = useState(tab.name)
  const rename = useMutation({
    mutationFn: (n: string) => api.updateRepeater(tab.id, { name: n }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['repeater', projectId] }),
  })
  const commit = () => {
    setEditing(false)
    if (name.trim() && name.trim() !== tab.name) rename.mutate(name.trim())
    else setName(tab.name)
  }
  return (
    <div className={cn('group -mb-px flex h-8 max-w-56 shrink-0 items-center gap-1 rounded-t-md border border-b-0 px-2 text-[12px]',
      active ? 'border-line-strong bg-bg text-fg' : 'border-transparent text-muted hover:text-fg')}>
      {editing ? (
        <input autoFocus value={name} onChange={(e) => setName(e.target.value)} onBlur={commit}
          onKeyDown={(e) => { if (e.key === 'Enter') commit(); if (e.key === 'Escape') { setName(tab.name); setEditing(false) } }}
          className="w-36 rounded border border-line-strong bg-panel-2 px-1 text-[12px] focus:outline-none" aria-label="Tab name" />
      ) : (
        <button className="truncate font-mono text-[11.5px]" onClick={onSelect} onDoubleClick={() => setEditing(true)} title={`${tab.name} (double-click to rename)`}>
          {tab.name}
        </button>
      )}
      {tab.run_count > 0 && <span className="text-[10px] text-faint">{tab.run_count}</span>}
      <button onClick={onClose} className="rounded p-0.5 text-faint opacity-60 hover:bg-elevated hover:text-fg group-hover:opacity-100" aria-label={`Close ${tab.name}`}>
        <X className="size-3" />
      </button>
    </div>
  )
}

function RepeaterTabView({ tab, projectId }: { tab: RepeaterTab; projectId: string }) {
  const qc = useQueryClient()
  const [raw, setRawState] = useState(tab.raw_request)
  const [follow, setFollow] = useState(tab.follow_redirects)
  // rawRef always holds the latest editor text, synchronously: Send and the
  // unmount flush must not depend on React having re-rendered yet.
  const rawRef = useRef(tab.raw_request)
  const saved = useRef(tab.raw_request)
  const setRaw = useCallback((v: string) => { rawRef.current = v; setRawState(v) }, [])
  const runs = useQuery({ queryKey: ['repeater-runs', tab.id], queryFn: () => api.repeaterRuns(tab.id) })
  const [runIndex, setRunIndex] = useState(0) // 0 = newest
  const setComparer = useAppStore((s) => s.setComparer)
  const toReport = useAddToReport()
  const navigate = useNavigate()
  const runList = useMemo(() => runs.data ?? [], [runs.data])
  const selectedRun = runList[runIndex]
  const runDetail = useQuery({
    queryKey: ['repeater-run', selectedRun?.id],
    queryFn: () => api.repeaterRun(selectedRun!.id),
    enabled: !!selectedRun,
    staleTime: Infinity,
  })

  const persist = useCallback((text: string) => {
    if (text === saved.current) return
    saved.current = text
    // Keep the cached tab list in sync so remounting shows the edit.
    qc.setQueryData<RepeaterTab[]>(['repeater', projectId], (old) => old?.map((t) => (t.id === tab.id ? { ...t, raw_request: text } : t)))
    api.updateRepeater(tab.id, { raw_request: text }).catch(() => { saved.current = '' /* retry on next change */ })
  }, [qc, projectId, tab.id])

  // Autosave (debounced) and flush on unmount (tab switch / navigation).
  useEffect(() => {
    const t = setTimeout(() => persist(raw), 600)
    return () => clearTimeout(t)
  }, [raw, persist])
  useEffect(() => () => persist(rawRef.current), [persist])

  const send = useMutation({
    mutationFn: (v: { raw: string; follow: boolean }) => api.sendRepeater(tab.id, v.raw, v.follow),
    onSuccess: (run, v) => {
      saved.current = v.raw
      qc.setQueryData(['repeater-run', run.id], run)
      qc.setQueryData<RepeaterTab[]>(['repeater', projectId], (old) => old?.map((t) => (t.id === tab.id ? { ...t, raw_request: v.raw, run_count: t.run_count + 1 } : t)))
      qc.invalidateQueries({ queryKey: ['repeater-runs', tab.id] })
      qc.invalidateQueries({ queryKey: ['repeater', projectId] })
      setRunIndex(0)
    },
  })
  const followRef = useRef(follow)
  followRef.current = follow
  const sendRef = useRef(send)
  sendRef.current = send
  const doSend = useCallback(() => {
    if (!sendRef.current.isPending) sendRef.current.mutate({ raw: rawRef.current, follow: followRef.current })
  }, [])

  // Ctrl/Cmd+Enter sends (captured before Monaco handles it).
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault()
        e.stopPropagation()
        doSend()
      }
    }
    window.addEventListener('keydown', h, true)
    return () => window.removeEventListener('keydown', h, true)
  }, [doSend])

  const wide = useMediaQuery('(min-width: 1280px)')
  const sendActions = useSendActions()
  const requestActions = sendActions({
    repeater: () => ({ raw: rawRef.current, name: `${tab.name} (copy)`, follow_redirects: followRef.current }),
    compare: () => ({ tabId: '', runId: '', item: { label: `${tab.name} · editor request`, run: requestToRun(rawRef.current) } }),
    part: 'request',
  })
  const loadRunRequest = () => selectedRun && setRaw(selectedRun.raw_request)
  const viewingOld = runIndex > 0 && selectedRun && selectedRun.raw_request !== raw

  return (
    <SplitPane id="repeater.split" direction={wide ? 'horizontal' : 'vertical'} initial={50} min={15} max={85} className="flex-1">
      {/* Request */}
      <section className="flex min-h-0 flex-1 flex-col">
        <div className="flex h-10 shrink-0 items-center gap-2 border-b border-line bg-panel px-3">
          <Button size="sm" onClick={doSend} loading={send.isPending} title="Send (Ctrl+Enter)"><Send /> Send</Button>
          <Switch checked={follow} onChange={(v) => { setFollow(v); api.updateRepeater(tab.id, { follow_redirects: v }).catch(() => {}) }} label="Follow redirects" />
          <Badge className="ml-auto" title="Where this tab came from">{tab.origin}</Badge>
          <span className="hidden text-[10.5px] text-faint lg:inline">Ctrl+Enter to send</span>
        </div>
        {send.error && <p className="border-b border-line bg-bad/10 px-3 py-1 text-[12px] text-bad" role="alert">{send.error.message}</p>}
        {viewingOld && (
          <p className="flex items-center gap-2 border-b border-line bg-warn/10 px-3 py-1 text-[11.5px] text-warn">
            Viewing an earlier run whose request differs from the editor.
            <Button size="xs" variant="warn" onClick={loadRunRequest}>Load that request</Button>
          </p>
        )}
        <div className="min-h-80 flex-1">
          <CodeView value={raw} language="plaintext" onChange={setRaw} actions={requestActions} />
        </div>
      </section>

      {/* Response */}
      <section className="flex min-h-0 flex-1 flex-col">
        <div className="flex h-10 shrink-0 items-center gap-2 border-b border-line bg-panel px-3 text-[12px]">
          <Button size="icon" variant="ghost" aria-label="Older run" disabled={runIndex >= runList.length - 1} onClick={() => setRunIndex(runIndex + 1)}><ChevronLeft /></Button>
          <span className="w-16 text-center text-muted tabular">{runList.length ? `${runList.length - runIndex} / ${runList.length}` : '—'}</span>
          <Button size="icon" variant="ghost" aria-label="Newer run" disabled={runIndex <= 0} onClick={() => setRunIndex(runIndex - 1)}><ChevronRight /></Button>
          <Button size="xs" variant="ghost" disabled={!runList[runIndex + 1]} title="Diff this run against the previous one in Comparer"
            onClick={() => {
              setComparer(projectId, { a: { tabId: tab.id, runId: runList[runIndex + 1].id }, b: { tabId: tab.id, runId: runList[runIndex].id } })
              navigate('/comparer')
            }}>
            <Diff /> Compare
          </Button>
          <Button size="xs" variant="ghost" disabled={!selectedRun} loading={toReport.isPending} title="Create a finding with this request/response as evidence"
            onClick={() => selectedRun && toReport.mutate({ from_repeater_run: selectedRun.id })}>
            <FileText /> Add to report
          </Button>
          {selectedRun && (
            <>
              <StatusBadge status={selectedRun.status} error={selectedRun.error} />
              <span className="font-mono text-[11px] text-muted">{formatBytes(selectedRun.response_size)} · {formatMs(selectedRun.duration_ms)}</span>
              {selectedRun.redirects > 0 && <Badge tone="redirect" title={selectedRun.final_url}>{selectedRun.redirects} redirect{selectedRun.redirects > 1 ? 's' : ''}</Badge>}
              <span className="ml-auto text-[10.5px] text-faint">{formatTime(selectedRun.created_at)}</span>
              {selectedRun.endpoint_id && <Button asChild size="xs" variant="ghost" title="Recorded in the Endpoint Explorer"><Link to="/endpoints"><ExternalLink /></Link></Button>}
            </>
          )}
        </div>
        {runs.isLoading ? <div className="p-4"><Spinner /></div>
          : !selectedRun ? <EmptyState icon={<Send />} title="No response yet">Edit the request and press <b>Send</b>.</EmptyState>
          : runDetail.isLoading ? <div className="p-4"><Spinner /></div>
          : runDetail.data ? <ResponseView run={runDetail.data} tabName={tab.name} index={runList.length - runIndex} /> : null}
      </section>
    </SplitPane>
  )
}

function ResponseView({ run, tabName, index }: { run: RepeaterRun; tabName: string; index: number }) {
  const [pretty, setPretty] = useState(true)
  const [view, setView] = useState('body')
  const sendActions = useSendActions()
  const actions = sendActions({
    repeater: { raw: run.raw_request, name: `${tabName} #${index}` },
    intruder: { raw: run.raw_request, name: `Intruder: ${tabName} #${index}` },
    compare: { tabId: run.tab_id, runId: run.id },
  })
  const ct = Object.entries(run.response_headers ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1]?.[0] ?? ''
  const body = run.response_body
  const text = useMemo(() => {
    if (!body) return ''
    if (body.encoding !== 'text') return `[binary body, base64]\n${body.data}`
    if (pretty && ct.includes('json')) {
      try { return JSON.stringify(JSON.parse(body.data), null, 2) } catch { return body.data }
    }
    return body.data
  }, [body, pretty, ct])
  const headerLines = Object.entries(run.response_headers ?? {}).sort(([a], [b]) => a.localeCompare(b)).flatMap(([k, vs]) => vs.map((v) => [k, v] as const))
  const previewable = isPreviewable(ct) && body?.encoding === 'text' && !!body.data
  const rawText = run.status ? `HTTP ${run.status}\n${headerLines.map(([k, v]) => `${k}: ${v}`).join('\n')}\n\n${body?.encoding === 'text' ? body.data : ''}` : ''

  if (!run.status) {
    return <div className="m-3 rounded-md border border-bad/30 bg-bad/10 p-3 text-[12px] text-bad">No response: {run.error || 'unknown error'}</div>
  }
  return (
    <Tabs value={view === 'preview' && !previewable ? 'body' : view} onValueChange={setView} className="flex min-h-0 flex-1 flex-col">
      <TabsList>
        <TabsTrigger value="body">Body</TabsTrigger>
        <TabsTrigger value="headers">Headers ({headerLines.length})</TabsTrigger>
        <TabsTrigger value="raw">Raw</TabsTrigger>
        <TabsTrigger value="preview" disabled={!previewable} title={previewable ? 'Render the HTML response in a sandbox' : 'Only HTML, XML and SVG responses can be rendered'}>Preview</TabsTrigger>
        <div className="ml-auto flex items-center gap-2 pb-1">
          {body?.truncated && <Badge tone="warn">truncated</Badge>}
          {run.error && <Badge tone="bad" title={run.error}>{run.error}</Badge>}
          {ct.includes('json') && <Switch checked={pretty} onChange={setPretty} label="Pretty" />}
        </div>
      </TabsList>
      <TabsContent value="body" className="flex flex-col">
        <div className="min-h-80 flex-1">{body?.data ? <CodeView value={text} language={languageFor(ct)} actions={actions} /> : <EmptyState title="Empty body" />}</div>
      </TabsContent>
      <TabsContent value="headers">
        <ContextMenuArea items={actions}>
        <table className="m-3 w-[calc(100%-24px)] text-[11.5px]">
          <tbody>
            {headerLines.map(([k, v], i) => (
              <tr key={k + i} className="border-b border-line/60 align-top">
                <td className="w-56 py-1 pr-3 font-mono text-accent/90">{k}</td>
                <td className="break-all py-1 font-mono">{v}</td>
              </tr>
            ))}
          </tbody>
        </table>
        </ContextMenuArea>
      </TabsContent>
      <TabsContent value="raw" className="flex flex-col">
        <div className="min-h-80 flex-1"><CodeView value={rawText} language="plaintext" actions={actions} /></div>
      </TabsContent>
      <TabsContent value="preview" className="flex min-h-80 flex-1 flex-col">
        {previewable && <ResponsePreview body={body?.data} contentType={ct} url={run.final_url} />}
      </TabsContent>
    </Tabs>
  )
}
