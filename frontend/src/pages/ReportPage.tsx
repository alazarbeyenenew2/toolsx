import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Eye, FileText, Plus, Printer, Settings2 } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { useAddToReport, useFindings, useVulnTypes } from '@/lib/queries'
import { Button, Dialog, EmptyState, ErrorState, Field, Input, Select, Skeleton, Switch, Textarea } from '@/components/ui'
import { FindingEditor } from '@/components/report/FindingEditor'
import { SeverityPill } from '@/components/report/severity'
import { SEVERITIES } from '@/lib/severity'
import { cn } from '@/lib/utils'
import type { ReportSettings } from '@/lib/types'
import { NoProject, PageHeader } from './common'
import { SplitPane } from '@/components/layout/Resizable'

const SETTINGS = '__settings__'
const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

export function ReportPage() {
  const projectId = useAppStore((s) => s.projectId)
  const active = useAppStore((s) => s.reportActive[projectId] ?? '')
  const setActive = useAppStore((s) => s.setReportActive)
  const findings = useFindings(projectId)
  const settings = useQuery({ queryKey: ['report-settings', projectId], queryFn: () => api.reportSettings(projectId), enabled: !!projectId })
  const [newOpen, setNewOpen] = useState(false)
  const [genError, setGenError] = useState('')
  const [busy, setBusy] = useState('')
  const [preview, setPreview] = useState<{ url: string; print: boolean } | null>(null)

  useEffect(() => {
    if (!findings.data || findings.isFetching || active === SETTINGS) return
    if (!findings.data.some((f) => f.id === active)) setActive(projectId, findings.data[0]?.id ?? '')
  }, [findings.data, findings.isFetching, active, projectId, setActive])

  const sorted = useMemo(() => [...(findings.data ?? [])].sort((a, b) => rank[a.severity] - rank[b.severity] || a.seq - b.seq), [findings.data])
  const counts = useMemo(() => {
    const c: Record<string, number> = {}
    for (const f of findings.data ?? []) if (f.status !== 'false_positive') c[f.severity] = (c[f.severity] ?? 0) + 1
    return c
  }, [findings.data])

  if (!projectId) return <NoProject />
  const prefix = settings.data?.settings.id_prefix ?? 'F'
  const current = findings.data?.find((f) => f.id === active)

  const generate = async (format: 'html' | 'md' | 'json', mode: 'preview' | 'print' | 'download') => {
    setGenError('')
    setBusy(`${format}-${mode}`)
    try {
      const { blob, filename } = await api.reportBlob(projectId, format, mode === 'download')
      const url = URL.createObjectURL(blob)
      if (mode === 'download') {
        const a = document.createElement('a')
        a.href = url
        a.download = filename
        a.click()
        setTimeout(() => URL.revokeObjectURL(url), 60_000)
      } else {
        // Shown in-app (no popup needed); the viewer revokes the URL on close.
        setPreview({ url, print: mode === 'print' })
      }
    } catch (e) {
      setGenError((e as Error).message)
    } finally {
      setBusy('')
    }
  }

  return (
    <>
      <PageHeader title="Report" subtitle="Record findings as you test, then generate a professional report."
        actions={
          <>
            {genError && <span className="text-[11px] text-bad">{genError}</span>}
            <Button size="sm" variant="secondary" loading={busy === 'html-preview'} onClick={() => generate('html', 'preview')}><Eye /> Preview</Button>
            <Button size="sm" variant="secondary" loading={busy === 'html-print'} onClick={() => generate('html', 'print')} title="Opens the report and the print dialog: choose Save as PDF"><Printer /> PDF</Button>
            <Button size="sm" loading={busy === 'html-download'} onClick={() => generate('html', 'download')}><FileText /> Generate report</Button>
            <Select className="h-8 w-32" value="" aria-label="Export format" onChange={(e) => { if (e.target.value) generate(e.target.value as 'md' | 'json', 'download') }}>
              <option value="">Export…</option>
              <option value="md">Markdown</option>
              <option value="json">JSON</option>
            </Select>
          </>
        } />
      <SplitPane id="report.list" direction="horizontal" unit="px" initial={320} min={200} max={640} className="flex-1">
        <aside className="flex min-h-0 flex-1 flex-col bg-panel">
          <div className="flex items-center gap-2 border-b border-line p-2">
            <Button size="sm" className="flex-1" onClick={() => setNewOpen(true)}><Plus /> New finding</Button>
            <Button size="sm" variant={active === SETTINGS ? 'default' : 'secondary'} onClick={() => setActive(projectId, SETTINGS)} title="Report details"><Settings2 /> Details</Button>
          </div>
          <div className="flex flex-wrap gap-1 border-b border-line px-2 py-1.5">
            {SEVERITIES.map((s) => (
              <span key={s.value} className={cn('rounded border px-1.5 py-0.5 text-[10.5px] tabular', s.cls, !counts[s.value] && 'opacity-35')}>{s.label} {counts[s.value] ?? 0}</span>
            ))}
          </div>
          <ul className="min-h-0 flex-1 overflow-auto">
            {findings.isLoading && <li className="p-2"><Skeleton className="h-12" /></li>}
            {findings.error && <li><ErrorState error={findings.error} /></li>}
            {sorted.map((f) => (
              <li key={f.id}>
                <button onClick={() => setActive(projectId, f.id)}
                  className={cn('flex w-full flex-col gap-1 border-b border-line/60 px-3 py-2 text-left', f.id === active ? 'bg-accent/10' : 'hover:bg-panel-2', f.status === 'false_positive' && 'opacity-50')}>
                  <span className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-faint">{prefix}-{String(f.seq).padStart(3, '0')}</span>
                    <SeverityPill severity={f.severity} />
                    {f.cvss_score !== null && <span className="font-mono text-[10.5px] text-muted">{f.cvss_score.toFixed(1)}</span>}
                    <span className="ml-auto text-[10.5px] text-faint">{f.status.replace('_', ' ')}</span>
                  </span>
                  <span className="line-clamp-2 text-[12.5px]">{f.title}</span>
                </button>
              </li>
            ))}
          </ul>
        </aside>
        <main className="flex min-h-0 min-w-0 flex-1 flex-col">
          {active === SETTINGS ? (
            settings.data ? <SettingsEditor projectId={projectId} initial={settings.data.settings} defaultMethodology={settings.data.default_methodology} /> : <div className="p-4"><Skeleton className="h-40" /></div>
          ) : current ? (
            <FindingEditor key={current.id} finding={current} projectId={projectId} idPrefix={prefix} onDeleted={() => setActive(projectId, '')} />
          ) : !findings.isLoading ? (
            <EmptyState icon={<FileText />} title="No findings yet" action={<Button onClick={() => setNewOpen(true)}><Plus /> New finding</Button>}>
              Add findings as you test (or use <b>Add to report</b> in Repeater, HTTP History and the Endpoint Explorer), fill in the report details, then press <b>Generate report</b>.
            </EmptyState>
          ) : null}
        </main>
      </SplitPane>
      <NewFindingDialog open={newOpen} onOpenChange={setNewOpen} />
      {preview && (
        <ReportViewer url={preview.url} autoPrint={preview.print}
          onClose={() => { URL.revokeObjectURL(preview.url); setPreview(null) }}
          onDownload={() => generate('html', 'download')} />
      )}
    </>
  )
}

function NewFindingDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const types = useVulnTypes()
  const create = useAddToReport()
  const [type, setType] = useState('')
  const [title, setTitle] = useState('')
  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    create.mutate({ vuln_type: type, title: title.trim() || undefined, apply_template: !!type }, {
      onSuccess: () => { onOpenChange(false); setType(''); setTitle('') },
    })
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="New finding" description="Choosing a type pre-fills CWE, OWASP category, CVSS, description, impact, remediation and references. Edit everything afterwards.">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field label="Vulnerability type">
          <Select value={type} onChange={(e) => setType(e.target.value)} autoFocus aria-label="Vulnerability type">
            <option value="">Blank finding</option>
            {types.data?.map((t) => <option key={t.id} value={t.name}>{t.name}</option>)}
          </Select>
        </Field>
        <Field label="Title" hint="Optional; defaults to the type name">
          <Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. SQL injection in /search?q" />
        </Field>
        {create.error && <p className="text-[12px] text-bad">{create.error.message}</p>}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button type="submit" loading={create.isPending}><Plus /> Create</Button>
        </div>
      </form>
    </Dialog>
  )
}

function SettingsEditor({ projectId, initial, defaultMethodology }: { projectId: string; initial: ReportSettings; defaultMethodology: string }) {
  const qc = useQueryClient()
  const [s, setS] = useState<ReportSettings>(initial)
  const [saved, setSaved] = useState(false)
  const save = useMutation({
    mutationFn: () => api.saveReportSettings(projectId, s),
    onSuccess: (r) => { qc.setQueryData(['report-settings', projectId], r); setSaved(true); setTimeout(() => setSaved(false), 1500) },
  })
  const set = <K extends keyof ReportSettings>(k: K, v: ReportSettings[K]) => setS({ ...s, [k]: v })
  return (
    <form className="min-h-0 flex-1 overflow-auto" onSubmit={(e) => { e.preventDefault(); save.mutate() }}>
      <div className="mx-auto flex max-w-4xl flex-col gap-4 p-4">
        <h2 className="text-[15px] font-semibold">Report details</h2>
        <Field label="Report title"><Input value={s.title} onChange={(e) => set('title', e.target.value)} className="h-9 text-[14px]" /></Field>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <Field label="Client / prepared for"><Input value={s.client} onChange={(e) => set('client', e.target.value)} placeholder="Acme Corp" /></Field>
          <Field label="Prepared by"><Input value={s.prepared_by} onChange={(e) => set('prepared_by', e.target.value)} placeholder="Your name / team" /></Field>
          <Field label="Assessment start"><Input type="date" value={s.start_date} onChange={(e) => set('start_date', e.target.value)} /></Field>
          <Field label="Assessment end"><Input type="date" value={s.end_date} onChange={(e) => set('end_date', e.target.value)} /></Field>
          <Field label="Version"><Input value={s.version} onChange={(e) => set('version', e.target.value)} /></Field>
          <Field label="Classification">
            <Select value={s.classification} onChange={(e) => set('classification', e.target.value)}>
              {['Confidential', 'Strictly Confidential', 'Internal', 'Restricted', 'Public'].map((c) => <option key={c}>{c}</option>)}
            </Select>
          </Field>
          <Field label="Finding ID prefix" hint="IDs look like PREFIX-001"><Input value={s.id_prefix} onChange={(e) => set('id_prefix', e.target.value)} className="font-mono" maxLength={12} /></Field>
          <div className="flex items-end"><Switch checked={s.include_fixed} onChange={(v) => set('include_fixed', v)} label="Include fixed findings" hint="False positives are always excluded" /></div>
        </div>
        <Field label="Executive summary" hint="Added after an automatically generated summary of counts and overall risk">
          <Textarea rows={6} className="font-sans text-[12.5px]" value={s.executive_summary} onChange={(e) => set('executive_summary', e.target.value)} />
        </Field>
        <Field label="Scope notes" hint="Exclusions, test accounts, constraints. Scope hosts and targets are added automatically.">
          <Textarea rows={4} className="font-sans text-[12.5px]" value={s.scope_notes} onChange={(e) => set('scope_notes', e.target.value)} />
        </Field>
        <Field label="Methodology" hint="Leave empty to use the default text">
          <Textarea rows={8} className="font-sans text-[12.5px]" value={s.methodology} placeholder={defaultMethodology} onChange={(e) => set('methodology', e.target.value)} />
        </Field>
        <div className="flex items-center gap-3">
          <Button type="submit" loading={save.isPending}>Save details</Button>
          {saved && <span className="text-[12px] text-ok">Saved</span>}
          {save.error && <span className="text-[12px] text-bad">{save.error.message}</span>}
          {!s.methodology && <Button type="button" size="sm" variant="ghost" onClick={() => set('methodology', defaultMethodology)}>Insert default methodology to edit</Button>}
        </div>
      </div>
    </form>
  )
}


/**
 * Shows the generated HTML report in a sandboxed iframe: scripts can never
 * run inside it (the report has none, and its content is escaped anyway).
 */
function ReportViewer({ url, autoPrint, onClose, onDownload }: { url: string; autoPrint: boolean; onClose: () => void; onDownload: () => void }) {
  const ref = useRef<HTMLIFrameElement>(null)
  const print = () => ref.current?.contentWindow?.print()
  return (
    <Dialog open wide onOpenChange={(o) => !o && onClose()} title="Report preview" description="Use Print / Save as PDF and choose “Save as PDF” as the destination."
      actions={
        <>
          <Button size="sm" variant="secondary" onClick={onDownload}><FileText /> Download HTML</Button>
          <Button size="sm" onClick={print}><Printer /> Print / Save as PDF</Button>
        </>
      }>
      <iframe ref={ref} src={url} title="Generated report" sandbox="allow-same-origin allow-modals"
        className="min-h-0 w-full flex-1 rounded border border-line bg-white"
        onLoad={() => { if (autoPrint) setTimeout(print, 300) }} />
    </Dialog>
  )
}
