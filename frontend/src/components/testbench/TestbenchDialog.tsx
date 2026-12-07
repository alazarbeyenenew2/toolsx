import { useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { Button, Dialog, Input, Select } from '@/components/ui'
import { cn } from '@/lib/utils'
import { VULN_TAGS, type Severity, type TestStatus } from '@/lib/types'

/** Mounted once (in AppShell). Opens when a "Send to Testbench" action sets a
 *  draft, letting the user tag suspected vulnerabilities before saving. */
export function TestbenchDialog() {
  const draft = useAppStore((s) => s.testDraft)
  const close = useAppStore((s) => s.closeTestDraft)
  const projectId = useAppStore((s) => s.projectId)
  const notify = useAppStore((s) => s.notify)
  const qc = useQueryClient()

  const [vulns, setVulns] = useState<string[]>([])
  const [custom, setCustom] = useState('')
  const [severity, setSeverity] = useState<Severity>('medium')
  const [status, setStatus] = useState<TestStatus>('open')
  const [note, setNote] = useState('')
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState('')

  // Reset the form each time a new draft opens.
  useEffect(() => {
    if (draft) { setVulns([]); setCustom(''); setSeverity('medium'); setStatus('open'); setNote(''); setErr('') }
  }, [draft])

  if (!draft) return null

  const toggle = (t: string) => setVulns((v) => (v.includes(t) ? v.filter((x) => x !== t) : [...v, t]))
  const addCustom = () => {
    const t = custom.trim()
    if (t && !vulns.some((v) => v.toLowerCase() === t.toLowerCase())) setVulns((v) => [...v, t])
    setCustom('')
  }
  const extra = vulns.filter((v) => !VULN_TAGS.includes(v))

  const save = async () => {
    setSaving(true); setErr('')
    try {
      await api.createTestItem(projectId, { ...draft.base, vulns, severity, status, note })
      await qc.invalidateQueries({ queryKey: ['testbench', projectId] })
      notify({ text: 'Added to Testbench', tone: 'ok', action: { label: 'Open Testbench', to: '/testbench' } })
      close()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open onOpenChange={(o) => { if (!o) close() }} title="Send to Testbench"
      description="Tag the suspected vulnerability classes to triage this request. You can pick several or add your own.">
      <div className="flex flex-col gap-3">
        <div className="truncate rounded border border-line bg-panel-2 px-2 py-1 font-mono text-[11px] text-muted" title={draft.label}>{draft.label}</div>

        <div>
          <span className="mb-1 block text-[10.5px] font-semibold uppercase tracking-wider text-faint">Suspected vulnerabilities</span>
          <div className="flex flex-wrap gap-1">
            {VULN_TAGS.map((t) => (
              <button key={t} type="button" aria-pressed={vulns.includes(t)} onClick={() => toggle(t)}
                className={cn('h-6 rounded border px-1.5 text-[11px] transition-colors',
                  vulns.includes(t) ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line-strong text-muted hover:text-fg')}>
                {t}
              </button>
            ))}
            {extra.map((t) => (
              <button key={t} type="button" aria-pressed onClick={() => toggle(t)}
                className="h-6 rounded border border-accent/50 bg-accent/15 px-1.5 text-[11px] text-accent">{t} ✕</button>
            ))}
          </div>
          <div className="mt-2 flex gap-1">
            <Input className="h-7 font-mono text-[11.5px]" placeholder="custom tag…" value={custom}
              onChange={(e) => setCustom(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); addCustom() } }} aria-label="Custom vulnerability tag" />
            <Button size="sm" variant="secondary" onClick={addCustom} disabled={!custom.trim()}><Plus /> Add</Button>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <label className="flex flex-col gap-1">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Severity</span>
            <Select className="h-7" value={severity} onChange={(e) => setSeverity(e.target.value as Severity)} aria-label="Severity">
              {(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Status</span>
            <Select className="h-7" value={status} onChange={(e) => setStatus(e.target.value as TestStatus)} aria-label="Status">
              {(['open', 'testing', 'confirmed', 'dismissed'] as TestStatus[]).map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
          </label>
        </div>

        <label className="flex flex-col gap-1">
          <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Note</span>
          <textarea className="min-h-16 rounded border border-line-strong bg-panel px-2 py-1 font-mono text-[11.5px] focus:border-accent focus:outline-none"
            placeholder="Why you suspect it, payloads to try…" value={note} onChange={(e) => setNote(e.target.value)} />
        </label>

        {err && <p className="text-[12px] text-bad">{err}</p>}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={close}>Cancel</Button>
          <Button loading={saving} onClick={save}>Add to Testbench</Button>
        </div>
      </div>
    </Dialog>
  )
}
