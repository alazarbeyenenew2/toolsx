import { useCallback, useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FileText, History, ImagePlus, Plus, Repeat, Trash2, Wand2 } from 'lucide-react'
import { api } from '@/lib/api'
import { useRepeaterTabs, useVulnTypes } from '@/lib/queries'
import { Badge, Button, Dialog, Field, Input, Select, Textarea } from '@/components/ui'
import { cn } from '@/lib/utils'
import type { Evidence, Finding, FindingCreate } from '@/lib/types'
import { SeverityPill } from './severity'
import { SEVERITIES, STATUSES, severityForScore } from '@/lib/severity'

/** Server limit for one screenshot data URL (6 MB of base64). */
const MAX_IMAGE_DATA_URL = 6 << 20
const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp']

function readAsDataURL(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader()
    r.onload = () => resolve(r.result as string)
    r.onerror = () => reject(r.error ?? new Error('Could not read the image'))
    r.readAsDataURL(file)
  })
}

/** Reads an image file as a data URL, downscaling/re-encoding it when it is too large to store. */
async function screenshotDataURL(file: File): Promise<string> {
  if (!IMAGE_TYPES.includes(file.type)) throw new Error(`${file.name || 'File'} is not a PNG, JPEG, GIF or WebP image`)
  const url = await readAsDataURL(file)
  if (url.length <= MAX_IMAGE_DATA_URL) return url
  const img = new Image()
  img.src = url
  await img.decode()
  for (const maxW of [2560, 1920, 1280]) {
    const scale = Math.min(1, maxW / img.naturalWidth)
    const canvas = document.createElement('canvas')
    canvas.width = Math.round(img.naturalWidth * scale)
    canvas.height = Math.round(img.naturalHeight * scale)
    canvas.getContext('2d')!.drawImage(img, 0, 0, canvas.width, canvas.height)
    for (const type of ['image/webp', 'image/jpeg']) {
      const out = canvas.toDataURL(type, 0.88)
      if (out.startsWith(`data:${type}`) && out.length <= MAX_IMAGE_DATA_URL) return out
    }
  }
  throw new Error(`${file.name || 'Image'} is too large even after downscaling`)
}

function newEvidenceId() {
  return crypto.randomUUID().replace(/-/g, '').slice(0, 10)
}

/** A screenshot reference on its own line in the PoC: ![caption](evidence:id). */
const POC_IMAGE = /^\s*!\[([^\]\n]*)\]\(evidence:([a-z0-9]{1,32})\)\s*$/gm

function pocImageIds(poc: string): string[] {
  return Array.from(poc.matchAll(POC_IMAGE), (m) => m[2])
}

function stripPocImage(poc: string, id: string) {
  return poc.split('\n').filter((l) => !Array.from(l.matchAll(POC_IMAGE)).some((m) => m[2] === id)).join('\n')
}

function imageTitle(file: File) {
  return file.name && !/^image\.\w+$/.test(file.name) ? file.name.replace(/\.\w+$/, '') : 'Screenshot'
}

const EDITABLE = ['title', 'vuln_type', 'severity', 'cvss_vector', 'cwe', 'owasp', 'status', 'affected', 'description',
  'impact', 'poc', 'remediation', 'references', 'evidence'] as const
type Editable = Pick<Finding, (typeof EDITABLE)[number]>

function editable(f: Finding): Editable {
  return Object.fromEntries(EDITABLE.map((k) => [k, f[k]])) as Editable
}

/** Editor for one finding. Changes autosave (debounced) and flush on unmount. */
export function FindingEditor({ finding, projectId, idPrefix, onDeleted }: { finding: Finding; projectId: string; idPrefix: string; onDeleted: () => void }) {
  const qc = useQueryClient()
  const types = useVulnTypes()
  const [draft, setDraftState] = useState<Editable>(() => editable(finding))
  const [score, setScore] = useState<number | null>(finding.cvss_score)
  const [saveError, setSaveError] = useState('')
  const [saving, setSaving] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [picker, setPicker] = useState<'repeater' | 'history' | null>(null)
  const [imageError, setImageError] = useState('')
  const [dragging, setDragging] = useState(false)
  const fileRef = useRef<HTMLInputElement>(null)
  const pocFileRef = useRef<HTMLInputElement>(null)
  const pocRef = useRef<HTMLTextAreaElement>(null)
  const [pocDragging, setPocDragging] = useState(false)
  const draftRef = useRef(draft)
  const savedRef = useRef(JSON.stringify(editable(finding)))

  const setDraft = useCallback((patch: Partial<Editable>) => {
    setDraftState((d) => {
      const next = { ...d, ...patch }
      draftRef.current = next
      return next
    })
  }, [])

  const applyServer = useCallback((f: Finding) => {
    setScore(f.cvss_score)
    qc.setQueryData<Finding[]>(['findings', projectId], (old) => old?.map((x) => (x.id === f.id ? f : x)))
  }, [qc, projectId])

  const persist = useCallback(async (d: Editable, extra: FindingCreate = {}) => {
    const body = JSON.stringify(d)
    if (body === savedRef.current && !extra.apply_template) return null
    setSaving(true)
    try {
      const f = await api.updateFinding(finding.id, { ...d, ...extra })
      savedRef.current = JSON.stringify(editable(f))
      setSaveError('')
      applyServer(f)
      return f
    } catch (e) {
      setSaveError((e as Error).message)
      return null
    } finally {
      setSaving(false)
    }
  }, [finding.id, applyServer])

  useEffect(() => {
    const t = setTimeout(() => { void persist(draft) }, 700)
    return () => clearTimeout(t)
  }, [draft, persist])
  useEffect(() => () => { void persist(draftRef.current) }, [persist])

  const applyTemplate = async () => {
    const f = await persist(draftRef.current, { apply_template: true })
    if (f) {
      const e = editable(f)
      draftRef.current = e
      setDraftState(e)
    }
  }

  const del = useMutation({
    mutationFn: () => api.deleteFinding(finding.id),
    onSuccess: () => {
      savedRef.current = JSON.stringify(draftRef.current) // nothing to flush
      qc.setQueryData<Finding[]>(['findings', projectId], (old) => old?.filter((x) => x.id !== finding.id))
      qc.invalidateQueries({ queryKey: ['findings', projectId] })
      onDeleted()
    },
  })

  const addEvidence = useMutation({
    mutationFn: (body: { from_repeater_run?: string; from_history?: string }) => api.addEvidence(finding.id, body),
    onSuccess: (f) => {
      const ev = f.evidence
      setDraft({ evidence: ev, affected: draftRef.current.affected || f.affected })
      savedRef.current = JSON.stringify({ ...draftRef.current, evidence: ev })
      applyServer(f)
      setPicker(null)
    },
  })

  const template = types.data?.find((t) => t.name === draft.vuln_type)
  const suggested = score !== null ? severityForScore(score) : null
  /** Reads image files into image evidence; with target 'poc' also inserts references at the PoC cursor. */
  const addImages = async (files: File[], target: 'evidence' | 'poc' = 'evidence') => {
    const images = files.filter((f) => f.type.startsWith('image/'))
    if (!images.length) return
    setImageError('')
    const added: Evidence[] = []
    for (const f of images) {
      try {
        added.push({ id: newEvidenceId(), kind: 'image', title: imageTitle(f), content: await screenshotDataURL(f) })
      } catch (e) {
        setImageError((e as Error).message)
      }
    }
    if (!added.length) return
    const d = draftRef.current
    const patch: Partial<Editable> = { evidence: [...d.evidence, ...added] }
    if (target === 'poc') {
      const ta = pocRef.current
      const at = ta && document.activeElement === ta ? ta.selectionEnd : d.poc.length
      const before = d.poc.slice(0, at)
      const after = d.poc.slice(at)
      // Put each reference on its own line, after the line the cursor is on.
      const lineEnd = after.indexOf('\n') === -1 ? after.length : after.indexOf('\n')
      const head = before + after.slice(0, lineEnd)
      const refs = added.map((e) => `![${e.title.replace(/[[\]\n]/g, ' ')}](evidence:${e.id})`).join('\n')
      const insert = (head && !head.endsWith('\n') ? '\n' : '') + refs
      patch.poc = head + insert + after.slice(lineEnd)
      const caret = head.length + insert.length
      requestAnimationFrame(() => { ta?.focus(); ta?.setSelectionRange(caret, caret) })
    }
    setDraft(patch)
  }
  const removeEvidence = (i: number) => {
    const e = draft.evidence[i]
    setDraft({
      evidence: draft.evidence.filter((_, j) => j !== i),
      ...(e.kind === 'image' && e.id ? { poc: stripPocImage(draft.poc, e.id) } : {}),
    })
  }
  const pocIds = pocImageIds(draft.poc)
  const pocImages = pocIds.map((id) => draft.evidence.find((e) => e.kind === 'image' && e.id === id)).filter((e): e is Evidence => !!e)
  const setEvidence = (i: number, patch: Partial<Evidence>) => setDraft({ evidence: draft.evidence.map((e, j) => (j === i ? { ...e, ...patch } : e)) })

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex h-10 shrink-0 items-center gap-2 border-b border-line bg-panel px-3">
        <span className="font-mono text-[12px] text-muted">{idPrefix}-{String(finding.seq).padStart(3, '0')}</span>
        <SeverityPill severity={draft.severity} />
        <span className="truncate text-[12.5px] font-medium">{draft.title}</span>
        <span className={cn('ml-auto text-[11px]', saveError ? 'text-bad' : 'text-faint')} role="status">
          {saveError ? `Not saved: ${saveError}` : saving ? 'Saving…' : 'Saved'}
        </span>
        <Button size="xs" variant="ghost" className="text-bad hover:text-bad" onClick={() => setConfirmDelete(true)}><Trash2 /> Delete</Button>
      </div>

      <div className="min-h-0 flex-1 overflow-auto">
        <div className="mx-auto flex max-w-5xl flex-col gap-4 p-4">
          <Field label="Title">
            <Input value={draft.title} onChange={(e) => setDraft({ title: e.target.value })} className="h-9 text-[14px] font-medium" aria-label="Finding title" />
          </Field>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-[2fr_1fr_1fr]">
            <Field label="Vulnerability type" hint="Pick from the catalog or type your own">
              <div className="flex gap-1.5">
                <Input list="wsw-vuln-types" value={draft.vuln_type} onChange={(e) => setDraft({ vuln_type: e.target.value })} aria-label="Vulnerability type" />
                <datalist id="wsw-vuln-types">{types.data?.map((t) => <option key={t.id} value={t.name} />)}</datalist>
                <Button type="button" size="sm" variant="secondary" disabled={!template} onClick={applyTemplate}
                  title={template ? 'Fill empty fields (CWE, OWASP, CVSS, description, impact, remediation, references) from the catalog' : 'Choose a catalog type first'}>
                  <Wand2 /> Template
                </Button>
              </div>
            </Field>
            <Field label="Severity" hint={suggested && suggested !== draft.severity ? `CVSS suggests ${suggested}` : undefined}>
              <Select value={draft.severity} onChange={(e) => setDraft({ severity: e.target.value as Finding['severity'] })} aria-label="Severity">
                {SEVERITIES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
              </Select>
            </Field>
            <Field label="Status">
              <Select value={draft.status} onChange={(e) => setDraft({ status: e.target.value as Finding['status'] })} aria-label="Status">
                {STATUSES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
              </Select>
            </Field>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-[2fr_1fr_1fr]">
            <Field label="CVSS v3.1 vector" hint="Score is calculated by the server">
              <div className="flex items-center gap-2">
                <Input value={draft.cvss_vector} onChange={(e) => setDraft({ cvss_vector: e.target.value })} placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" className="font-mono" aria-label="CVSS vector" />
                <Badge tone={score === null ? 'neutral' : score >= 7 ? 'bad' : score >= 4 ? 'warn' : 'info'} className="shrink-0 font-mono">{score === null ? '—' : score.toFixed(1)}</Badge>
              </div>
            </Field>
            <Field label="CWE"><Input value={draft.cwe} onChange={(e) => setDraft({ cwe: e.target.value })} placeholder="CWE-79" className="font-mono" /></Field>
            <Field label="OWASP Top 10"><Input value={draft.owasp} onChange={(e) => setDraft({ owasp: e.target.value })} placeholder="A03:2021 Injection" /></Field>
          </div>

          <Field label="Affected URLs / assets" hint="One per line">
            <Textarea rows={2} value={draft.affected} onChange={(e) => setDraft({ affected: e.target.value })} placeholder="https://app.example.com/search?q=" />
          </Field>

          <p className="-mb-2 text-[11px] text-faint">Text fields support a Markdown subset: **bold**, `code`, ``` code blocks ```, - lists, 1. numbered lists and links.</p>
          <Field label="Description"><Textarea rows={5} className="font-sans text-[12.5px]" value={draft.description} onChange={(e) => setDraft({ description: e.target.value })} /></Field>
          <Field label="Impact"><Textarea rows={3} className="font-sans text-[12.5px]" value={draft.impact} onChange={(e) => setDraft({ impact: e.target.value })} /></Field>
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-medium uppercase tracking-wide text-muted">Steps to reproduce / proof of concept</span>
              <Button size="xs" variant="secondary" className="ml-auto" onClick={() => pocFileRef.current?.click()}
                title="Insert screenshots after the line the cursor is on (you can also paste or drop images into the text)">
                <ImagePlus /> Insert screenshot
              </Button>
              <input ref={pocFileRef} type="file" accept={IMAGE_TYPES.join(',')} multiple hidden aria-label="PoC screenshot files"
                onChange={(e) => { void addImages(Array.from(e.target.files ?? []), 'poc'); e.target.value = '' }} />
            </div>
            <Textarea ref={pocRef} rows={7} value={draft.poc} onChange={(e) => setDraft({ poc: e.target.value })} aria-label="Steps to reproduce / proof of concept"
              className={cn(pocDragging && 'border-accent ring-2 ring-accent/40')}
              placeholder={'1. Log in as a normal user\n2. Send:\n```\nGET /api/users/2 HTTP/1.1\n```\n3. Observe another user\'s data\n\nPaste or drop a screenshot to add it after the current step.'}
              onPaste={(e) => {
                const files = Array.from(e.clipboardData.files)
                if (files.some((f) => f.type.startsWith('image/'))) { e.preventDefault(); void addImages(files, 'poc') }
              }}
              onDragOver={(e) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); setPocDragging(true) } }}
              onDragLeave={() => setPocDragging(false)}
              onDrop={(e) => {
                if (!e.dataTransfer.files.length) return
                e.preventDefault()
                setPocDragging(false)
                void addImages(Array.from(e.dataTransfer.files), 'poc')
              }} />
            {pocImages.length > 0 && (
              <div className="flex flex-wrap gap-2 pt-1" aria-label="Screenshots in the proof of concept">
                {pocImages.map((e) => (
                  <figure key={e.id} className="w-40 overflow-hidden rounded border border-line bg-panel-2">
                    <img src={e.content} alt={e.title} className="h-24 w-full object-cover" />
                    <figcaption className="flex items-center gap-1 px-1.5 py-1 text-[10.5px] text-muted">
                      <span className="truncate" title={e.title}>{e.title || 'Screenshot'}</span>
                      <Button size="icon" variant="ghost" className="ml-auto h-5 w-5" aria-label={`Remove screenshot ${e.title}`}
                        onClick={() => removeEvidence(draft.evidence.indexOf(e))}><Trash2 /></Button>
                    </figcaption>
                  </figure>
                ))}
              </div>
            )}
            <p className="text-[11px] text-faint">Screenshots appear in the report where their <code className="font-mono">![caption](evidence:…)</code> line is; edit the caption in the brackets.</p>
          </div>

          <section
            className={cn('flex flex-col gap-2 rounded-md', dragging && 'outline outline-2 outline-offset-4 outline-accent')}
            onPaste={(e) => {
              const files = Array.from(e.clipboardData.files)
              if (files.some((f) => f.type.startsWith('image/'))) { e.preventDefault(); void addImages(files) }
            }}
            onDragOver={(e) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); setDragging(true) } }}
            onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setDragging(false) }}
            onDrop={(e) => {
              if (!e.dataTransfer.files.length) return
              e.preventDefault()
              setDragging(false)
              void addImages(Array.from(e.dataTransfer.files))
            }}>
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-medium uppercase tracking-wide text-muted">Evidence ({draft.evidence.length})</span>
              <div className="ml-auto flex gap-1.5">
                <Button size="xs" variant="secondary" onClick={() => setPicker('repeater')}><Repeat /> From Repeater</Button>
                <Button size="xs" variant="secondary" onClick={() => setPicker('history')}><History /> From HTTP History</Button>
                <Button size="xs" variant="secondary" onClick={() => fileRef.current?.click()} title="Attach screenshots (you can also paste or drop images here)"><ImagePlus /> Screenshot</Button>
                <Button size="xs" variant="secondary" onClick={() => setDraft({ evidence: [...draft.evidence, { kind: 'note', title: '', content: '' }] })}><Plus /> Note</Button>
                <input ref={fileRef} type="file" accept={IMAGE_TYPES.join(',')} multiple hidden aria-label="Screenshot files"
                  onChange={(e) => { void addImages(Array.from(e.target.files ?? [])); e.target.value = '' }} />
              </div>
            </div>
            {!draft.evidence.length && <p className="rounded-md border border-dashed border-line-strong px-3 py-3 text-center text-[12px] text-faint">No evidence yet. Attach a Repeater run or HTTP History exchange, add a note, or paste / drop a screenshot here.</p>}
            {draft.evidence.map((e, i) => (
              <div key={i} className="rounded-md border border-line bg-panel-2">
                <div className="flex items-center gap-2 border-b border-line px-2 py-1">
                  <Badge>{e.kind}</Badge>
                  {e.kind === 'image' && e.id && pocIds.includes(e.id) && <Badge tone="info" title="Shown inline in the proof of concept">in PoC</Badge>}
                  <Input className="h-7 flex-1" value={e.title} placeholder={`Evidence ${i + 1} title`} onChange={(ev) => setEvidence(i, { title: ev.target.value })} aria-label={`Evidence ${i + 1} title`} />
                  {e.source && <span className="hidden text-[10.5px] text-faint md:inline">{e.source}</span>}
                  <Button size="icon" variant="ghost" aria-label={`Remove evidence ${i + 1}`} onClick={() => removeEvidence(i)}><Trash2 /></Button>
                </div>
                {e.kind === 'image' ? (
                  <div className="p-2">
                    <img src={e.content} alt={e.title || `Evidence ${i + 1}`} className="mx-auto max-h-[420px] max-w-full rounded border border-line object-contain" />
                  </div>
                ) : (
                  <Textarea rows={Math.min(14, Math.max(4, e.content.split('\n').length))} className="rounded-none border-0 bg-transparent" value={e.content}
                    onChange={(ev) => setEvidence(i, { content: ev.target.value })} aria-label={`Evidence ${i + 1} content`} />
                )}
              </div>
            ))}
            {addEvidence.error && <p className="text-[12px] text-bad">{addEvidence.error.message}</p>}
            {imageError && <p className="text-[12px] text-bad">{imageError}</p>}
          </section>

          <Field label="Remediation"><Textarea rows={4} className="font-sans text-[12.5px]" value={draft.remediation} onChange={(e) => setDraft({ remediation: e.target.value })} /></Field>
          <Field label="References" hint="One URL or reference per line"><Textarea rows={3} value={draft.references} onChange={(e) => setDraft({ references: e.target.value })} /></Field>
        </div>
      </div>

      <Dialog open={confirmDelete} onOpenChange={setConfirmDelete} title="Delete finding?" description="The finding and its evidence are permanently removed from the report. This cannot be undone.">
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setConfirmDelete(false)}>Cancel</Button>
          <Button variant="danger" loading={del.isPending} onClick={() => del.mutate()}>Delete finding</Button>
        </div>
      </Dialog>
      {picker && (
        <EvidencePicker kind={picker} projectId={projectId} onClose={() => setPicker(null)} busy={addEvidence.isPending}
          onPick={(id) => addEvidence.mutate(picker === 'repeater' ? { from_repeater_run: id } : { from_history: id })} />
      )}
    </div>
  )
}

function EvidencePicker({ kind, projectId, onClose, onPick, busy }: { kind: 'repeater' | 'history'; projectId: string; onClose: () => void; onPick: (id: string) => void; busy: boolean }) {
  const tabs = useRepeaterTabs(kind === 'repeater' ? projectId : '')
  const [tabId, setTabId] = useState('')
  const runs = useQuery({ queryKey: ['repeater-runs', tabId], queryFn: () => api.repeaterRuns(tabId), enabled: !!tabId })
  const history = useQuery({
    queryKey: ['history', projectId, 'picker'],
    queryFn: () => api.listHistory(projectId, new URLSearchParams({ limit: '100' })),
    enabled: kind === 'history',
  })
  const [sel, setSel] = useState('')
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={kind === 'repeater' ? 'Attach a Repeater run' : 'Attach an HTTP History exchange'}
      description="The request and response (body up to 16 KB) are copied into the finding as evidence.">
      <div className="flex flex-col gap-2">
        {kind === 'repeater' ? (
          <>
            <Select value={tabId} onChange={(e) => { setTabId(e.target.value); setSel('') }} aria-label="Repeater tab">
              <option value="">Choose a Repeater tab…</option>
              {tabs.data?.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </Select>
            <Select value={sel} onChange={(e) => setSel(e.target.value)} disabled={!runs.data?.length} aria-label="Run">
              <option value="">{tabId ? (runs.data?.length ? 'Choose a run…' : 'No runs in this tab') : '—'}</option>
              {runs.data?.map((r, i) => <option key={r.id} value={r.id}>#{runs.data!.length - i} · {r.status ?? 'ERR'} · {new Date(r.created_at).toLocaleString()}</option>)}
            </Select>
          </>
        ) : (
          <Select value={sel} onChange={(e) => setSel(e.target.value)} aria-label="History entry" size={10} className="h-64 font-mono text-[11px]">
            {history.data?.items.filter((h) => !h.tunneled).map((h) => (
              <option key={h.id} value={h.id}>{h.status ?? 'ERR'} {h.method} {h.url}</option>
            ))}
          </Select>
        )}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button disabled={!sel} loading={busy} onClick={() => onPick(sel)}><FileText /> Attach</Button>
        </div>
      </div>
    </Dialog>
  )
}
