import { useEffect, useMemo, useState } from 'react'
import { Copy, Plus, X } from 'lucide-react'
import { OPS, opById, type Op } from '@/lib/decoder'
import { Button, Select } from '@/components/ui'
import { PageHeader } from './common'
import { useAppStore } from '@/store/app'

const GROUPS: Op['group'][] = ['Decode', 'Encode', 'Hash', 'Misc']

export function DecoderPage() {
  const notify = useAppStore((s) => s.notify)
  const [input, setInput] = useState('')
  const [steps, setSteps] = useState<string[]>([])
  const [outputs, setOutputs] = useState<string[]>([])

  // Recompute the chained pipeline whenever input or the step list changes.
  useEffect(() => {
    let cancelled = false
    ;(async () => {
      const outs: string[] = []
      let cur = input
      for (const id of steps) {
        const op = opById(id)
        if (!op) { outs.push(''); continue }
        try { cur = await op.run(cur) } catch (e) { cur = `⚠ ${(e as Error).message}` }
        outs.push(cur)
      }
      if (!cancelled) setOutputs(outs)
    })()
    return () => { cancelled = true }
  }, [input, steps])

  const final = steps.length ? outputs[outputs.length - 1] ?? '' : input
  const copy = (t: string) => { navigator.clipboard?.writeText(t); notify({ text: 'Copied', tone: 'ok' }) }

  const byGroup = useMemo(() => GROUPS.map((g) => ({ g, ops: OPS.filter((o) => o.group === g) })), [])

  return (
    <>
      <PageHeader title="Decoder" subtitle="Chain encode / decode / hash transforms, like Burp Decoder" />
      <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto p-3">
        <section className="flex flex-col gap-1">
          <div className="flex items-center justify-between">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Input</span>
            <span className="text-[11px] text-faint">{input.length} chars</span>
          </div>
          <textarea className="min-h-28 w-full rounded border border-line-strong bg-panel px-2 py-1.5 font-mono text-[12px] focus:border-accent focus:outline-none"
            value={input} onChange={(e) => setInput(e.target.value)} placeholder="Paste text to transform…" spellCheck={false} />
        </section>

        <div className="flex flex-wrap items-center gap-3 rounded border border-line bg-panel-2 p-2">
          {byGroup.map(({ g, ops }) => (
            <div key={g} className="flex items-center gap-1">
              <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">{g === 'Decode' || g === 'Encode' ? g : g}</span>
              {ops.map((o) => (
                <button key={o.id} onClick={() => setSteps((s) => [...s, o.id])}
                  className="h-6 rounded border border-line-strong px-1.5 text-[11px] text-muted hover:border-accent/50 hover:text-accent">
                  {o.label}
                </button>
              ))}
            </div>
          ))}
          {steps.length > 0 && <Button size="xs" variant="ghost" className="ml-auto" onClick={() => setSteps([])}>Clear steps</Button>}
        </div>

        {steps.map((id, i) => (
          <section key={i} className="flex flex-col gap-1 rounded border border-line bg-panel">
            <div className="flex items-center gap-2 border-b border-line px-2 py-1">
              <span className="text-[11px] text-faint tabular">{i + 1}.</span>
              <Select className="h-6 w-40 text-[11px]" value={id} onChange={(e) => setSteps((s) => s.map((x, j) => (j === i ? e.target.value : x)))} aria-label={`Step ${i + 1} operation`}>
                {GROUPS.map((g) => (
                  <optgroup key={g} label={g}>
                    {OPS.filter((o) => o.group === g).map((o) => <option key={o.id} value={o.id}>{g === 'Hash' || g === 'Misc' ? o.label : `${g} ${o.label}`}</option>)}
                  </optgroup>
                ))}
              </Select>
              <div className="ml-auto flex items-center gap-1">
                <Button size="icon" variant="ghost" className="h-6 w-6" onClick={() => copy(outputs[i] ?? '')} aria-label="Copy"><Copy /></Button>
                <Button size="icon" variant="ghost" className="h-6 w-6" onClick={() => setSteps((s) => s.filter((_, j) => j !== i))} aria-label="Remove step"><X /></Button>
              </div>
            </div>
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all px-2 py-1.5 font-mono text-[12px]">{outputs[i] ?? ''}</pre>
          </section>
        ))}

        <section className="flex flex-col gap-1">
          <div className="flex items-center justify-between">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Output</span>
            <Button size="xs" variant="secondary" onClick={() => copy(final)}><Copy /> Copy</Button>
          </div>
          <pre className="min-h-20 overflow-auto whitespace-pre-wrap break-all rounded border border-line-strong bg-panel px-2 py-1.5 font-mono text-[12px]">{final}</pre>
        </section>

        {steps.length === 0 && (
          <p className="flex items-center gap-1.5 text-[12px] text-faint"><Plus className="size-3.5" /> Add transforms above; each step feeds the next.</p>
        )}
      </div>
    </>
  )
}
