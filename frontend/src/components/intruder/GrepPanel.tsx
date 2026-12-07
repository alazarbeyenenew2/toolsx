import { Plus, Trash2 } from 'lucide-react'
import { Button, Input, Select, Switch } from '@/components/ui'
import type { ExtractRule, GrepTarget, MatchRule } from '@/lib/intruderTypes'

interface Props {
  match: MatchRule[]
  extract: ExtractRule[]
  anomaly: boolean
  onMatch: (m: MatchRule[]) => void
  onExtract: (e: ExtractRule[]) => void
  onAnomaly: (v: boolean) => void
  disabled?: boolean
}

const TARGETS: [GrepTarget, string][] = [['body', 'Body'], ['headers', 'Headers'], ['both', 'Both']]

/** Grep-match flags, grep-extract columns and anomaly highlighting. */
export function GrepPanel({ match, extract, anomaly, onMatch, onExtract, onAnomaly, disabled }: Props) {
  const upM = (i: number, p: Partial<MatchRule>) => onMatch(match.map((m, j) => (j === i ? { ...m, ...p } : m)))
  const upE = (i: number, p: Partial<ExtractRule>) => onExtract(extract.map((e, j) => (j === i ? { ...e, ...p } : e)))
  return (
    <div className="flex flex-col gap-4 p-3">
      <label className="flex items-center gap-2 text-[12px] text-muted">
        <Switch checked={anomaly} onChange={onAnomaly} label="Highlight anomalies" hint="Flag responses whose status or length differs from the baseline" />
      </label>

      <section>
        <div className="mb-1.5 flex items-center justify-between">
          <h4 className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Grep — match</h4>
          <Button size="xs" variant="ghost" disabled={disabled} onClick={() => onMatch([...match, { name: '', value: '', regex: false, case_sensitive: false, target: 'body', negative: false }])}><Plus /> Add</Button>
        </div>
        {match.length === 0 && <p className="text-[11.5px] text-faint">Flag each response that contains a string or matches a regex — one boolean column per rule.</p>}
        {match.map((m, i) => (
          <div key={i} className="mb-1.5 flex flex-wrap items-center gap-1.5 rounded border border-line p-1.5">
            <Input className="h-6 w-24 text-[11px]" placeholder="label" value={m.name} disabled={disabled} onChange={(e) => upM(i, { name: e.target.value })} />
            <Input className="h-6 w-44 font-mono text-[11px]" placeholder="string or /regex/" value={m.value} disabled={disabled} onChange={(e) => upM(i, { value: e.target.value })} />
            <Select className="h-6 w-20 text-[11px]" value={m.target} disabled={disabled} onChange={(e) => upM(i, { target: e.target.value as GrepTarget })} aria-label="Search in">
              {TARGETS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </Select>
            <label className="flex items-center gap-1 text-[10.5px] text-muted"><input type="checkbox" checked={m.regex} disabled={disabled} onChange={(e) => upM(i, { regex: e.target.checked })} /> regex</label>
            <label className="flex items-center gap-1 text-[10.5px] text-muted"><input type="checkbox" checked={m.case_sensitive} disabled={disabled} onChange={(e) => upM(i, { case_sensitive: e.target.checked })} /> case</label>
            <label className="flex items-center gap-1 text-[10.5px] text-muted"><input type="checkbox" checked={m.negative} disabled={disabled} onChange={(e) => upM(i, { negative: e.target.checked })} /> negate</label>
            <Button size="icon" variant="ghost" className="ml-auto h-5 w-5" disabled={disabled} onClick={() => onMatch(match.filter((_, j) => j !== i))} aria-label="Remove"><Trash2 /></Button>
          </div>
        ))}
      </section>

      <section>
        <div className="mb-1.5 flex items-center justify-between">
          <h4 className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Grep — extract</h4>
          <Button size="xs" variant="ghost" disabled={disabled} onClick={() => onExtract([...extract, { name: '', regex: '' }])}><Plus /> Add</Button>
        </div>
        {extract.length === 0 && <p className="text-[11.5px] text-faint">Pull a value from each response into its own column (regex group, or between two delimiters).</p>}
        {extract.map((e, i) => (
          <div key={i} className="mb-1.5 flex flex-wrap items-center gap-1.5 rounded border border-line p-1.5">
            <Input className="h-6 w-24 text-[11px]" placeholder="label" value={e.name} disabled={disabled} onChange={(ev) => upE(i, { name: ev.target.value })} />
            <Input className="h-6 w-40 font-mono text-[11px]" placeholder="regex (group 1)" value={e.regex ?? ''} disabled={disabled} onChange={(ev) => upE(i, { regex: ev.target.value })} />
            <span className="text-[10.5px] text-faint">or</span>
            <Input className="h-6 w-24 font-mono text-[11px]" placeholder="start" value={e.start ?? ''} disabled={disabled} onChange={(ev) => upE(i, { start: ev.target.value })} />
            <Input className="h-6 w-24 font-mono text-[11px]" placeholder="end" value={e.end ?? ''} disabled={disabled} onChange={(ev) => upE(i, { end: ev.target.value })} />
            <Button size="icon" variant="ghost" className="ml-auto h-5 w-5" disabled={disabled} onClick={() => onExtract(extract.filter((_, j) => j !== i))} aria-label="Remove"><Trash2 /></Button>
          </div>
        ))}
      </section>
    </div>
  )
}
