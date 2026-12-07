import { useState } from 'react'
import { ChevronDown, ChevronUp, Plus, Trash2, Upload } from 'lucide-react'
import { Button, Field, Input, Select, Switch, Textarea } from '@/components/ui'
import { api } from '@/lib/api'
import { useWordlists } from '@/lib/queries'
import { PAYLOAD_LABELS, RULE_LABELS, newPayloadSet, setSize } from '@/lib/intruder'
import { formatNumber } from '@/lib/utils'
import type { PayloadKind, PayloadSet, Rule, RuleKind } from '@/lib/intruderTypes'

interface Props {
  attack: string
  positions: number
  sets: PayloadSet[]
  onChange: (sets: PayloadSet[]) => void
  disabled?: boolean
}

const SINGLE_SET = new Set(['sniper', 'battering_ram'])

/** Editor for the attack's payload sets. */
export function PayloadSets({ attack, positions, sets, onChange, disabled }: Props) {
  const multi = !SINGLE_SET.has(attack)
  const needed = multi ? Math.max(positions, 1) : 1
  const update = (i: number, patch: Partial<PayloadSet>) => onChange(sets.map((s, j) => (j === i ? { ...s, ...patch } : s)))

  return (
    <div className="flex flex-col gap-3 p-3">
      {!multi && <p className="text-[11.5px] text-muted">{PAYLOAD_LABELS ? '' : ''}This attack uses a single payload set for all positions.</p>}
      {multi && sets.length < needed && (
        <p className="rounded border border-warn/40 bg-warn/10 px-2 py-1 text-[11.5px] text-warn">
          {attack} needs one payload set per position: {needed} needed, {sets.length} configured.
        </p>
      )}
      {sets.map((ps, i) => (
        <SetCard key={i} index={i} label={multi ? `Position ${i + 1}` : 'Payload set'} set={ps}
          onChange={(patch) => update(i, patch)} onRemove={sets.length > 1 ? () => onChange(sets.filter((_, j) => j !== i)) : undefined}
          disabled={disabled} />
      ))}
      {(multi || sets.length === 0) && (
        <Button size="sm" variant="secondary" className="self-start" disabled={disabled} onClick={() => onChange([...sets, newPayloadSet('list')])}>
          <Plus /> Add payload set
        </Button>
      )}
    </div>
  )
}

function SetCard({ index, label, set, onChange, onRemove, disabled }: {
  index: number; label: string; set: PayloadSet; onChange: (p: Partial<PayloadSet>) => void; onRemove?: () => void; disabled?: boolean
}) {
  const size = setSize(set)
  return (
    <div className="rounded-md border border-line bg-panel-2">
      <div className="flex items-center gap-2 border-b border-line px-2.5 py-1.5">
        <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">{label}</span>
        <Select className="h-7 w-40 text-[11.5px]" value={set.kind} disabled={disabled}
          onChange={(e) => onChange({ ...newPayloadSet(e.target.value as PayloadKind) })} aria-label="Payload type">
          {Object.entries(PAYLOAD_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </Select>
        <span className="ml-auto text-[11px] text-muted">{size === null ? 'size: wordlist' : `${formatNumber(size)} payloads`}</span>
        {onRemove && <Button size="icon" variant="ghost" className="h-6 w-6" onClick={onRemove} disabled={disabled} aria-label="Remove set"><Trash2 /></Button>}
      </div>
      <div className="p-2.5">
        <SetBody set={set} onChange={onChange} disabled={disabled} />
        <Rules rules={set.rules ?? []} onChange={(rules) => onChange({ rules })} disabled={disabled} idx={index} />
      </div>
    </div>
  )
}

function SetBody({ set, onChange, disabled }: { set: PayloadSet; onChange: (p: Partial<PayloadSet>) => void; disabled?: boolean }) {
  const wordlists = useWordlists()
  const [uploading, setUploading] = useState(false)
  switch (set.kind) {
    case 'list':
    case 'file':
      return (
        <div className="flex flex-col gap-1.5">
          <Textarea className="h-28 font-mono text-[11.5px]" placeholder="One payload per line" disabled={disabled}
            value={(set.items ?? []).join('\n')} onChange={(e) => onChange({ items: e.target.value.split('\n').filter((l) => l !== '') })} />
          <label className="flex items-center gap-2 text-[11px] text-muted">
            <Button size="xs" variant="ghost" disabled={disabled || uploading} asChild>
              <span><Upload /> {uploading ? 'Loading…' : 'Load file'}</span>
            </Button>
            <input type="file" className="hidden" disabled={disabled} onChange={async (e) => {
              const f = e.target.files?.[0]; if (!f) return
              setUploading(true)
              try { const r = await api.intruderPayloadFile(await f.text()); onChange({ items: r.items }) } finally { setUploading(false); e.target.value = '' }
            }} />
            <span>{(set.items ?? []).length} loaded</span>
          </label>
        </div>
      )
    case 'wordlist':
      return (
        <Select className="h-7 w-full text-[11.5px]" value={set.wordlist_id ?? ''} disabled={disabled} onChange={(e) => onChange({ wordlist_id: e.target.value })} aria-label="Wordlist">
          <option value="">Choose a wordlist…</option>
          {wordlists.data?.map((w) => <option key={w.id} value={w.id}>{w.name} ({formatNumber(w.entry_count)})</option>)}
        </Select>
      )
    case 'numbers':
      return (
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          <Field label="From"><Input className="h-7 font-mono" value={set.from ?? ''} disabled={disabled} onChange={(e) => onChange({ from: e.target.value })} /></Field>
          <Field label="To"><Input className="h-7 font-mono" value={set.to ?? ''} disabled={disabled} onChange={(e) => onChange({ to: e.target.value })} /></Field>
          <Field label="Step"><Input className="h-7 font-mono" value={set.step ?? ''} disabled={disabled} onChange={(e) => onChange({ step: e.target.value })} /></Field>
          <Field label="Zero pad"><Input className="h-7 font-mono" type="number" value={set.padding ?? 0} disabled={disabled} onChange={(e) => onChange({ padding: Number(e.target.value) })} /></Field>
          <label className="col-span-2 flex items-center gap-2 text-[11.5px] text-muted sm:col-span-4">
            <Switch checked={!!set.hex} onChange={(v) => onChange({ hex: v })} label="Hexadecimal" />
          </label>
        </div>
      )
    case 'charset':
      return (
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          <Field label="Characters" className="col-span-2 sm:col-span-4"><Input className="h-7 font-mono" value={set.charset ?? ''} disabled={disabled} onChange={(e) => onChange({ charset: e.target.value })} /></Field>
          <Field label="Min length"><Input className="h-7 font-mono" type="number" min={1} value={set.min_len ?? 1} disabled={disabled} onChange={(e) => onChange({ min_len: Number(e.target.value) })} /></Field>
          <Field label="Max length"><Input className="h-7 font-mono" type="number" min={1} value={set.max_len ?? 1} disabled={disabled} onChange={(e) => onChange({ max_len: Number(e.target.value) })} /></Field>
        </div>
      )
    case 'null':
      return <Field label="Count"><Input className="h-7 w-32 font-mono" type="number" min={1} value={set.count ?? 1} disabled={disabled} onChange={(e) => onChange({ count: Number(e.target.value) })} /></Field>
    default:
      return null
  }
}

const RULE_MODES: Partial<Record<RuleKind, { label: string; options: [string, string][] }>> = {
  case: { label: 'Mode', options: [['lower', 'lowercase'], ['upper', 'UPPERCASE']] },
  encode: { label: 'As', options: [['url', 'URL'], ['url_all', 'URL (all chars)'], ['base64', 'Base64'], ['html', 'HTML'], ['hex', 'Hex']] },
  decode: { label: 'From', options: [['url', 'URL'], ['base64', 'Base64']] },
  hash: { label: 'Algorithm', options: [['md5', 'MD5'], ['sha1', 'SHA-1'], ['sha256', 'SHA-256']] },
}

function Rules({ rules, onChange, disabled }: { rules: Rule[]; onChange: (r: Rule[]) => void; disabled?: boolean; idx: number }) {
  const [adding, setAdding] = useState<RuleKind>('prefix')
  const add = () => {
    const r: Rule = { kind: adding }
    if (RULE_MODES[adding]) r.value = RULE_MODES[adding]!.options[0][0]
    onChange([...rules, r])
  }
  const update = (i: number, patch: Partial<Rule>) => onChange(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)))
  const move = (i: number, d: number) => {
    const j = i + d
    if (j < 0 || j >= rules.length) return
    const next = [...rules]
    ;[next[i], next[j]] = [next[j], next[i]]
    onChange(next)
  }
  return (
    <div className="mt-2 border-t border-line pt-2">
      <div className="mb-1 text-[10.5px] font-semibold uppercase tracking-wider text-faint">Processing rules</div>
      {rules.map((r, i) => (
        <div key={i} className="mb-1 flex flex-wrap items-center gap-1.5 rounded border border-line px-1.5 py-1">
          <span className="w-36 text-[11.5px]">{RULE_LABELS[r.kind]}</span>
          {(r.kind === 'prefix' || r.kind === 'suffix') && (
            <Input className="h-6 w-40 font-mono text-[11px]" placeholder="text" value={r.value ?? ''} disabled={disabled} onChange={(e) => update(i, { value: e.target.value })} />
          )}
          {r.kind === 'url_encode_chars' && (
            <Input className="h-6 w-40 font-mono text-[11px]" placeholder="characters e.g. <>&" value={r.with ?? ''} disabled={disabled} onChange={(e) => update(i, { with: e.target.value })} />
          )}
          {r.kind === 'replace' && (
            <>
              <Input className="h-6 w-28 font-mono text-[11px]" placeholder="regex" value={r.pattern ?? ''} disabled={disabled} onChange={(e) => update(i, { pattern: e.target.value })} />
              <Input className="h-6 w-28 font-mono text-[11px]" placeholder="replacement" value={r.with ?? ''} disabled={disabled} onChange={(e) => update(i, { with: e.target.value })} />
            </>
          )}
          {RULE_MODES[r.kind] && (
            <Select className="h-6 w-36 text-[11px]" value={r.value ?? ''} disabled={disabled} onChange={(e) => update(i, { value: e.target.value })} aria-label={RULE_MODES[r.kind]!.label}>
              {RULE_MODES[r.kind]!.options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </Select>
          )}
          <div className="ml-auto flex items-center">
            <Button size="icon" variant="ghost" className="h-5 w-5" disabled={disabled || i === 0} onClick={() => move(i, -1)} aria-label="Move up"><ChevronUp /></Button>
            <Button size="icon" variant="ghost" className="h-5 w-5" disabled={disabled || i === rules.length - 1} onClick={() => move(i, 1)} aria-label="Move down"><ChevronDown /></Button>
            <Button size="icon" variant="ghost" className="h-5 w-5" disabled={disabled} onClick={() => onChange(rules.filter((_, j) => j !== i))} aria-label="Remove rule"><Trash2 /></Button>
          </div>
        </div>
      ))}
      <div className="mt-1 flex items-center gap-1.5">
        <Select className="h-6 w-44 text-[11px]" value={adding} disabled={disabled} onChange={(e) => setAdding(e.target.value as RuleKind)} aria-label="Rule to add">
          {Object.entries(RULE_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </Select>
        <Button size="xs" variant="ghost" disabled={disabled} onClick={add}><Plus /> Add rule</Button>
      </div>
    </div>
  )
}
