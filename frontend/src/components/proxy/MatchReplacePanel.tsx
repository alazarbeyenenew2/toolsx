import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, Pencil, Plus, Replace, Trash2 } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { Badge, Button, Card, CardHeader, Dialog, ErrorState, Field, Input, Select, Skeleton, Switch, Textarea } from '@/components/ui'
import type { MatchRule, MatchRuleTarget } from '@/lib/types'

const RULE_TARGETS: { value: MatchRuleTarget; label: string; group: 'Request' | 'Response'; hint: string }[] = [
  { value: 'request_header', label: 'Request header', group: 'Request', hint: 'Matches "Name: value" lines. Empty match adds the replacement as a new header; an empty result removes the header.' },
  { value: 'request_body', label: 'Request body', group: 'Request', hint: 'Every occurrence in text bodies is replaced.' },
  { value: 'request_first_line', label: 'Request first line', group: 'Request', hint: 'Matches "METHOD /path?query HTTP/1.1". Change the method or path.' },
  { value: 'request_param_name', label: 'Request param name', group: 'Request', hint: 'Query string and urlencoded form parameter names (decoded).' },
  { value: 'request_param_value', label: 'Request param value', group: 'Request', hint: 'Query string and urlencoded form parameter values (decoded).' },
  { value: 'response_header', label: 'Response header', group: 'Response', hint: 'Matches "Name: value" lines. Empty match adds a header; an empty result removes it.' },
  { value: 'response_body', label: 'Response body', group: 'Response', hint: 'Every occurrence in text bodies is replaced (not for streamed responses).' },
  { value: 'response_first_line', label: 'Response first line', group: 'Response', hint: 'Matches "HTTP/1.1 200 OK". Change the status code.' },
]

const targetLabel = (t: MatchRuleTarget) => RULE_TARGETS.find((x) => x.value === t)?.label ?? t

const blank = (): MatchRule => ({
  id: '', enabled: true, target: 'request_header', match: '', replace: '', regex: false, ignore_case: false, in_scope_only: false, comment: '',
})

/** Ready-made rules for common testing tasks. */
const PRESETS: { label: string; rule: Partial<MatchRule> }[] = [
  { label: 'Replace User-Agent', rule: { target: 'request_header', match: '^User-Agent: .*$', replace: 'User-Agent: ToolsX', regex: true, comment: 'Replace User-Agent' } },
  { label: 'Add X-Forwarded-For: 127.0.0.1', rule: { target: 'request_header', match: '', replace: 'X-Forwarded-For: 127.0.0.1', comment: 'Spoof client IP' } },
  { label: 'Remove If-None-Match / If-Modified-Since', rule: { target: 'request_header', match: '^If-(None-Match|Modified-Since): .*$', replace: '', regex: true, comment: 'Disable caching' } },
  { label: 'Replace Authorization bearer', rule: { target: 'request_header', match: '^Authorization: Bearer .*$', replace: 'Authorization: Bearer <token>', regex: true, comment: 'Swap session token' } },
  { label: 'Remove Content-Security-Policy', rule: { target: 'response_header', match: '^Content-Security-Policy: .*$', replace: '', regex: true, comment: 'Strip CSP' } },
  { label: 'Remove X-Frame-Options', rule: { target: 'response_header', match: '^X-Frame-Options: .*$', replace: '', regex: true, comment: 'Allow framing' } },
  { label: 'Remove Secure flag from cookies', rule: { target: 'response_header', match: '(?i)^(Set-Cookie: .*?);\\s*Secure', replace: '$1', regex: true, comment: 'Unsecure cookies' } },
  { label: 'Unhide hidden form fields', rule: { target: 'response_body', match: 'type="hidden"', replace: 'type="text"', ignore_case: true, comment: 'Show hidden fields' } },
  { label: 'Enable disabled elements', rule: { target: 'response_body', match: '\\sdisabled(="[^"]*")?', replace: '', regex: true, comment: 'Enable controls' } },
  { label: '"admin":false → true', rule: { target: 'response_body', match: '"(is_?admin|admin)"\\s*:\\s*false', replace: '"$1":true', regex: true, ignore_case: true, comment: 'Flip admin flag' } },
]

export function MatchReplacePanel() {
  const qc = useQueryClient()
  const projectId = useAppStore((s) => s.projectId)
  const key = ['proxy-rules', projectId]
  const rules = useQuery({ queryKey: key, queryFn: () => api.proxyRules(projectId), enabled: !!projectId })
  const save = useMutation({
    mutationFn: (items: MatchRule[]) => api.saveProxyRules(projectId, items),
    onMutate: (items) => { qc.setQueryData(key, items) },
    onSuccess: (items) => qc.setQueryData(key, items),
    onError: () => qc.invalidateQueries({ queryKey: key }),
  })
  const [editing, setEditing] = useState<{ index: number; rule: MatchRule } | null>(null)

  if (rules.error) return <Card><ErrorState error={rules.error} retry={() => rules.refetch()} /></Card>
  if (!rules.data) return <Card className="p-3"><Skeleton className="h-24" /></Card>

  const list = rules.data
  const commit = (next: MatchRule[]) => save.mutate(next)
  const patch = (i: number, p: Partial<MatchRule>) => commit(list.map((r, j) => (j === i ? { ...r, ...p } : r)))
  const move = (i: number, d: number) => {
    const j = i + d
    if (j < 0 || j >= list.length) return
    const next = [...list];
    [next[i], next[j]] = [next[j], next[i]]
    commit(next)
  }
  const active = list.filter((r) => r.enabled).length

  return (
    <Card>
      <CardHeader title="Match and replace" icon={<Replace />}
        actions={<>
          {list.length > 0 && <Badge tone={active ? 'accent' : 'neutral'}>{active}/{list.length} active</Badge>}
          <Select aria-label="Add preset rule" className="h-6 w-28 text-[11px]" value=""
            onChange={(e) => {
              const p = PRESETS[Number(e.target.value)]
              if (p) setEditing({ index: -1, rule: { ...blank(), ...p.rule } })
            }}>
            <option value="">Presets…</option>
            {PRESETS.map((p, i) => <option key={p.label} value={i}>{p.label}</option>)}
          </Select>
          <Button size="xs" variant="secondary" onClick={() => setEditing({ index: -1, rule: blank() })}><Plus /> Add rule</Button>
        </>} />
      <div className="text-[12px]">
        {save.error && <p className="px-3 pt-2 text-bad">{save.error.message}</p>}
        {list.length === 0 ? (
          <p className="p-3 text-faint">
            No rules. Rules rewrite proxied traffic automatically (in order) before interception: request/response headers, bodies, first lines and parameters. Literal or regex.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr className="border-b border-line text-left text-[10.5px] uppercase tracking-wider text-faint">
                  <th className="w-10 px-3 py-1.5">On</th>
                  <th className="px-2 py-1.5">Type</th>
                  <th className="px-2 py-1.5">Match</th>
                  <th className="px-2 py-1.5">Replace</th>
                  <th className="px-2 py-1.5">Comment</th>
                  <th className="w-28 px-2 py-1.5" />
                </tr>
              </thead>
              <tbody>
                {list.map((r, i) => (
                  <tr key={r.id || i} className={r.enabled ? 'border-b border-line/60' : 'border-b border-line/60 opacity-50'}
                    onDoubleClick={() => setEditing({ index: i, rule: { ...r } })}>
                    <td className="px-3 py-1">
                      <input type="checkbox" aria-label={`Enable rule ${i + 1}`} checked={r.enabled} onChange={(e) => patch(i, { enabled: e.target.checked })} />
                    </td>
                    <td className="whitespace-nowrap px-2 py-1">
                      <span className="text-fg">{targetLabel(r.target)}</span>
                      <span className="ml-1 inline-flex gap-0.5">
                        {r.regex && <Badge tone="info">regex</Badge>}
                        {r.ignore_case && <Badge>i</Badge>}
                        {r.in_scope_only && <Badge tone="ok">scope</Badge>}
                      </span>
                    </td>
                    <td className="max-w-56 truncate px-2 py-1 font-mono text-[11.5px]" title={r.match}>{r.match || <span className="text-faint">(add)</span>}</td>
                    <td className="max-w-56 truncate px-2 py-1 font-mono text-[11.5px]" title={r.replace}>{r.replace || <span className="text-faint">(remove)</span>}</td>
                    <td className="max-w-40 truncate px-2 py-1 text-muted" title={r.comment}>{r.comment}</td>
                    <td className="whitespace-nowrap px-2 py-1 text-right">
                      <Button size="xs" variant="ghost" aria-label="Move up" disabled={i === 0} onClick={() => move(i, -1)}><ArrowUp /></Button>
                      <Button size="xs" variant="ghost" aria-label="Move down" disabled={i === list.length - 1} onClick={() => move(i, 1)}><ArrowDown /></Button>
                      <Button size="xs" variant="ghost" aria-label="Edit rule" onClick={() => setEditing({ index: i, rule: { ...r } })}><Pencil /></Button>
                      <Button size="xs" variant="ghost" aria-label="Delete rule" onClick={() => commit(list.filter((_, j) => j !== i))}><Trash2 /></Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {editing && (
        <RuleDialog rule={editing.rule} isNew={editing.index < 0} saving={save.isPending}
          onClose={() => setEditing(null)}
          onSave={(rule) => {
            const next = editing.index < 0 ? [...list, rule] : list.map((r, j) => (j === editing.index ? rule : r))
            save.mutate(next, { onSuccess: () => setEditing(null) })
          }} />
      )}
    </Card>
  )
}

function RuleDialog({ rule: initial, isNew, saving, onClose, onSave }: {
  rule: MatchRule; isNew: boolean; saving: boolean; onClose: () => void; onSave: (r: MatchRule) => void
}) {
  const [r, setR] = useState(initial)
  const set = (p: Partial<MatchRule>) => setR((x) => ({ ...x, ...p }))
  const target = RULE_TARGETS.find((t) => t.value === r.target)
  const isHeader = r.target === 'request_header' || r.target === 'response_header'
  let regexError = ''
  if (r.regex && r.match) {
    try { new RegExp(r.match.replace(/^\(\?i\)/, '')) } catch (e) { regexError = (e as Error).message }
  }
  const invalid = (!r.match && !isHeader) || (isHeader && !r.match && !r.replace.includes(':')) || !!regexError

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={isNew ? 'Add match/replace rule' : 'Edit match/replace rule'}
      description="Applied to every proxied message of the chosen type, before interception.">
      <form className="flex flex-col gap-3 text-[12px]" onSubmit={(e) => { e.preventDefault(); if (!invalid) onSave(r) }}>
        <Field label="Type" hint={target?.hint}>
          <div className="grid grid-cols-2 gap-1">
            {(['Request', 'Response'] as const).map((g) => (
              <div key={g} className="flex flex-col gap-0.5">
                <p className="text-[10.5px] uppercase tracking-wider text-faint">{g}</p>
                {RULE_TARGETS.filter((t) => t.group === g).map((t) => (
                  <label key={t.value} className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-0.5 hover:bg-elevated">
                    <input type="radio" name="target" value={t.value} checked={r.target === t.value} onChange={() => set({ target: t.value })} />
                    <span className="text-fg">{t.label.replace(/^(Request|Response) /, '')}</span>
                  </label>
                ))}
              </div>
            ))}
          </div>
        </Field>
        <Field label="Match" hint={isHeader ? 'Leave empty to add a new header' : undefined}>
          <Input className="font-mono" value={r.match} onChange={(e) => set({ match: e.target.value })}
            placeholder={isHeader ? '^User-Agent: .*$' : r.regex ? 'regex' : 'literal text'} autoFocus />
          {regexError && <p className="text-[11px] text-bad">{regexError}</p>}
        </Field>
        <Field label="Replace" hint={r.regex ? 'Use $1, ${name} for capture groups' : isHeader ? 'Leave empty to remove the matched header' : undefined}>
          <Textarea className="min-h-14 font-mono" value={r.replace} onChange={(e) => set({ replace: e.target.value })}
            placeholder={isHeader ? 'Header-Name: value' : ''} />
        </Field>
        <div className="grid grid-cols-1 gap-x-4 sm:grid-cols-3">
          <Switch checked={r.regex} onChange={(v) => set({ regex: v })} label="Regex" hint="Go RE2 syntax" />
          <Switch checked={r.ignore_case} onChange={(v) => set({ ignore_case: v })} label="Ignore case" />
          <Switch checked={r.in_scope_only} onChange={(v) => set({ in_scope_only: v })} label="In-scope only" />
        </div>
        <Field label="Comment">
          <Input value={r.comment} onChange={(e) => set({ comment: e.target.value })} placeholder="What this rule is for" />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={invalid} loading={saving}>{isNew ? 'Add rule' : 'Save'}</Button>
        </div>
      </form>
    </Dialog>
  )
}
