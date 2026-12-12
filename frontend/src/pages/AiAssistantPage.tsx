import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Bot, Copy, Paperclip, RefreshCw, Send, Square, Trash2 } from 'lucide-react'
import { api } from '@/lib/api'
import type { AiMessage, AiProvider, AiResult, AiTarget } from '@/lib/aiTypes'
import { Badge, Button, EmptyState, ErrorState, Field, Input, Select, Spinner, Textarea } from '@/components/ui'
import { cn } from '@/lib/utils'
import { useAppStore } from '@/store/app'
import { PageHeader } from './common'

const PRESETS: { id: string; label: string; prompt: string }[] = [
  {
    id: 'pentest',
    label: 'Pentest assistant',
    prompt:
      'You are assisting a security tester on an authorised web application penetration test. ' +
      'Be direct and technical. When given HTTP requests/responses, identify likely vulnerabilities ' +
      '(injection, auth/session flaws, IDOR/BOLA, SSRF, XSS, misconfigurations, info leaks), explain why, ' +
      'and propose concrete test cases and payloads to confirm or rule them out. Prefer non-destructive checks.',
  },
  {
    id: 'analyze',
    label: 'Request / response analyst',
    prompt:
      'Analyse the supplied HTTP traffic. Summarise what the endpoint does, list every parameter, header and cookie ' +
      'that influences behaviour, note security-relevant headers that are missing or weak, and rank what is worth testing first.',
  },
  {
    id: 'payloads',
    label: 'Payload generator',
    prompt:
      'Generate test payload lists for the parameter and context the tester describes (e.g. SQLi in a JSON number, XSS in an attribute). ' +
      'Output one payload per line inside a single code block so it can be pasted into Intruder, followed by a short note on what each group tests.',
  },
  {
    id: 'report',
    label: 'Finding writer',
    prompt:
      'Turn the tester\'s notes and evidence into a professional finding: title, severity with CVSS 3.1 vector, description, ' +
      'impact, steps to reproduce, and remediation. Be precise and do not invent evidence that was not supplied.',
  },
  { id: 'none', label: 'No system prompt', prompt: '' },
]

/** One user turn and each model's reply to it. */
interface Turn {
  id: string
  user: string
  replies: Record<string, AiResult | 'pending'>
}

const keyOf = (t: AiTarget) => `${t.provider}::${t.model}`
const fromKey = (k: string): AiTarget => { const [provider, ...m] = k.split('::'); return { provider, model: m.join('::') } }

const STORE_KEY = 'wsw.ai.v1'
function load<T>(fallback: T): T {
  try { const raw = localStorage.getItem(STORE_KEY); return raw ? { ...fallback, ...JSON.parse(raw) } : fallback } catch { return fallback }
}
function save(v: unknown) { try { localStorage.setItem(STORE_KEY, JSON.stringify(v)) } catch { /* storage unavailable */ } }

export function AiAssistantPage() {
  const notify = useAppStore((s) => s.notify)
  const providers = useQuery({ queryKey: ['ai-providers'], queryFn: api.aiProviders, staleTime: 60_000 })

  const initial = useMemo(() => load({ selected: [] as string[], preset: 'pentest', system: PRESETS[0].prompt, temperature: '', maxTokens: '', turns: [] as Turn[] }), [])
  const [selected, setSelected] = useState<string[]>(initial.selected)
  const [preset, setPreset] = useState(initial.preset)
  const [system, setSystem] = useState(initial.system)
  const [temperature, setTemperature] = useState(initial.temperature)
  const [maxTokens, setMaxTokens] = useState(initial.maxTokens)
  // Pending replies cannot be resumed after reload: drop them.
  const [turns, setTurns] = useState<Turn[]>(() => initial.turns.map((t) => ({ ...t, replies: Object.fromEntries(Object.entries(t.replies).filter(([, r]) => r !== 'pending')) })))
  const [prompt, setPrompt] = useState('')
  const [context, setContext] = useState('')
  const [showContext, setShowContext] = useState(false)
  const abort = useRef<AbortController | null>(null)
  const bottom = useRef<HTMLDivElement>(null)

  useEffect(() => { save({ selected, preset, system, temperature, maxTokens, turns }) }, [selected, preset, system, temperature, maxTokens, turns])
  useEffect(() => { bottom.current?.scrollIntoView({ block: 'end' }) }, [turns.length])

  // Forget selections whose provider/model disappeared from the config.
  const available = useMemo(() => new Set((providers.data ?? []).flatMap((p) => p.models.map((m) => keyOf({ provider: p.id, model: m })))), [providers.data])
  const active = selected.filter((k) => available.has(k))
  const busy = turns.some((t) => Object.values(t.replies).includes('pending'))

  const toggle = (k: string) => setSelected((s) => (s.includes(k) ? s.filter((x) => x !== k) : [...s, k]))

  // Each model keeps its own thread: shared user turns + that model's own answers.
  const historyFor = (k: string, upto: Turn[]): AiMessage[] => upto.flatMap((t) => {
    const r = t.replies[k]
    const msgs: AiMessage[] = [{ role: 'user', content: t.user }]
    if (r && r !== 'pending' && !r.error && r.content) msgs.push({ role: 'assistant', content: r.content })
    return msgs
  })

  const run = async (turn: Turn, keys: string[], prior: Turn[]) => {
    const ctl = new AbortController()
    abort.current = ctl
    setTurns((ts) => ts.map((t) => (t.id === turn.id ? { ...t, replies: { ...t.replies, ...Object.fromEntries(keys.map((k) => [k, 'pending' as const])) } } : t)))
    const temp = temperature === '' ? undefined : Number(temperature)
    const mt = maxTokens === '' ? undefined : Number(maxTokens)
    await Promise.all(keys.map(async (k) => {
      // Drop this model's own failed/unanswered turns so roles stay alternating.
      const hist = historyFor(k, prior).filter((m, i, a) => !(m.role === 'user' && a[i + 1]?.role === 'user'))
      let res: AiResult
      try {
        const [r] = await api.aiChat({ targets: [fromKey(k)], system, messages: [...hist, { role: 'user', content: turn.user }], temperature: temp, max_tokens: mt }, ctl.signal)
        res = r
      } catch (e) {
        const t = fromKey(k)
        res = { ...t, content: '', duration_ms: 0, error: (e as Error).name === 'AbortError' ? 'Stopped' : (e as Error).message }
      }
      setTurns((ts) => ts.map((t) => (t.id === turn.id ? { ...t, replies: { ...t.replies, [k]: res } } : t)))
    }))
  }

  const send = () => {
    const text = prompt.trim()
    if (!text || !active.length || busy) return
    const user = context.trim() ? `${text}\n\n--- Context ---\n${context.trim()}` : text
    const turn: Turn = { id: crypto.randomUUID(), user, replies: {} }
    const prior = turns
    setTurns([...prior, turn])
    setPrompt('')
    setContext('')
    setShowContext(false)
    void run(turn, active, prior)
  }

  const retry = (turn: Turn, k: string) => {
    const idx = turns.findIndex((t) => t.id === turn.id)
    void run(turn, [k], turns.slice(0, idx))
  }

  const copy = (t: string) => { navigator.clipboard?.writeText(t); notify({ text: 'Copied', tone: 'ok' }) }
  const columns = useMemo(() => {
    // Columns: every model that answered anything, plus the current selection.
    const ks = new Set<string>(active)
    turns.forEach((t) => Object.keys(t.replies).forEach((k) => ks.add(k)))
    return [...ks]
  }, [turns, active])

  return (
    <>
      <PageHeader
        title="AI Assistant"
        subtitle="Ask several models the same question and compare their answers side by side"
        actions={<Button size="sm" variant="ghost" onClick={() => setTurns([])} disabled={!turns.length || busy}><Trash2 />Clear chat</Button>}
      />
      <div className="flex min-h-0 flex-1">
        <aside className="flex w-72 shrink-0 flex-col gap-3 overflow-auto border-r border-line bg-panel p-3">
          <div className="flex items-center justify-between">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Models</span>
            <Button size="icon" variant="ghost" title="Reload providers" onClick={() => providers.refetch()}><RefreshCw /></Button>
          </div>
          {providers.isLoading && <Spinner />}
          {providers.error && <ErrorState error={providers.error} retry={() => providers.refetch()} />}
          {providers.data && !providers.data.length && <NoProviders />}
          {providers.data?.map((p) => <ProviderModels key={p.id} p={p} selected={selected} toggle={toggle} />)}

          <div className="mt-2 flex flex-col gap-2 border-t border-line pt-3">
            <Field label="System prompt">
              <Select value={preset} onChange={(e) => { setPreset(e.target.value); const p = PRESETS.find((x) => x.id === e.target.value); if (p) setSystem(p.prompt) }}>
                {PRESETS.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
                <option value="custom">Custom</option>
              </Select>
            </Field>
            <Textarea className="min-h-32 font-sans" value={system} onChange={(e) => { setSystem(e.target.value); setPreset('custom') }} placeholder="Instructions sent to every model…" />
            <div className="grid grid-cols-2 gap-2">
              <Field label="Temperature" hint="Blank = default">
                <Input type="number" min={0} max={2} step={0.1} value={temperature} onChange={(e) => setTemperature(e.target.value)} />
              </Field>
              <Field label="Max tokens" hint="Blank = server">
                <Input type="number" min={1} max={64000} value={maxTokens} onChange={(e) => setMaxTokens(e.target.value)} />
              </Field>
            </div>
          </div>
        </aside>

        <main className="flex min-w-0 flex-1 flex-col">
          <div className="min-h-0 flex-1 overflow-auto p-3">
            {!turns.length ? (
              <EmptyState icon={<Bot />} title="Start a conversation">
                Pick one or more models on the left, paste a request or describe what you are testing, and send. Each model keeps its own thread, so follow-ups go to every selected model.
              </EmptyState>
            ) : (
              <div className="flex flex-col gap-4">
                {turns.map((t) => (
                  <section key={t.id} className="flex flex-col gap-2">
                    <div className="ml-auto max-w-3xl whitespace-pre-wrap rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-[12.5px]">{t.user}</div>
                    <div className="grid gap-2" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 320px), 1fr))' }}>
                      {columns.filter((k) => k in t.replies).map((k) => (
                        <Reply key={k} k={k} r={t.replies[k]} onCopy={copy} onRetry={() => retry(t, k)} busy={busy} />
                      ))}
                    </div>
                  </section>
                ))}
                <div ref={bottom} />
              </div>
            )}
          </div>

          <div className="shrink-0 border-t border-line bg-panel p-2">
            {showContext && (
              <Textarea className="mb-2 min-h-28" value={context} onChange={(e) => setContext(e.target.value)}
                placeholder="Paste a raw HTTP request/response, JS snippet, error message… (appended to your message)" spellCheck={false} />
            )}
            <div className="flex items-end gap-2">
              <Button size="icon" variant={showContext || context ? 'secondary' : 'ghost'} title="Attach context" onClick={() => setShowContext((v) => !v)}><Paperclip /></Button>
              <Textarea className="min-h-10 flex-1 font-sans text-[12.5px]" rows={2} value={prompt} onChange={(e) => setPrompt(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); send() } }}
                placeholder={active.length ? `Ask ${active.length} model${active.length > 1 ? 's' : ''}… (Ctrl+Enter to send)` : 'Select at least one model'} />
              {busy
                ? <Button variant="danger" onClick={() => abort.current?.abort()}><Square />Stop</Button>
                : <Button onClick={send} disabled={!prompt.trim() || !active.length}><Send />Send</Button>}
            </div>
          </div>
        </main>
      </div>
    </>
  )
}

function ProviderModels({ p, selected, toggle }: { p: AiProvider; selected: string[]; toggle: (k: string) => void }) {
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-1.5">
        <span className="text-[12px] font-medium">{p.name}</span>
        {p.local && <Badge tone="ok">local</Badge>}
      </div>
      {p.error && <p className="text-[11px] text-bad">{p.error}</p>}
      {!p.models.length && !p.error && <p className="text-[11px] text-faint">No models found</p>}
      <div className="flex max-h-48 flex-col overflow-auto">
        {p.models.map((m) => {
          const k = keyOf({ provider: p.id, model: m })
          return (
            <label key={m} className="flex cursor-pointer items-center gap-2 rounded px-1 py-0.5 text-[11.5px] hover:bg-elevated">
              <input type="checkbox" className="accent-[var(--color-accent,#2dd4bf)]" checked={selected.includes(k)} onChange={() => toggle(k)} />
              <span className="truncate font-mono" title={m}>{m}</span>
            </label>
          )
        })}
      </div>
    </div>
  )
}

function Reply({ k, r, onCopy, onRetry, busy }: { k: string; r: AiResult | 'pending'; onCopy: (t: string) => void; onRetry: () => void; busy: boolean }) {
  const { provider, model } = fromKey(k)
  return (
    <div className={cn('flex min-w-0 flex-col rounded-lg border bg-panel', r !== 'pending' && r.error ? 'border-bad/40' : 'border-line')}>
      <div className="flex h-8 items-center gap-2 border-b border-line px-2">
        <Badge tone="accent">{provider}</Badge>
        <span className="truncate font-mono text-[11px] text-muted" title={model}>{model}</span>
        <div className="ml-auto flex items-center gap-1">
          {r !== 'pending' && (
            <>
              <span className="text-[10.5px] text-faint">
                {(r.duration_ms / 1000).toFixed(1)}s{r.usage ? ` · ${r.usage.input_tokens}→${r.usage.output_tokens} tok` : ''}
              </span>
              {r.content && <Button size="icon" variant="ghost" title="Copy" onClick={() => onCopy(r.content)}><Copy /></Button>}
              <Button size="icon" variant="ghost" title="Retry this model" onClick={onRetry} disabled={busy}><RefreshCw /></Button>
            </>
          )}
        </div>
      </div>
      <div className="max-h-[60vh] overflow-auto px-3 py-2 text-[12.5px]">
        {r === 'pending' ? <Spinner /> : r.error ? <p className="text-bad">{r.error}</p> : <Rendered text={r.content} />}
        {r !== 'pending' && r.stop_reason && !['stop', 'end_turn'].includes(r.stop_reason) && (
          <p className="mt-2 text-[11px] text-warn">Stopped: {r.stop_reason}</p>
        )}
      </div>
    </div>
  )
}

/** Plain text with fenced code blocks shown as copyable monospace panes. */
function Rendered({ text }: { text: string }) {
  const parts = text.split(/```[^\n]*\n?/)
  return (
    <div className="flex flex-col gap-2">
      {parts.map((p, i) => (i % 2 === 1
        ? <pre key={i} className="overflow-auto rounded border border-line bg-panel-2 p-2 font-mono text-[11.5px]">{p.replace(/\n$/, '')}</pre>
        : p.trim() && <p key={i} className="whitespace-pre-wrap leading-relaxed">{p.trim()}</p>))}
    </div>
  )
}

function NoProviders() {
  return (
    <div className="rounded border border-line bg-panel-2 p-2 text-[11.5px] text-muted">
      <p className="mb-1 font-medium text-fg">No AI providers configured</p>
      Set one or more in <code>.env</code> and restart the API:
      <pre className="mt-1 whitespace-pre-wrap font-mono text-[10.5px] text-faint">{`WSW_AI_OLLAMA_URL=http://127.0.0.1:11434
WSW_AI_OPENAI_API_KEY=…
WSW_AI_ANTHROPIC_API_KEY=…
WSW_AI_OPENROUTER_API_KEY=…
WSW_AI_CUSTOM_BASE_URL=http://127.0.0.1:1234/v1`}</pre>
    </div>
  )
}
