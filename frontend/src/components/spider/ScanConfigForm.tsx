import { useEffect, useMemo, useState } from 'react'
import { useAppStore } from '@/store/app'
import { Eraser, FileUp, List, Plus, Rocket, Rows3, ShieldAlert, Trash2 } from 'lucide-react'
import { Button, Field, Input, Select, Switch, Textarea } from '@/components/ui'
import { useProject, useScanActions, useSpiderDefaults, useWordlists } from '@/lib/queries'
import { WordlistDialog } from './WordlistManager'
import { formatNumber } from '@/lib/utils'
import { MAX_TARGETS, buildConfig, validateTargets, fromDefaults, isPrivateHost, targetHost, type FormState } from '@/lib/scanConfig'
import type { AuthConfig } from '@/lib/types'

export function ScanConfigForm({ projectId }: { projectId: string }) {
  const defaults = useSpiderDefaults()
  const project = useProject(projectId)
  const { start } = useScanActions()
  // The draft lives in the app store so it survives navigating away.
  const form = useAppStore((s) => s.spiderDrafts[projectId]) as FormState | undefined
  const saveDraft = useAppStore((s) => s.setSpiderDraft)
  const setForm = (f: FormState) => saveDraft(projectId, f)
  const [error, setError] = useState('')
  const [started, setStarted] = useState('')
  // Long target lists (e.g. from subdomain discovery) are easier to edit as text.
  const [listMode, setListMode] = useState(false)
  const [wlOpen, setWlOpen] = useState(false)
  const wordlists = useWordlists()

  const suggestedTarget = useMemo(() => {
    const s = project.data?.scopes?.[0]
    return s ? `https://${s.allowed_host}/` : ''
  }, [project.data])

  useEffect(() => {
    // Initialise once per project; drafts from older versions lack targets.
    if (defaults.data && (!form || !Array.isArray(form.targets))) {
      saveDraft(projectId, { ...fromDefaults(defaults.data.defaults, suggestedTarget), ...(form ?? {}), targets: [suggestedTarget] })
    }
  }, [defaults.data, form, suggestedTarget, projectId, saveDraft])

  if (defaults.error) return <p className="p-3 text-[12px] text-bad">Failed to load defaults: {defaults.error.message}</p>
  if (!form || !Array.isArray(form.targets) || !defaults.data) return <p className="p-3 text-[12px] text-muted">Loading configuration…</p>

  const limits = defaults.data.limits
  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setForm({ ...form, [k]: v })
  // Lab targets (private IPs, localhost) need private scanning; switch it on
  // automatically when the server permits it.
  const setTargets = (targets: string[]) => {
    const priv = targets.some((t) => isPrivateHost(targetHost(t)))
    setForm({ ...form, targets, allow_private_networks: priv && defaults.data!.allow_private_networks ? true : form.allow_private_networks })
  }
  const privateTarget = form.targets.some((t) => isPrivateHost(targetHost(t)))
  const setAuth = (patch: Partial<AuthConfig>) => setForm({ ...form, auth: { ...form.auth, ...patch } })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setStarted('')
    const req = buildConfig(form)
    if (typeof req === 'string') {
      setError(req)
      return
    }
    start.mutate({ projectId, targets: req.targets, cfg: req.config }, {
      onSuccess: (r) => {
        const queued = r.items.filter((x) => x.status === 'queued').length
        setStarted(`${r.items.length} scan${r.items.length === 1 ? '' : 's'} created${queued ? `, ${queued} queued` : ''}${r.error ? ` — ${r.error}` : ''}`)
      },
      onError: (err) => setError(err.message),
    })
  }

  const scopes = project.data?.scopes ?? []
  // Count what will actually be scanned: bare domains normalised, duplicates dropped.
  const checked = validateTargets(form.targets)
  const uniqueCount = Array.isArray(checked) ? checked.length : form.targets.filter((t) => t.trim()).length

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4 p-3">
      <section className="flex flex-col gap-3">
        <h4 className="text-[11px] font-semibold uppercase tracking-wider text-muted">Target</h4>
        {(() => {
          const count = uniqueCount
          const asList = listMode || form.targets.length > 12
          return (
            <Field label={`Targets (${count}${count > MAX_TARGETS ? ` — max ${MAX_TARGETS}` : ''})`}
              hint={(scopes.length ? `Must be within project scope: ${scopes.map((s) => (s.scope_type === 'subdomains' ? '*.' : '') + s.allowed_host).join(', ')}. ` : '')
                + 'URLs or bare domains (https:// is assumed), one per line. Each target becomes its own scan with the settings below; extra scans wait in a queue.'}>
              <div className="flex flex-col gap-1.5">
                <div className="flex gap-1">
                  <Button type="button" size="xs" variant="ghost" onClick={() => setListMode(!asList)} disabled={!listMode && form.targets.length > 12}
                    title={asList ? 'Edit targets one per row' : 'Edit targets as a text list'}>
                    {asList ? <><Rows3 />One per row</> : <><List />Edit as list</>}
                  </Button>
                  <Button type="button" size="xs" variant="ghost" disabled={count === 0} onClick={() => { setTargets(['']); setListMode(false) }}>
                    <Eraser />Clear
                  </Button>
                </div>
                {asList ? (
                  <Textarea rows={Math.min(14, Math.max(4, form.targets.length + 1))} className="font-mono text-[11.5px]" aria-label="Target list"
                    placeholder={'https://app.example.com/\napi.example.com\nshop.example.com:8443'}
                    value={form.targets.join('\n')}
                    onChange={(e) => setTargets(e.target.value.split(/\r?\n/))} />
                ) : (
                  <>
                    {form.targets.map((t, i) => (
                      <div key={i} className="flex gap-1.5">
                        <Input value={t} placeholder="https://app.example.com/ or app.example.com" aria-label={`Target URL ${i + 1}`} className="font-mono"
                          autoFocus={i === 0 && !t}
                          onChange={(e) => setTargets(form.targets.map((x, j) => (j === i ? e.target.value : x)))}
                          onPaste={(e) => {
                            // Pasting several lines adds one target per line.
                            const lines = e.clipboardData.getData('text').split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
                            if (lines.length > 1) {
                              e.preventDefault()
                              setTargets([...form.targets.slice(0, i), ...lines, ...form.targets.slice(i + 1)].filter((x, _j, arr) => x || arr.length === 1))
                            }
                          }} />
                        <Button type="button" variant="ghost" size="icon" aria-label={`Remove target ${i + 1}`} disabled={form.targets.length === 1}
                          onClick={() => setTargets(form.targets.filter((_, j) => j !== i))}>
                          <Trash2 />
                        </Button>
                      </div>
                    ))}
                    <Button type="button" size="xs" variant="ghost" className="self-start" onClick={() => setTargets([...form.targets, ''])}>
                      <Plus /> Add target
                    </Button>
                  </>
                )}
              </div>
            </Field>
          )
        })()}
        <Field label="Additional allowed hosts" hint="Comma-separated. host, host:port or *.domain for subdomains. Project scope entries are added automatically.">
          <Input value={form.allowed_hosts} onChange={(e) => set('allowed_hosts', e.target.value)} placeholder="api.example.com, *.cdn.example.com" className="font-mono" />
        </Field>
      </section>

      <section className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <h4 className="col-span-full text-[11px] font-semibold uppercase tracking-wider text-muted">Limits</h4>
        <Field label="Max depth"><Input type="number" min={1} max={limits.max_depth} value={form.max_depth} onChange={(e) => set('max_depth', e.target.value)} /></Field>
        <Field label="Max URLs"><Input type="number" min={1} max={limits.max_urls} value={form.max_urls} onChange={(e) => set('max_urls', e.target.value)} /></Field>
        <Field label="Workers"><Input type="number" min={1} max={limits.workers} value={form.workers} onChange={(e) => set('workers', e.target.value)} /></Field>
        <Field label="Requests / sec" hint="0 = unlimited"><Input type="number" min={0} max={limits.requests_per_second} step="0.5" value={form.requests_per_second} onChange={(e) => set('requests_per_second', e.target.value)} /></Field>
        <Field label="Timeout (s)"><Input type="number" min={1} max={300} value={form.timeout_seconds} onChange={(e) => set('timeout_seconds', e.target.value)} /></Field>
        <Field label="Max response (KB)"><Input type="number" min={1} value={form.max_response_kb} onChange={(e) => set('max_response_kb', e.target.value)} /></Field>
        <Field label="Query variants / path" hint="Stops infinite URL spaces"><Input type="number" min={1} value={form.max_query_variants} onChange={(e) => set('max_query_variants', e.target.value)} /></Field>
        <Field label="Query normalization">
          <Select value={form.query_strategy} onChange={(e) => set('query_strategy', e.target.value as FormState['query_strategy'])}>
            <option value="sort">Sort parameters</option>
            <option value="preserve">Preserve order</option>
            <option value="ignore_values">Ignore values</option>
          </Select>
        </Field>
      </section>

      <section className="grid grid-cols-1 gap-x-6 gap-y-1 md:grid-cols-2">
        <h4 className="col-span-full mb-1 text-[11px] font-semibold uppercase tracking-wider text-muted">Behaviour</h4>
        <Switch checked={form.follow_redirects} onChange={(v) => set('follow_redirects', v)} label="Follow redirects" hint="Targets are re-checked against scope" />
        <Switch checked={form.respect_robots} onChange={(v) => set('respect_robots', v)} label="Respect robots.txt" hint="Disallowed paths are recorded, not fetched" />
        <Switch checked={form.fetch_sitemap} onChange={(v) => set('fetch_sitemap', v)} label="Fetch sitemap.xml" />
        <Switch checked={form.verify_js_endpoints} onChange={(v) => set('verify_js_endpoints', v)} label="Verify JavaScript endpoints" hint="GET only; inferred POST/PUT/DELETE are never sent" />
        <Switch
          checked={form.allow_private_networks}
          onChange={(v) => set('allow_private_networks', v)}
          disabled={!defaults.data.allow_private_networks}
          label="Allow private / loopback targets"
          hint={!defaults.data.allow_private_networks
            ? 'Disabled by server policy (set WSW_SPIDER_ALLOW_PRIVATE_NETWORKS=true)'
            : privateTarget ? 'Required: the target is a private/lab address' : 'For testing internal or local applications'}
        />
      </section>

      <section className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <h4 className="col-span-full flex items-center text-[11px] font-semibold uppercase tracking-wider text-muted">
          Content discovery (wordlist)
          <Button type="button" size="xs" variant="ghost" className="ml-auto normal-case tracking-normal" onClick={() => setWlOpen(true)}><FileUp /> Import / manage</Button>
        </h4>
        <Field label="Wordlist" hint={form.wordlist_id
          ? 'Each entry is requested with GET relative to the target directory and counts towards Max URLs. Misses (404 / soft-404) are not stored.'
          : 'Optional: probe for unlinked paths (admin panels, backups, APIs).'}>
          <Select value={form.wordlist_id} onChange={(e) => set('wordlist_id', e.target.value)} aria-label="Wordlist">
            <option value="">None</option>
            {wordlists.data?.map((w) => <option key={w.id} value={w.id}>{w.name} ({formatNumber(w.entry_count)})</option>)}
          </Select>
        </Field>
        <Field label="Extensions" hint="Appended to entries that are not directories, e.g. .php, .bak">
          <Input value={form.wordlist_extensions} onChange={(e) => set('wordlist_extensions', e.target.value)} placeholder=".php, .bak, .json" className="font-mono" disabled={!form.wordlist_id} />
        </Field>
      </section>

      <section className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <h4 className="col-span-full text-[11px] font-semibold uppercase tracking-wider text-muted">Filters</h4>
        <Field label="Include patterns (regex)" hint="One per line. If set, only matching URLs are fetched."><Textarea rows={2} value={form.include} onChange={(e) => set('include', e.target.value)} placeholder="/app/" /></Field>
        <Field label="Exclude patterns (regex)" hint="Matching URLs are never fetched."><Textarea rows={2} value={form.exclude} onChange={(e) => set('exclude', e.target.value)} placeholder={'/logout\n\\.(zip|iso)$'} /></Field>
        <Field label="Ignored query parameters" hint="Removed before deduplication; '*' suffix = prefix match" className="md:col-span-2"><Input value={form.drop_params} onChange={(e) => set('drop_params', e.target.value)} placeholder="utm_*, fbclid" className="font-mono" /></Field>
      </section>

      <section className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <h4 className="col-span-full text-[11px] font-semibold uppercase tracking-wider text-muted">Request</h4>
        <Field label="User-Agent" className="md:col-span-2"><Input value={form.user_agent} onChange={(e) => set('user_agent', e.target.value)} className="font-mono" /></Field>
        <Field label="Custom headers" hint="One per line: Name: value"><Textarea rows={3} value={form.headers} onChange={(e) => set('headers', e.target.value)} placeholder="X-Test-Run: wsw" /></Field>
        <Field label="Cookies" hint="Sent as the Cookie header. Stored redacted."><Textarea rows={3} value={form.cookies} onChange={(e) => set('cookies', e.target.value)} placeholder="session=…; csrftoken=…" /></Field>
        <Field label="Authentication">
          <Select value={form.auth.type} onChange={(e) => setForm({ ...form, auth: { type: e.target.value as AuthConfig['type'] } })}>
            <option value="none">None</option>
            <option value="basic">HTTP Basic</option>
            <option value="bearer">Bearer token</option>
            <option value="header">Custom header</option>
          </Select>
        </Field>
        <div className="grid grid-cols-2 gap-2 self-end">
          {form.auth.type === 'basic' && (
            <>
              <Input placeholder="Username" value={form.auth.username ?? ''} onChange={(e) => setAuth({ username: e.target.value })} autoComplete="off" />
              <Input placeholder="Password" type="password" value={form.auth.password ?? ''} onChange={(e) => setAuth({ password: e.target.value })} autoComplete="new-password" />
            </>
          )}
          {form.auth.type === 'bearer' && (
            <Input className="col-span-2" placeholder="Token" type="password" value={form.auth.token ?? ''} onChange={(e) => setAuth({ token: e.target.value })} autoComplete="off" />
          )}
          {form.auth.type === 'header' && (
            <>
              <Input placeholder="Header name" value={form.auth.header_name ?? ''} onChange={(e) => setAuth({ header_name: e.target.value })} />
              <Input placeholder="Value" type="password" value={form.auth.header_value ?? ''} onChange={(e) => setAuth({ header_value: e.target.value })} autoComplete="off" />
            </>
          )}
        </div>
      </section>

      <div className="sticky bottom-0 -mx-3 flex items-center gap-3 border-t border-line bg-panel px-3 py-2.5">
        <p className="flex items-center gap-1.5 text-[11px] text-faint">
          <ShieldAlert className="size-3.5" /> Only scan targets you are authorised to test.
        </p>
        {error && <p className="text-[12px] text-bad" role="alert">{error}</p>}
        {started && !error && <p className="text-[12px] text-ok" role="status">{started}</p>}
        <Button type="submit" className="ml-auto" loading={start.isPending}>
          <Rocket /> {uniqueCount > 1 ? `Start ${uniqueCount} scans` : 'Start scan'}
        </Button>
      </div>
      <WordlistDialog open={wlOpen} onOpenChange={setWlOpen} wordlists={wordlists.data ?? []}
        onImported={(w) => setForm({ ...form, wordlist_id: w.id })} />
    </form>
  )
}
