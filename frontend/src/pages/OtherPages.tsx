import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { CheckCircle2, KeyRound, ShieldCheck, XCircle } from 'lucide-react'
import { api } from '@/lib/api'
import { useSpiderDefaults } from '@/lib/queries'
import { useAppStore } from '@/store/app'
import { Badge, Button, Card, CardHeader, Field, Input } from '@/components/ui'
import { PageHeader } from './common'

export function SettingsPage() {
  const token = useAppStore((s) => s.token)
  const setToken = useAppStore((s) => s.setToken)
  const [draft, setDraft] = useState(token)
  const health = useQuery({ queryKey: ['health'], queryFn: api.health, refetchInterval: 10000 })
  const defaults = useSpiderDefaults()

  return (
    <>
      <PageHeader title="Settings" />
      <div className="grid min-h-0 flex-1 grid-cols-1 content-start gap-3 overflow-auto p-3 xl:grid-cols-2">
        <Card>
          <CardHeader title="API access" icon={<KeyRound />} />
          <form className="flex flex-col gap-2 p-3" onSubmit={(e) => { e.preventDefault(); setToken(draft.trim()) }}>
            <Field label="API token" hint="Value of WSW_AUTH_TOKEN on the server. Stored in this browser's local storage only.">
              <Input type="password" value={draft} onChange={(e) => setDraft(e.target.value)} autoComplete="off" className="font-mono" />
            </Field>
            <div className="flex gap-2">
              <Button type="submit" size="sm">Save token</Button>
              <Button type="button" size="sm" variant="ghost" onClick={() => { setDraft(''); setToken('') }}>Sign out</Button>
            </div>
          </form>
        </Card>
        <Card>
          <CardHeader title="Server" icon={<ShieldCheck />} />
          <dl className="grid grid-cols-[200px_1fr] gap-y-1.5 p-3 text-[12px]">
            <dt className="text-muted">API</dt>
            <dd>{health.data ? <span className="flex items-center gap-1 text-ok"><CheckCircle2 className="size-3.5" /> reachable</span> : <span className="flex items-center gap-1 text-bad"><XCircle className="size-3.5" /> unreachable</span>}</dd>
            <dt className="text-muted">Database</dt>
            <dd>{health.data?.database ? <span className="text-ok">connected</span> : <span className="text-bad">unavailable</span>}</dd>
            <dt className="text-muted">Private network scanning</dt>
            <dd>{defaults.data ? (defaults.data.allow_private_networks ? <Badge tone="warn">allowed</Badge> : <Badge tone="ok">blocked</Badge>) : '—'}</dd>
            <dt className="text-muted">Require project scope</dt>
            <dd>{defaults.data ? String(defaults.data.require_project_scope) : '—'}</dd>
            <dt className="text-muted">Limits</dt>
            <dd className="font-mono text-[11px]">{defaults.data ? `workers ≤ ${defaults.data.limits.workers}, urls ≤ ${defaults.data.limits.max_urls}, depth ≤ ${defaults.data.limits.max_depth}, rps ≤ ${defaults.data.limits.requests_per_second}` : '—'}</dd>
          </dl>
          <p className="px-3 pb-3 text-[11px] text-faint">Server policy is configured through environment variables; see README.md.</p>
        </Card>
      </div>
    </>
  )
}

export function ConnectPage() {
  const setToken = useAppStore((s) => s.setToken)
  const authError = useAppStore((s) => s.authError)
  const [draft, setDraft] = useState('')
  return (
    <div className="flex h-full items-center justify-center p-4">
      <Card className="w-full max-w-sm p-5">
        <div className="mb-4 flex items-center gap-2">
          <ShieldCheck className="size-5 text-accent" />
          <h1 className="text-[15px] font-semibold">Web Security Workbench</h1>
        </div>
        <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); setToken(draft.trim()) }}>
          <Field label="API token" hint="Enter the WSW_AUTH_TOKEN configured on the server.">
            <Input type="password" value={draft} onChange={(e) => setDraft(e.target.value)} autoFocus autoComplete="off" className="font-mono" aria-label="API token" />
          </Field>
          {authError && <p className="text-[12px] text-bad" role="alert">The token was rejected. Check WSW_AUTH_TOKEN.</p>}
          <Button type="submit" disabled={!draft.trim()}>Connect</Button>
        </form>
      </Card>
    </div>
  )
}
