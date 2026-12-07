import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Copy, KeyRound, ShieldAlert } from 'lucide-react'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { Button, Input, Select } from '@/components/ui'
import { SeverityPill } from '@/components/report/severity'
import { PageHeader } from './common'
import { analyzeJwt, craftAlgConfusion, craftNone, decodeJwt, fmtTime, signHS, verifyHS, type DecodedJwt } from '@/lib/jwt'

const SAMPLE = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'

function Section({ title, children, icon }: { title: string; children: React.ReactNode; icon?: React.ReactNode }) {
  return (
    <section className="rounded border border-line bg-panel">
      <div className="flex items-center gap-1.5 border-b border-line bg-panel-2 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted">{icon}{title}</div>
      <div className="p-3">{children}</div>
    </section>
  )
}

export function JwtPage() {
  const notify = useAppStore((s) => s.notify)
  const [token, setToken] = useState('')
  const [headerText, setHeaderText] = useState('')
  const [payloadText, setPayloadText] = useState('')
  const [alg, setAlg] = useState('HS256')
  const [secret, setSecret] = useState('')
  const [pubKey, setPubKey] = useState('')
  const [output, setOutput] = useState('')
  const [verifyMsg, setVerifyMsg] = useState('')
  const [wordlistId, setWordlistId] = useState('')

  const decoded = useMemo(() => (token.trim() ? decodeJwt(token) : null), [token])
  const ok = decoded && !('error' in decoded) ? (decoded as DecodedJwt) : null
  const findings = useMemo(() => (ok ? analyzeJwt(ok) : []), [ok])

  // Seed the editable header/payload from a freshly decoded token.
  useEffect(() => { if (ok) { setHeaderText(ok.headerText); setPayloadText(ok.payloadText); if (ok.alg) setAlg(ok.alg) } }, [ok])

  const wordlists = useQuery({ queryKey: ['wordlists'], queryFn: () => api.listWordlists() })
  const copy = (t: string) => { navigator.clipboard?.writeText(t); notify({ text: 'Copied', tone: 'ok' }) }

  const crack = useMutation({ mutationFn: () => api.crackJwt({ token, wordlist_id: wordlistId || undefined }) })

  const sign = async () => {
    try { const t = await signHS(headerText, payloadText, alg, secret); setOutput(t); notify({ text: 'Signed', tone: 'ok' }) }
    catch (e) { notify({ text: (e as Error).message, tone: 'bad' }) }
  }
  const doVerify = async () => {
    try { setVerifyMsg((await verifyHS(token, secret)) ? '✓ signature valid for this secret' : '✗ signature does not match') }
    catch (e) { setVerifyMsg((e as Error).message) }
  }
  const none = () => { try { setOutput(craftNone(headerText, payloadText)) } catch (e) { notify({ text: (e as Error).message, tone: 'bad' }) } }
  const confuse = async () => {
    try { setOutput(await craftAlgConfusion(headerText, payloadText, pubKey)); notify({ text: 'Crafted RS→HS token', tone: 'ok' }) }
    catch (e) { notify({ text: (e as Error).message, tone: 'bad' }) }
  }

  const isHS = alg.toUpperCase().startsWith('HS')
  const claims = ok ? (['iat', 'nbf', 'exp'] as const).filter((k) => ok.payload[k] !== undefined) : []

  return (
    <>
      <PageHeader title="JWT" subtitle="Decode, edit, re-sign and test JSON Web Tokens for weaknesses"
        actions={<Button size="sm" variant="ghost" onClick={() => setToken(SAMPLE)}>Load sample</Button>} />
      <div className="grid min-h-0 flex-1 gap-3 overflow-auto p-3 lg:grid-cols-2">
        <div className="flex flex-col gap-3">
          <Section title="Token">
            <textarea className="min-h-24 w-full rounded border border-line-strong bg-panel px-2 py-1.5 font-mono text-[11.5px] focus:border-accent focus:outline-none"
              value={token} onChange={(e) => { setToken(e.target.value); setVerifyMsg('') }} placeholder="Paste a JWT (eyJ…)…" spellCheck={false} />
            {decoded && 'error' in decoded && <p className="mt-1 text-[12px] text-bad">{decoded.error}</p>}
          </Section>

          {ok && (
            <>
              <Section title="Header">
                <textarea className="min-h-20 w-full rounded border border-line-strong bg-panel px-2 py-1.5 font-mono text-[11.5px] focus:border-accent focus:outline-none"
                  value={headerText} onChange={(e) => setHeaderText(e.target.value)} spellCheck={false} />
              </Section>
              <Section title="Payload (claims)">
                <textarea className="min-h-32 w-full rounded border border-line-strong bg-panel px-2 py-1.5 font-mono text-[11.5px] focus:border-accent focus:outline-none"
                  value={payloadText} onChange={(e) => setPayloadText(e.target.value)} spellCheck={false} />
                {claims.length > 0 && (
                  <table className="mt-2 text-[11.5px]">
                    <tbody>
                      {claims.map((k) => (
                        <tr key={k}><td className="pr-3 font-mono text-accent/90">{k}</td><td className="font-mono text-muted">{fmtTime(ok.payload[k])}</td></tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Section>
            </>
          )}
        </div>

        <div className="flex flex-col gap-3">
          {ok && (
            <Section title="Weakness analysis" icon={<ShieldAlert className="size-3.5" />}>
              <ul className="flex flex-col gap-2">
                {findings.map((f, i) => (
                  <li key={i} className="flex gap-2">
                    <SeverityPill severity={f.severity} />
                    <div><p className="text-[12px] font-medium">{f.title}</p><p className="text-[11.5px] text-muted">{f.detail}</p></div>
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {ok && isHS && (
            <Section title="HMAC secret cracker" icon={<KeyRound className="size-3.5" />}>
              <div className="flex flex-wrap items-center gap-2">
                <Select className="h-7 w-48 text-[11.5px]" value={wordlistId} onChange={(e) => setWordlistId(e.target.value)} aria-label="Wordlist">
                  <option value="">Built-in common secrets</option>
                  {wordlists.data?.map((w) => <option key={w.id} value={w.id}>+ {w.name} ({w.entry_count})</option>)}
                </Select>
                <Button size="sm" loading={crack.isPending} onClick={() => crack.mutate()}>Crack secret</Button>
              </div>
              {crack.data && (
                crack.data.cracked
                  ? <p className="mt-2 rounded border border-bad/30 bg-bad/10 px-2 py-1 text-[12px] text-bad">
                      Secret found after {crack.data.tried} tries: <span className="font-mono font-semibold">{crack.data.secret || '(empty)'}</span>
                      <Button size="xs" variant="ghost" className="ml-2" onClick={() => setSecret(crack.data!.secret)}>Use it</Button>
                    </p>
                  : <p className="mt-2 text-[12px] text-muted">No match in {crack.data.tried} candidates ({crack.data.builtin_count} built-in{crack.data.wordlist_count ? ` + ${crack.data.wordlist_count} wordlist` : ''}). Try a larger wordlist.</p>
              )}
              {crack.error && <p className="mt-2 text-[12px] text-bad">{(crack.error as Error).message}</p>}
            </Section>
          )}

          <Section title="Sign / re-sign">
            <div className="flex flex-wrap items-end gap-2">
              <label className="flex flex-col gap-1"><span className="text-[10.5px] uppercase tracking-wider text-faint">Algorithm</span>
                <Select className="h-7 w-28 text-[11.5px]" value={alg} onChange={(e) => setAlg(e.target.value)}>
                  {['HS256', 'HS384', 'HS512'].map((a) => <option key={a} value={a}>{a}</option>)}
                </Select>
              </label>
              <label className="flex flex-1 flex-col gap-1"><span className="text-[10.5px] uppercase tracking-wider text-faint">Secret</span>
                <Input className="h-7 font-mono" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="HMAC secret" />
              </label>
              <Button size="sm" onClick={sign}>Sign</Button>
              <Button size="sm" variant="secondary" disabled={!token} onClick={doVerify}>Verify</Button>
            </div>
            {verifyMsg && <p className="mt-2 text-[12px] text-muted">{verifyMsg}</p>}
          </Section>

          <Section title="Craft attack token">
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="secondary" disabled={!ok} onClick={none}>alg = none</Button>
              <Button size="sm" variant="secondary" disabled={!ok || !pubKey.trim()} onClick={confuse}>RS→HS confusion</Button>
            </div>
            <textarea className="mt-2 min-h-16 w-full rounded border border-line-strong bg-panel px-2 py-1 font-mono text-[11px] focus:border-accent focus:outline-none"
              value={pubKey} onChange={(e) => setPubKey(e.target.value)} placeholder="RSA public key (PEM) — used as the HMAC secret for RS→HS confusion" spellCheck={false} />
          </Section>

          {output && (
            <Section title="Output token">
              <div className="flex items-start gap-2">
                <pre className="min-h-0 flex-1 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ok">{output}</pre>
                <Button size="icon" variant="ghost" onClick={() => copy(output)} aria-label="Copy token"><Copy /></Button>
              </div>
            </Section>
          )}
        </div>
      </div>
    </>
  )
}
