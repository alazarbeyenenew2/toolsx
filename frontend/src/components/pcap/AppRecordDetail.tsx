// Inline detail for a DNS / HTTP / TLS record in the "DNS · HTTP · TLS" tab:
// HTTP shows the reassembled request and response side by side, DNS and TLS
// show the decoded record plus the dissected packet — no need to jump to the
// Packets or Conversations tab.
import { useMemo, useState } from 'react'
import { Copy, ListTree, Waypoints, X } from 'lucide-react'
import { Badge, Button, ErrorState, Spinner } from '@/components/ui'
import { usePcapStream } from '@/lib/queries'
import { cn } from '@/lib/utils'
import type { PcapDNS, PcapHost, PcapHTTP, PcapPkt, PcapTLS } from '@/lib/pcapTypes'
import { PacketDetail } from './PacketList'
import { extractHttp } from './httpMessages'

export type AppSel =
  | { kind: 'dns'; rec: PcapDNS }
  | { kind: 'http'; rec: PcapHTTP }
  | { kind: 'tls'; rec: PcapTLS }

interface Props {
  captureId: string
  sel: AppSel
  hosts: PcapHost[]
  packets: PcapPkt[]
  onClose: () => void
  onPacket: (f: number) => void
  onFlow: (f: number) => void
}

export function AppRecordDetail({ captureId, sel, hosts, packets, onClose, onPacket, onFlow }: Props) {
  const addr = (i: number) => hosts[i]?.addr ?? '?'
  const rec = sel.rec
  const flow = 'flow' in rec ? rec.flow : -1
  const title =
    sel.kind === 'dns' ? <><span className="text-accent">DNS {sel.rec.type}</span> <span className="text-fg">{sel.rec.name}</span></>
      : sel.kind === 'http' ? <><span className="text-accent">{sel.rec.method}</span> <span className="text-fg">{sel.rec.host}{sel.rec.uri}</span></>
        : <><span className="text-accent">TLS</span> <span className="text-fg">{sel.rec.sni || '(no SNI)'}</span></>

  return (
    <div className="flex h-full min-h-0 flex-col bg-panel">
      <div className="flex shrink-0 items-center gap-2 border-b border-line px-3 py-1.5 text-[11.5px]">
        <span className="min-w-0 truncate font-mono">{title}</span>
        <span className="shrink-0 font-mono text-faint">{addr(rec.client)} → {addr(rec.server)} · frame #{rec.pkt}</span>
        <div className="ml-auto flex shrink-0 items-center gap-1">
          <Button size="xs" variant="ghost" onClick={() => onPacket(rec.pkt)}><ListTree /> Open in Packets</Button>
          {flow >= 0 && <Button size="xs" variant="ghost" onClick={() => onFlow(flow)}><Waypoints /> Full stream</Button>}
          <Button size="xs" variant="ghost" title="Close" onClick={onClose}><X /></Button>
        </div>
      </div>
      <div className="min-h-0 flex-1">
        {sel.kind === 'http' && <HttpDetail key={`${rec.pkt}`} captureId={captureId} rec={sel.rec} packets={packets} />}
        {sel.kind === 'dns' && <DnsDetail key={`${rec.pkt}`} captureId={captureId} rec={sel.rec} packets={packets} />}
        {sel.kind === 'tls' && <TlsDetail key={`${rec.pkt}`} captureId={captureId} rec={sel.rec} packets={packets} />}
      </div>
    </div>
  )
}

// --- HTTP -------------------------------------------------------------------

function HttpDetail({ captureId, rec, packets }: { captureId: string; rec: PcapHTTP; packets: PcapPkt[] }) {
  const q = usePcapStream(captureId, rec.flow)
  const [view, setView] = useState<'msg' | 'req-pkt' | 'resp-pkt'>('msg')
  const msgs = useMemo(() => (q.data ? extractHttp(q.data.chunks ?? [], rec) : null), [q.data, rec])
  const reqPkt = packets[rec.pkt - 1]
  const respPkt = rec.resp_pkt ? packets[rec.resp_pkt - 1] : undefined

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex shrink-0 items-center gap-1 border-b border-line px-3 py-1">
        <Button size="xs" variant={view === 'msg' ? 'secondary' : 'ghost'} onClick={() => setView('msg')}>Request & response</Button>
        {reqPkt && <Button size="xs" variant={view === 'req-pkt' ? 'secondary' : 'ghost'} onClick={() => setView('req-pkt')}>Request packet #{rec.pkt}</Button>}
        {respPkt && <Button size="xs" variant={view === 'resp-pkt' ? 'secondary' : 'ghost'} onClick={() => setView('resp-pkt')}>Response packet #{rec.resp_pkt}</Button>}
        <span className="ml-auto flex items-center gap-1.5 text-[11px] text-muted">
          {rec.status ? <Badge tone={rec.status < 300 ? 'ok' : rec.status < 400 ? 'redirect' : 'bad'}>{rec.status}</Badge> : <Badge tone="warn">no response</Badge>}
          {rec.latency_ms ? <span className="tabular">{rec.latency_ms.toFixed(1)} ms</span> : null}
        </span>
      </div>
      <div className="min-h-0 flex-1">
        {view === 'req-pkt' && reqPkt && <PacketDetail captureId={captureId} pkt={reqPkt} />}
        {view === 'resp-pkt' && respPkt && <PacketDetail captureId={captureId} pkt={respPkt} />}
        {view === 'msg' && (
          q.isLoading ? <div className="p-3"><Spinner /></div>
            : q.error ? <ErrorState error={q.error} />
              : (
                <div className="grid h-full grid-cols-1 md:grid-cols-2">
                  <MessagePane label="Request" tone="client" text={msgs?.req ?? ''} empty="Request payload not in capture." />
                  <MessagePane label="Response" tone="server" text={msgs?.resp ?? ''} empty="No response captured for this request." />
                </div>
              )
        )}
      </div>
    </div>
  )
}

const MAX_BODY = 128 * 1024

function MessagePane({ label, tone, text, empty }: { label: string; tone: 'client' | 'server'; text: string; empty: string }) {
  const split = text.search(/\r?\n\r?\n/)
  const head = split >= 0 ? text.slice(0, split) : text
  const body = split >= 0 ? text.slice(split).replace(/^\r?\n\r?\n/, '') : ''
  const [first, ...hdrs] = head.split(/\r?\n/)
  return (
    <div className="flex min-h-0 min-w-0 flex-col border-line md:[&:first-child]:border-r">
      <div className="flex shrink-0 items-center gap-2 border-b border-line px-3 py-1 text-[10.5px] font-semibold uppercase tracking-wider text-faint">
        <span className={tone === 'client' ? 'text-[#f87171]' : 'text-[#60a5fa]'}>{label}</span>
        {text && <span className="font-normal normal-case tracking-normal">{text.length.toLocaleString()} bytes</span>}
        {text && <Button size="xs" variant="ghost" className="ml-auto" title={`Copy ${label.toLowerCase()}`} onClick={() => navigator.clipboard.writeText(text)}><Copy /></Button>}
      </div>
      <div className="min-h-0 flex-1 overflow-auto p-3 font-mono text-[11.5px] leading-[1.5]">
        {!text ? <p className="font-sans text-muted">{empty}</p> : (
          <>
            <div className="whitespace-pre-wrap break-all text-fg">{first}</div>
            {hdrs.map((h, i) => {
              const c = h.indexOf(':')
              return (
                <div key={i} className="whitespace-pre-wrap break-all">
                  {c > 0 ? <><span className="text-accent">{h.slice(0, c)}</span><span className="text-muted">{h.slice(c)}</span></> : <span className="text-muted">{h}</span>}
                </div>
              )
            })}
            {body && (
              <div className={cn('mt-2 whitespace-pre-wrap break-all border-t border-line pt-2 text-muted')}>
                {body.length > MAX_BODY ? body.slice(0, MAX_BODY) + `\n… ${(body.length - MAX_BODY).toLocaleString()} more bytes` : body}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  )
}

// --- DNS / TLS --------------------------------------------------------------

function KV({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-3 gap-y-1 text-[11.5px]">
      {rows.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-faint">{k}</dt>
          <dd className="break-all font-mono text-fg">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

function SplitWithPacket({ summary, captureId, pkt }: { summary: React.ReactNode; captureId: string; pkt?: PcapPkt }) {
  return (
    <div className="grid h-full grid-cols-1 lg:grid-cols-[minmax(280px,0.8fr)_minmax(0,2fr)]">
      <div className="min-h-0 overflow-auto border-line p-3 lg:border-r">{summary}</div>
      <div className="min-h-0">
        {pkt ? <PacketDetail captureId={captureId} pkt={pkt} /> : <p className="p-3 text-[12px] text-muted">Packet not available.</p>}
      </div>
    </div>
  )
}

function DnsDetail({ captureId, rec, packets }: { captureId: string; rec: PcapDNS; packets: PcapPkt[] }) {
  const answers = rec.answers ?? []
  const summary = (
    <>
      <div className="mb-2 text-[10.5px] font-semibold uppercase tracking-wider text-[#f87171]">Query</div>
      <KV rows={[
        ['Name', rec.name],
        ['Type', rec.type],
        ['Transaction ID', `0x${rec.id.toString(16).padStart(4, '0')}`],
        ['Transport', rec.proto],
      ]} />
      <div className="mb-2 mt-4 flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-wider text-[#60a5fa]">
        Response
        {rec.rcode ? <Badge tone={rec.rcode === 'NOERROR' ? 'ok' : 'bad'}>{rec.rcode}</Badge> : <Badge tone="warn">no answer</Badge>}
        {rec.latency_ms ? <span className="font-normal normal-case tracking-normal text-muted">{rec.latency_ms.toFixed(1)} ms</span> : null}
      </div>
      {answers.length === 0 ? <p className="text-[11.5px] text-muted">{rec.rcode ? 'No answer records.' : 'No response captured.'}</p> : (
        <table className="w-full text-[11.5px]">
          <thead className="text-left text-[10px] uppercase tracking-wider text-faint"><tr><th className="py-0.5">Name</th><th>Type</th><th>TTL</th><th>Value</th></tr></thead>
          <tbody>
            {answers.map((a, i) => (
              <tr key={i} className="border-t border-line align-top">
                <td className="break-all py-0.5 pr-2 font-mono text-muted">{a.name}</td>
                <td className="pr-2 text-muted">{a.type}</td>
                <td className="tabular pr-2 text-faint">{a.ttl}</td>
                <td className="break-all font-mono text-fg">{a.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  )
  return <SplitWithPacket summary={summary} captureId={captureId} pkt={packets[rec.pkt - 1]} />
}

function TlsDetail({ captureId, rec, packets }: { captureId: string; rec: PcapTLS; packets: PcapPkt[] }) {
  const summary = (
    <>
      <div className="mb-2 text-[10.5px] font-semibold uppercase tracking-wider text-[#f87171]">ClientHello</div>
      <KV rows={[
        ['SNI', rec.sni || '(none)'],
        ['Offered', rec.offered],
        ['ALPN', (rec.alpn ?? []).join(', ')],
        ['JA3', rec.ja3_hash],
        ['JA3 string', <span className="text-[10.5px] text-muted">{rec.ja3}</span>],
      ]} />
      <div className="mb-2 mt-4 text-[10.5px] font-semibold uppercase tracking-wider text-[#60a5fa]">ServerHello</div>
      {rec.version || rec.cipher || rec.ja3s ? (
        <KV rows={[
          ['Version', <Badge tone={/1\.[01]|SSL/.test(rec.version ?? '') ? 'bad' : 'ok'}>{rec.version}</Badge>],
          ['Cipher', rec.cipher],
          ['JA3S', rec.ja3s],
        ]} />
      ) : <p className="text-[11.5px] text-muted">No ServerHello captured.</p>}
    </>
  )
  return <SplitWithPacket summary={summary} captureId={captureId} pkt={packets[rec.pkt - 1]} />
}

