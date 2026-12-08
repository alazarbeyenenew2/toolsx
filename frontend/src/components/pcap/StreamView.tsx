// "Follow stream": the reassembled payload of one conversation, client data
// and server data interleaved in order, shown as text, hex or a raw dump.
import { useMemo, useState } from 'react'
import { Copy, Download } from 'lucide-react'
import { Button, ErrorState, Spinner } from '@/components/ui'
import { usePcapStream } from '@/lib/queries'
import { cn, formatBytes } from '@/lib/utils'
import type { PcapFlow } from '@/lib/pcapTypes'

function b64(s: string): Uint8Array {
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function asText(b: Uint8Array) {
  let s = ''
  for (const c of b) s += c === 10 || c === 13 || c === 9 || (c >= 32 && c < 127) ? String.fromCharCode(c) : '·'
  return s
}

function hexdump(b: Uint8Array, max = 64 * 1024) {
  const lines: string[] = []
  const n = Math.min(b.length, max)
  for (let off = 0; off < n; off += 16) {
    const row = b.subarray(off, Math.min(off + 16, n))
    const hex = Array.from(row, (x) => x.toString(16).padStart(2, '0')).join(' ')
    const asc = Array.from(row, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('')
    lines.push(`${off.toString(16).padStart(8, '0')}  ${hex.padEnd(47)}  ${asc}`)
  }
  if (b.length > max) lines.push(`… ${b.length - max} more bytes`)
  return lines.join('\n')
}

export function StreamView({ captureId, flow }: { captureId: string; flow: PcapFlow }) {
  const q = usePcapStream(captureId, flow.id)
  const [mode, setMode] = useState<'text' | 'hex'>('text')
  const [dir, setDir] = useState<'both' | 'c' | 's'>('both')
  const chunks = useMemo(() => (q.data?.chunks ?? []).map((c) => ({ ...c, bytes: b64(c.data) })), [q.data])

  if (q.isLoading) return <div className="p-4"><Spinner /></div>
  if (q.error) return <ErrorState error={q.error} />
  const shown = chunks.filter((c) => dir === 'both' || (dir === 'c' ? c.dir === 0 : c.dir === 1))
  const all = () => shown.map((c) => asText(c.bytes)).join('')

  const download = () => {
    const parts = shown.map((c) => c.bytes)
    const blob = new Blob(parts as BlobPart[], { type: 'application/octet-stream' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `stream-${flow.id}.bin`
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 1000)
  }

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-3 py-1.5 text-[11.5px]">
        <span className="text-[#f87171]">client → {formatBytes(q.data?.bytes_ab ?? 0)}</span>
        <span className="text-[#60a5fa]">server → {formatBytes(q.data?.bytes_ba ?? 0)}</span>
        {q.data?.gaps ? <span className="text-warn">{q.data.gaps} gap(s) — bytes missing from capture</span> : null}
        {q.data?.truncated && <span className="text-warn">truncated at 4 MB</span>}
        <div className="ml-auto flex items-center gap-1">
          {(['both', 'c', 's'] as const).map((d) => (
            <Button key={d} size="xs" variant={dir === d ? 'secondary' : 'ghost'} onClick={() => setDir(d)}>{d === 'both' ? 'Both' : d === 'c' ? 'Client only' : 'Server only'}</Button>
          ))}
          <span className="mx-1 h-4 w-px bg-line" />
          <Button size="xs" variant={mode === 'text' ? 'secondary' : 'ghost'} onClick={() => setMode('text')}>Text</Button>
          <Button size="xs" variant={mode === 'hex' ? 'secondary' : 'ghost'} onClick={() => setMode('hex')}>Hex</Button>
          <Button size="xs" variant="ghost" title="Copy as text" onClick={() => navigator.clipboard.writeText(all())}><Copy /></Button>
          <Button size="xs" variant="ghost" title="Download raw bytes" onClick={download}><Download /></Button>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto p-3 font-mono text-[11.5px] leading-[1.45]">
        {shown.length === 0 ? (
          <p className="text-muted">This conversation carried no payload{flow.proto !== 'TCP' && flow.proto !== 'UDP' ? ' (stream follow works for TCP and UDP)' : ''}.</p>
        ) : shown.map((c, i) => (
          <div key={i} className={cn('mb-1 whitespace-pre-wrap break-all rounded px-2 py-1', c.dir === 0 ? 'bg-[#f87171]/8 text-[#fca5a5]' : 'bg-[#60a5fa]/8 text-[#93c5fd]')}>
            <div className="mb-0.5 text-[10px] text-faint">{c.dir === 0 ? '▶ client' : '◀ server'} · frame #{c.pkt} · {c.bytes.length} bytes</div>
            {mode === 'text' ? asText(c.bytes.subarray(0, 256 * 1024)) : hexdump(c.bytes)}
          </div>
        ))}
      </div>
    </div>
  )
}
