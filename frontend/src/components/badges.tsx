import { Badge } from '@/components/ui'
import { statusTone } from '@/lib/utils'
import type { EndpointType, ScanStatus } from '@/lib/types'

export function StatusBadge({ status, error }: { status: number | null; error?: string }) {
  if (!status) {
    if (error) return <Badge tone="bad" title={error}>ERR</Badge>
    return <Badge tone="none">—</Badge>
  }
  return <Badge tone={statusTone(status)} className="tabular font-mono">{status}</Badge>
}

const typeTone: Record<EndpointType, 'accent' | 'info' | 'neutral' | 'warn' | 'redirect' | 'none'> = {
  api: 'accent',
  webpage: 'info',
  javascript: 'warn',
  css: 'redirect',
  image: 'neutral',
  document: 'neutral',
  static: 'neutral',
  other: 'none',
  unknown: 'none',
}

export function TypeBadge({ type, overridden }: { type: EndpointType; overridden?: boolean }) {
  return (
    <Badge tone={typeTone[type] ?? 'neutral'} title={overridden ? 'Manually overridden' : undefined}>
      {type}
      {overridden && <span className="opacity-70">*</span>}
    </Badge>
  )
}

const methodColor: Record<string, string> = {
  GET: 'text-ok',
  POST: 'text-warn',
  PUT: 'text-info',
  PATCH: 'text-redirect',
  DELETE: 'text-bad',
}

export function MethodLabel({ method, inferred }: { method: string; inferred?: boolean }) {
  return (
    <span className={`font-mono text-[11px] font-semibold ${methodColor[method] ?? 'text-muted'}`} title={inferred ? 'Method inferred from code/spec — not sent automatically' : undefined}>
      {method}
      {inferred && <span className="ml-0.5 text-faint">?</span>}
    </span>
  )
}

const scanTone: Record<ScanStatus, 'ok' | 'warn' | 'bad' | 'info' | 'neutral' | 'accent'> = {
  pending: 'neutral',
  queued: 'info',
  running: 'accent',
  paused: 'warn',
  completed: 'ok',
  stopped: 'neutral',
  failed: 'bad',
  interrupted: 'warn',
}

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  return (
    <Badge tone={scanTone[status]}>
      {status === 'running' && <span className="pulse-dot inline-block size-1.5 rounded-full bg-accent" />}
      {status}
    </Badge>
  )
}
