import { CheckCircle2, CircleAlert, Compass, Flag } from 'lucide-react'
import { useAppStore } from '@/store/app'
import { StatusBadge } from '@/components/badges'
import { EmptyState } from '@/components/ui'

export function ActivityFeed({ scanId }: { scanId?: string }) {
  const all = useAppStore((s) => s.activity)
  const items = scanId ? all.filter((a) => !a.scanId || a.scanId === scanId) : all
  if (!items.length) {
    return <EmptyState title="No activity yet">Requests, discoveries and scan lifecycle events stream here in real time while a scan runs.</EmptyState>
  }
  return (
    <ul className="divide-y divide-line/60 font-mono text-[11px]" aria-live="polite">
      {items.map((a) => (
        <li key={a.id} className="flex items-center gap-2 px-3 py-1">
          <span className="w-16 shrink-0 text-faint tabular">{new Date(a.time).toLocaleTimeString()}</span>
          {a.kind === 'ok' && <StatusBadge status={a.status ?? null} />}
          {a.kind === 'fail' && <CircleAlert className="size-3.5 shrink-0 text-bad" />}
          {a.kind === 'discovered' && <Compass className="size-3.5 shrink-0 text-accent" />}
          {a.kind === 'lifecycle' && <Flag className="size-3.5 shrink-0 text-warn" />}
          <span className={`truncate ${a.kind === 'fail' ? 'text-bad' : a.kind === 'lifecycle' ? 'text-warn' : 'text-muted'}`} title={a.text}>
            {a.text}
          </span>
          {a.kind === 'ok' && a.status && a.status < 300 && <CheckCircle2 className="ml-auto size-3 shrink-0 text-ok/50" />}
        </li>
      ))}
    </ul>
  )
}
