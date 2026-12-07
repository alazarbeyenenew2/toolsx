import { cn } from '@/lib/utils'
import type { Severity } from '@/lib/types'
import { SEVERITIES } from '@/lib/severity'

export function SeverityPill({ severity, className }: { severity: Severity; className?: string }) {
  const s = SEVERITIES.find((x) => x.value === severity) ?? SEVERITIES[4]
  return <span className={cn('inline-flex h-5 shrink-0 items-center rounded border px-1.5 text-[10.5px] font-semibold uppercase tracking-wide', s.cls, className)}>{s.label}</span>
}
