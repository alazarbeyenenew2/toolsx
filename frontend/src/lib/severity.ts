import type { FindingStatus, Severity } from './types'

export const SEVERITIES: { value: Severity; label: string; cls: string }[] = [
  { value: 'critical', label: 'Critical', cls: 'bg-red-900/70 text-red-100 border-red-700/60' },
  { value: 'high', label: 'High', cls: 'bg-orange-600/25 text-orange-300 border-orange-500/40' },
  { value: 'medium', label: 'Medium', cls: 'bg-amber-500/20 text-amber-300 border-amber-500/40' },
  { value: 'low', label: 'Low', cls: 'bg-blue-500/20 text-blue-300 border-blue-500/40' },
  { value: 'info', label: 'Info', cls: 'bg-slate-500/20 text-slate-300 border-slate-500/40' },
]

export const STATUSES: { value: FindingStatus; label: string }[] = [
  { value: 'open', label: 'Open' },
  { value: 'confirmed', label: 'Confirmed' },
  { value: 'fixed', label: 'Fixed' },
  { value: 'accepted', label: 'Risk accepted' },
  { value: 'false_positive', label: 'False positive (excluded)' },
]

export function severityForScore(s: number): Severity {
  if (s >= 9) return 'critical'
  if (s >= 7) return 'high'
  if (s >= 4) return 'medium'
  if (s > 0) return 'low'
  return 'info'
}
