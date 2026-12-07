import { useScans } from '@/lib/queries'
import { useAppStore } from '@/store/app'
import { cn, relativeTime } from '@/lib/utils'
import { ScanStatusBadge } from '@/components/badges'
import { Skeleton } from '@/components/ui'

export function ScanHistory({ projectId }: { projectId: string }) {
  const scans = useScans(projectId)
  const activeScanId = useAppStore((s) => s.activeScanId)
  const setActiveScan = useAppStore((s) => s.setActiveScan)

  if (scans.isLoading) {
    return <div className="space-y-1.5 p-2.5">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-9" />)}</div>
  }
  if (scans.error) return <p className="px-2.5 text-[11.5px] text-bad">Failed to load scans</p>
  if (!scans.data?.length) return <p className="px-2.5 text-[11.5px] text-faint">No scans yet. Start one from the Spider page.</p>

  return (
    <ul className="min-h-0 flex-1 overflow-auto px-1.5 pb-2">
      {scans.data.map((s) => (
        <li key={s.id}>
          <button
            onClick={() => setActiveScan(s.id)}
            className={cn(
              'flex w-full flex-col gap-0.5 rounded-md px-2 py-1.5 text-left transition-colors',
              s.id === activeScanId ? 'bg-elevated' : 'hover:bg-panel-2',
            )}
          >
            <span className="flex items-center gap-2">
              <ScanStatusBadge status={s.status} />
              <span className="ml-auto text-[10.5px] text-faint">{relativeTime(s.created_at)}</span>
            </span>
            <span className="truncate font-mono text-[11px] text-muted">{s.target_url}</span>
            {s.statistics?.total_endpoints !== undefined && (
              <span className="text-[10.5px] text-faint">
                {s.statistics.total_endpoints} endpoints · {(s.statistics.completed_requests ?? 0) + (s.statistics.failed_requests ?? 0)} requests
              </span>
            )}
          </button>
        </li>
      ))}
    </ul>
  )
}
