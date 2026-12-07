import { useNavigate } from 'react-router-dom'
import { Crosshair, ListTree } from 'lucide-react'
import { useTargets } from '@/lib/queries'
import { useAppStore } from '@/store/app'
import { Button, Card, CardHeader, EmptyState, ErrorState, Skeleton } from '@/components/ui'
import { ScanStatusBadge } from '@/components/badges'
import { cn, formatNumber, relativeTime } from '@/lib/utils'

/** Every target URL scanned in the project, with its latest scan. */
export function TargetsPanel({ projectId }: { projectId: string }) {
  const targets = useTargets(projectId)
  const activeScanId = useAppStore((s) => s.activeScanId)
  const setActiveScan = useAppStore((s) => s.setActiveScan)
  const navigate = useNavigate()

  return (
    <Card className="flex max-h-72 min-h-0 flex-col">
      <CardHeader title={`Targets${targets.data ? ` (${targets.data.length})` : ''}`} icon={<Crosshair />}
        actions={<span className="text-[10.5px] text-faint">click to follow · stats on the right</span>} />
      <div className="min-h-0 flex-1 overflow-auto">
        {targets.error ? <ErrorState error={targets.error} retry={() => targets.refetch()} />
          : targets.isLoading ? <div className="space-y-1 p-2">{[0, 1].map((i) => <Skeleton key={i} className="h-8" />)}</div>
          : !targets.data?.length ? <EmptyState title="No targets scanned yet">Add one or more target URLs and start a scan.</EmptyState>
          : (
            <table className="w-full table-fixed text-[12px]">
              <tbody>
                {targets.data.map((t) => (
                  <tr key={t.target_url} onClick={() => setActiveScan(t.latest_scan_id)}
                    className={cn('cursor-pointer border-b border-line/60', t.latest_scan_id === activeScanId ? 'bg-accent/10' : 'hover:bg-panel-2')}>
                    <td className="w-24 px-3"><ScanStatusBadge status={t.latest_status} /></td>
                    <td className="px-2 py-1">
                      <div className="truncate font-mono text-[11.5px]" title={t.target_url}>{t.target_url}</div>
                      <div className="text-[10.5px] text-faint">
                        {formatNumber(t.endpoint_count)} endpoints · {t.scan_count} scan{t.scan_count === 1 ? '' : 's'} · {relativeTime(t.latest_at)}
                      </div>
                    </td>
                    <td className="w-24 px-2 text-right">
                      <Button size="xs" variant="ghost" onClick={(e) => { e.stopPropagation(); navigate(`/endpoints?target=${encodeURIComponent(t.target_url)}`) }}>
                        <ListTree /> Endpoints
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
      </div>
    </Card>
  )
}
