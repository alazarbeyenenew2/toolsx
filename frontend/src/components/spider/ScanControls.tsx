import { Pause, Play, Square } from 'lucide-react'
import { Button } from '@/components/ui'
import { ScanStatusBadge } from '@/components/badges'
import { useScan, useScanActions } from '@/lib/queries'
import { useAppStore } from '@/store/app'
import type { ScanStatus } from '@/lib/types'

/** Pause / resume / stop for the selected scan. */
export function ScanControls({ scanId }: { scanId: string }) {
  const scan = useScan(scanId)
  const actions = useScanActions()
  const live = useAppStore((s) => (scanId ? s.liveStats[scanId] : undefined))

  if (!scanId) {
    return <div className="border-t border-line px-2.5 py-2 text-[11.5px] text-faint">No scan selected</div>
  }
  const s = scan.data
  const status: ScanStatus = s?.status ?? 'pending'
  const isLive = !!s?.live
  const busy = actions.pause.isPending || actions.resume.isPending || actions.stop.isPending
  const err = actions.pause.error ?? actions.resume.error ?? actions.stop.error

  return (
    <div className="border-t border-line p-2.5">
      <div className="mb-1.5 flex items-center gap-2">
        <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Active scan</span>
        <span className="ml-auto">{s && <ScanStatusBadge status={status} />}</span>
      </div>
      <p className="mb-2 truncate font-mono text-[11px] text-muted" title={s?.target_url}>{s?.target_url ?? '…'}</p>
      {isLive && live && (
        <div className="mb-2 h-1 overflow-hidden rounded bg-elevated" title={`${live.completed_requests + live.failed_requests} done / ${live.pending} pending`}>
          <div
            className="h-full bg-accent transition-[width]"
            style={{ width: `${Math.min(100, ((live.completed_requests + live.failed_requests) / Math.max(1, live.completed_requests + live.failed_requests + live.pending)) * 100)}%` }}
          />
        </div>
      )}
      <div className="flex gap-1">
        {status === 'paused' ? (
          <Button size="sm" variant="secondary" className="flex-1" disabled={!isLive || busy} onClick={() => actions.resume.mutate(scanId)}>
            <Play /> Resume
          </Button>
        ) : (
          <Button size="sm" variant="secondary" className="flex-1" disabled={!isLive || busy || status === 'queued'} onClick={() => actions.pause.mutate(scanId)}>
            <Pause /> Pause
          </Button>
        )}
        <Button size="sm" variant="danger" className="flex-1" disabled={!isLive || busy} loading={actions.stop.isPending} onClick={() => actions.stop.mutate(scanId)}>
          <Square /> Stop
        </Button>
      </div>
      {status === 'queued' && <p className="mt-1.5 text-[11px] text-info">Waiting for a free scan slot. Stop removes it from the queue.</p>}
      {err && <p className="mt-1.5 text-[11px] text-bad">{err.message}</p>}
    </div>
  )
}
