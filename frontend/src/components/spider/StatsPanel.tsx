import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { useAppStore } from '@/store/app'
import { useScan } from '@/lib/queries'
import { formatBytes, formatDuration, formatMs, formatNumber } from '@/lib/utils'
import { EmptyState, Spinner } from '@/components/ui'
import { BarChart3 } from 'lucide-react'
import type { Statistics } from '@/lib/types'

/**
 * Live statistics for a scan. While the scan is running, values come from
 * scan.progress WebSocket events; otherwise from the persisted final stats.
 */
export function StatsPanel({ scanId }: { scanId: string }) {
  const live = useAppStore((s) => (scanId ? s.liveStats[scanId] : undefined))
  const scan = useScan(scanId)
  const persisted = useQuery({
    queryKey: ['scan-stats', scanId],
    queryFn: () => api.scanStatistics(scanId),
    enabled: !!scanId && !live,
  })

  if (!scanId) {
    return <EmptyState icon={<BarChart3 />} title="No scan selected">Statistics appear here once a scan runs.</EmptyState>
  }
  const st = (live ?? persisted.data) as Statistics | undefined
  if (!st || st.total_endpoints === undefined) {
    if (persisted.isLoading) return <div className="p-4"><Spinner /></div>
    return <EmptyState title="No statistics yet">The scan has not reported progress.</EmptyState>
  }

  const isLive = scan.data?.live
  return <StatsList st={st} live={!!isLive} />
}

export function StatsList({ st, live }: { st: Statistics; live: boolean }) {
  const totalStatus = st.status_2xx + st.status_3xx + st.status_4xx + st.status_5xx
  return (
    <div className="min-h-0 flex-1 overflow-auto p-2.5 text-[12px]">
      <Section title="Discovery">
        <Stat label="Total endpoints" value={formatNumber(st.total_endpoints)} strong />
        <Stat label="API endpoints" value={formatNumber(st.api_endpoints)} tone="text-accent" />
        <Stat label="Webpages" value={formatNumber(st.webpages)} tone="text-info" />
        <Stat label="Static resources" value={formatNumber(st.static_resources)} />
        <Stat label="Other / unknown" value={formatNumber(st.other_endpoints)} />
      </Section>

      <Section title="Responses">
        <Stat label="Successful (2xx)" value={formatNumber(st.status_2xx)} tone="text-ok" />
        <Stat label="Redirects (3xx)" value={formatNumber(st.status_3xx)} tone="text-redirect" />
        <Stat label="Client errors (4xx)" value={formatNumber(st.status_4xx)} tone="text-warn" />
        <Stat label="Server errors (5xx)" value={formatNumber(st.status_5xx)} tone="text-bad" />
        <Stat label="Failed requests" value={formatNumber(st.failed_requests)} tone={st.failed_requests ? 'text-bad' : undefined} />
        {totalStatus > 0 && (
          <div className="mt-1.5 flex h-1.5 overflow-hidden rounded bg-elevated" aria-label="Status distribution">
            <div className="bg-ok" style={{ width: `${(st.status_2xx / totalStatus) * 100}%` }} />
            <div className="bg-redirect" style={{ width: `${(st.status_3xx / totalStatus) * 100}%` }} />
            <div className="bg-warn" style={{ width: `${(st.status_4xx / totalStatus) * 100}%` }} />
            <div className="bg-bad" style={{ width: `${(st.status_5xx / totalStatus) * 100}%` }} />
          </div>
        )}
      </Section>

      <Section title={live ? 'Crawler (live)' : 'Crawler (final)'}>
        <Stat label="Pending URLs" value={formatNumber(st.pending)} />
        <Stat label="Active workers" value={`${st.active_workers} / ${st.workers}`} tone={live && st.active_workers ? 'text-accent' : undefined} />
        <Stat label="Requests completed" value={formatNumber(st.completed_requests)} />
        <Stat label="Avg response time" value={formatMs(st.avg_response_ms)} />
        <Stat label="Throughput" value={`${st.requests_per_second.toFixed(1)} req/s`} />
        <Stat label="Elapsed" value={formatDuration(st.elapsed_seconds)} />
      </Section>

      <Section title="Transfer">
        <Stat label="Bytes received" value={formatBytes(st.bytes_received)} />
        <Stat label="Bytes sent" value={formatBytes(st.bytes_sent)} />
      </Section>

      <Section title="Policy">
        <Stat label="Out of scope (skipped)" value={formatNumber(st.out_of_scope)} />
        <Stat label="Blocked by robots.txt" value={formatNumber(st.robots_blocked)} />
        <Stat label="Blocked destinations" value={formatNumber(st.policy_blocked)} tone={st.policy_blocked ? 'text-warn' : undefined} />
        <Stat label="Limit reached (skipped)" value={formatNumber(st.limit_skipped)} />
      </Section>

      {(st.wordlist_tested ?? 0) > 0 && (
        <Section title="Content discovery">
          <Stat label="Wordlist paths tested" value={formatNumber(st.wordlist_tested)} />
          <Stat label="Found" value={formatNumber(st.wordlist_found)} tone={st.wordlist_found ? 'text-accent' : undefined} />
        </Section>
      )}
    </div>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="mb-3">
      <h4 className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-faint">{title}</h4>
      <div className="rounded-md border border-line bg-panel-2 px-2 py-1">{children}</div>
    </section>
  )
}

function Stat({ label, value, tone, strong }: { label: string; value: string; tone?: string; strong?: boolean }) {
  return (
    <div className="flex h-6 items-center justify-between gap-2">
      <span className="text-muted">{label}</span>
      <span className={`tabular font-mono ${strong ? 'text-[13px] font-semibold text-fg' : ''} ${tone ?? 'text-fg'}`}>{value}</span>
    </div>
  )
}
