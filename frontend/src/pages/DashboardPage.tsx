import { Link } from 'react-router-dom'
import { Activity, Boxes, Globe, Server, ShieldX, Zap } from 'lucide-react'
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useAppStore } from '@/store/app'
import { useFacets, useProject, useScans } from '@/lib/queries'
import { Button, Card, CardHeader, EmptyState, ErrorState, Skeleton } from '@/components/ui'
import { ScanStatusBadge } from '@/components/badges'
import { ActivityFeed } from '@/components/spider/ActivityFeed'
import { formatNumber, formatTime } from '@/lib/utils'
import { NoProject, PageHeader } from './common'

const tooltipStyle = { background: '#141820', border: '1px solid #2e3542', fontSize: 11, color: '#d7dde8' }

export function DashboardPage() {
  const projectId = useAppStore((s) => s.projectId)
  const project = useProject(projectId)
  const facets = useFacets(projectId)
  const scans = useScans(projectId)
  if (!projectId) return <NoProject />

  const c = facets.data?.counts
  const typeData = c ? [
    { name: 'API', value: c.api, color: '#2dd4bf' },
    { name: 'Webpage', value: c.webpage, color: '#60a5fa' },
    { name: 'Static', value: c.static, color: '#8a94a6' },
    { name: 'Other', value: Math.max(0, c.total - c.api - c.webpage - c.static), color: '#3a4250' },
  ].filter((d) => d.value > 0) : []
  const statusData = c ? [
    { name: '2xx', value: c.s2xx, color: '#34d399' },
    { name: '3xx', value: c.s3xx, color: '#a78bfa' },
    { name: '4xx', value: c.s4xx, color: '#fbbf24' },
    { name: '5xx', value: c.s5xx, color: '#f87171' },
  ] : []
  const unobserved = c ? c.total - (c.s2xx + c.s3xx + c.s4xx + c.s5xx) : 0

  return (
    <>
      <PageHeader title="Dashboard" subtitle={project.data ? project.data.name : undefined}
        actions={<Button asChild size="sm"><Link to="/spider"><Zap /> New scan</Link></Button>} />
      <div className="min-h-0 flex-1 overflow-auto p-3">
        {facets.error && <ErrorState error={facets.error} retry={() => facets.refetch()} />}
        <div className="mb-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Kpi icon={<Boxes />} label="Endpoints" value={c?.total} />
          <Kpi icon={<Server />} label="API endpoints" value={c?.api} tone="text-accent" />
          <Kpi icon={<Globe />} label="Webpages" value={c?.webpage} tone="text-info" />
          <Kpi icon={<ShieldX />} label="Errors (4xx / 5xx)" value={c ? c.s4xx + c.s5xx : undefined} tone="text-warn" />
        </div>

        <div className="mb-3 grid grid-cols-1 gap-3 xl:grid-cols-2">
          <Card>
            <CardHeader title="Endpoint classification" />
            <div className="h-52 p-2">
              {!c ? <Skeleton className="h-full" /> : c.total === 0 ? <EmptyState title="No endpoints yet" /> : (
                <div className="flex h-full items-center">
                  <ResponsiveContainer width="55%" height="100%">
                    <PieChart>
                      <Pie data={typeData} dataKey="value" nameKey="name" innerRadius="55%" outerRadius="85%" stroke="none" isAnimationActive={false}>
                        {typeData.map((d) => <Cell key={d.name} fill={d.color} />)}
                      </Pie>
                      <Tooltip contentStyle={tooltipStyle} />
                    </PieChart>
                  </ResponsiveContainer>
                  <ul className="flex-1 space-y-1.5 text-[12px]">
                    {typeData.map((d) => (
                      <li key={d.name} className="flex items-center gap-2">
                        <span className="size-2 rounded-sm" style={{ background: d.color }} />
                        <span className="text-muted">{d.name}</span>
                        <span className="tabular ml-auto mr-4 font-mono">{formatNumber(d.value)}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </Card>
          <Card>
            <CardHeader title="Latest status per endpoint" actions={unobserved > 0 ? <span className="text-[10.5px] text-faint">{formatNumber(unobserved)} not requested</span> : null} />
            <div className="h-52 p-2">
              {!c ? <Skeleton className="h-full" /> : c.total === 0 ? <EmptyState title="No responses yet" /> : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={statusData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                    <XAxis dataKey="name" tick={{ fill: '#8a94a6', fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis allowDecimals={false} tick={{ fill: '#5c6576', fontSize: 10 }} axisLine={false} tickLine={false} />
                    <Tooltip contentStyle={tooltipStyle} cursor={{ fill: '#1a1f29' }} />
                    <Bar dataKey="value" radius={[3, 3, 0, 0]} isAnimationActive={false}>
                      {statusData.map((d) => <Cell key={d.name} fill={d.color} />)}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </Card>
        </div>

        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
          <Card>
            <CardHeader title="Recent scans" />
            {scans.isLoading ? <div className="p-3"><Skeleton className="h-20" /></div> : !scans.data?.length ? (
              <EmptyState title="No scans yet" action={<Button asChild size="sm"><Link to="/spider">Configure a scan</Link></Button>} />
            ) : (
              <table className="w-full text-[12px]">
                <tbody>
                  {scans.data.slice(0, 8).map((s) => (
                    <tr key={s.id} className="border-b border-line/60">
                      <td className="px-3 py-1.5"><ScanStatusBadge status={s.status} /></td>
                      <td className="truncate px-2 font-mono text-[11px] text-muted">{s.target_url}</td>
                      <td className="tabular px-2 text-right font-mono text-[11px]">{formatNumber(s.statistics?.total_endpoints ?? 0)} ep</td>
                      <td className="px-3 text-right text-[11px] text-faint">{formatTime(s.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
          <Card className="flex max-h-80 flex-col">
            <CardHeader title="Live activity" icon={<Activity />} />
            <div className="min-h-0 flex-1 overflow-auto"><ActivityFeed /></div>
          </Card>
        </div>
      </div>
    </>
  )
}

function Kpi({ icon, label, value, tone }: { icon: React.ReactNode; label: string; value?: number; tone?: string }) {
  return (
    <Card className="flex items-center gap-3 p-3">
      <div className="rounded-md bg-elevated p-2 text-muted [&_svg]:size-4">{icon}</div>
      <div>
        <p className="text-[11px] uppercase tracking-wider text-faint">{label}</p>
        {value === undefined ? <Skeleton className="mt-1 h-5 w-12" /> : <p className={`tabular text-[20px] font-semibold leading-tight ${tone ?? ''}`}>{formatNumber(value)}</p>}
      </div>
    </Card>
  )
}
