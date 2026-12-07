import { Activity, Settings2, Workflow } from 'lucide-react'
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useAppStore } from '@/store/app'
import { Card, CardHeader, EmptyState } from '@/components/ui'
import { ScanConfigForm } from '@/components/spider/ScanConfigForm'
import { ActivityFeed } from '@/components/spider/ActivityFeed'
import { TargetsPanel } from '@/components/spider/TargetsPanel'
import { PageHeader, NoProject } from './common'
import { SplitPane, useMediaQuery } from '@/components/layout/Resizable'

export function SpiderPage() {
  const projectId = useAppStore((s) => s.projectId)
  const activeScanId = useAppStore((s) => s.activeScanId)
  const history = useAppStore((s) => s.queueHistory)
  const wide = useMediaQuery('(min-width: 1536px)')
  if (!projectId) return <NoProject />

  return (
    <>
      <PageHeader title="Spider" subtitle="Scan one or more targets. Progress streams live; settings are kept while you browse other pages." />
      <Layout wide={wide}>
        <Card className="flex min-h-0 flex-1 flex-col">
          <CardHeader title="Scan configuration" icon={<Settings2 />} />
          <div className="min-h-0 flex-1 overflow-auto">
            <ScanConfigForm projectId={projectId} />
          </div>
        </Card>
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto">
          <TargetsPanel projectId={projectId} />
          <Card>
            <CardHeader title="Queue" icon={<Workflow />} actions={<span className="text-[10.5px] text-faint">pending vs. processed, live</span>} />
            <div className="h-36 px-1 py-2">
              {history.length < 2 ? (
                <EmptyState title="Waiting for progress events" />
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={history} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
                    <XAxis dataKey="t" hide />
                    <YAxis tick={{ fill: '#5c6576', fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{ background: '#141820', border: '1px solid #2e3542', fontSize: 11 }}
                      labelFormatter={(t) => new Date(Number(t)).toLocaleTimeString()}
                    />
                    <Area type="monotone" dataKey="completed" name="Processed" stroke="#2dd4bf" fill="#2dd4bf" fillOpacity={0.15} isAnimationActive={false} />
                    <Area type="monotone" dataKey="pending" name="Pending" stroke="#fbbf24" fill="#fbbf24" fillOpacity={0.1} isAnimationActive={false} />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </div>
          </Card>
          <Card className="flex min-h-64 flex-1 flex-col">
            <CardHeader title="Scan activity" icon={<Activity />} />
            <div className="min-h-0 flex-1 overflow-auto">
              <ActivityFeed scanId={activeScanId} />
            </div>
          </Card>
        </div>
      </Layout>
    </>
  )
}

/** Side by side with a draggable divider on wide screens, stacked otherwise. */
function Layout({ wide, children }: { wide: boolean; children: [React.ReactNode, React.ReactNode] }) {
  if (!wide) return <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto p-3">{children}</div>
  return (
    <SplitPane id="spider.split" initial={52} min={25} max={75} className="flex-1 p-3" firstClassName="pr-1.5" secondClassName="pl-1.5">
      {children}
    </SplitPane>
  )
}
