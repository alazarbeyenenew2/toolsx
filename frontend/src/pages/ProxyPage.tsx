import { Link } from 'react-router-dom'
import { History } from 'lucide-react'
import { Button } from '@/components/ui'
import { CAPanel } from '@/components/proxy/CAPanel'
import { ProxyControls } from '@/components/proxy/ProxyControls'
import { InterceptPanel } from '@/components/proxy/InterceptPanel'
import { MatchReplacePanel } from '@/components/proxy/MatchReplacePanel'
import { useAppStore } from '@/store/app'
import { NoProject, PageHeader } from './common'
import { SplitPane, useMediaQuery } from '@/components/layout/Resizable'

export function ProxyPage() {
  const projectId = useAppStore((s) => s.projectId)
  const wide = useMediaQuery('(min-width: 1536px)')
  if (!projectId) return <NoProject />
  return (
    <>
      <PageHeader title="Proxy" subtitle="Intercept, inspect and record browser traffic. In-scope URLs are added to the Endpoint Explorer automatically."
        actions={<Button asChild size="sm" variant="secondary"><Link to="/history"><History /> HTTP history</Link></Button>} />
      {wide ? (
        <SplitPane id="proxy.split" initial={45} min={25} max={75} className="flex-1 p-3" firstClassName="overflow-auto pr-1.5" secondClassName="overflow-auto pl-1.5">
          <div className="flex flex-col gap-3">
            <ProxyControls />
            <MatchReplacePanel />
            <CAPanel />
          </div>
          <InterceptPanel />
        </SplitPane>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-auto p-3">
          <ProxyControls />
          <MatchReplacePanel />
          <CAPanel />
          <InterceptPanel />
        </div>
      )}
    </>
  )
}
