import { FolderPlus } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Button, EmptyState } from '@/components/ui'

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: React.ReactNode }) {
  return (
    <header className="flex h-11 shrink-0 items-center gap-3 border-b border-line bg-panel px-4">
      <h1 className="text-[14px] font-semibold">{title}</h1>
      {subtitle && <p className="truncate text-[12px] text-muted">{subtitle}</p>}
      <div className="ml-auto flex items-center gap-2">{actions}</div>
    </header>
  )
}

export function NoProject() {
  return (
    <EmptyState
      icon={<FolderPlus />}
      title="No project selected"
      action={<Button asChild><Link to="/projects?new=1">Create a project</Link></Button>}
    >
      Projects group scans, scope and the endpoint inventory for one authorised target.
    </EmptyState>
  )
}
