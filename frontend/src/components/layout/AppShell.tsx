import { useEffect } from 'react'
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom'
import {
  LayoutDashboard, Bug, ListTree, ArrowLeftRight, History, FolderKanban, Settings, ShieldCheck,
  PanelRightClose, PanelRightOpen, Wifi, WifiOff, Plus, Repeat, Crosshair, Diff, FileText, FlaskConical, Binary, KeyRound, Smartphone, Network, Radar, Globe, Bot, X, FileSearch,
} from 'lucide-react'
import { cn } from '@/lib/utils'
import { useAppStore } from '@/store/app'
import { useProjectEvents } from '@/lib/ws'
import { useProjects, useScans } from '@/lib/queries'
import { Button, Select } from '@/components/ui'
import { ScanControls } from '@/components/spider/ScanControls'
import { ScanHistory } from '@/components/spider/ScanHistory'
import { StatsPanel } from '@/components/spider/StatsPanel'
import { ResizeHandle, usePersistentSize } from './Resizable'
import { TestbenchDialog } from '@/components/testbench/TestbenchDialog'

const nav = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/spider', label: 'Spider', icon: Bug },
  { to: '/endpoints', label: 'Endpoint Explorer', icon: ListTree },
  { to: '/proxy', label: 'Proxy', icon: ArrowLeftRight },
  { to: '/history', label: 'HTTP History', icon: History },
  { to: '/repeater', label: 'Repeater', icon: Repeat },
  { to: '/intruder', label: 'Intruder', icon: Crosshair },
  { to: '/testbench', label: 'Testbench', icon: FlaskConical },
  { to: '/comparer', label: 'Comparer', icon: Diff },
  { to: '/decoder', label: 'Decoder', icon: Binary },
  { to: '/jwt', label: 'JWT', icon: KeyRound },
  { to: '/apk', label: 'APK Analyzer', icon: Smartphone },
  { to: '/binary', label: 'Binary Explorer', icon: FileSearch },
  { to: '/packets', label: 'Packet Analyzer', icon: Network },
  { to: '/netmap', label: 'Network Map', icon: Radar },
  { to: '/subdomains', label: 'Subdomains', icon: Globe },
  { to: '/ai', label: 'AI Assistant', icon: Bot },
  { to: '/report', label: 'Report', icon: FileText },
  { to: '/projects', label: 'Projects', icon: FolderKanban },
  { to: '/settings', label: 'Settings', icon: Settings },
]

export function AppShell() {
  const projectId = useAppStore((s) => s.projectId)
  const setProject = useAppStore((s) => s.setProject)
  const activeScanId = useAppStore((s) => s.activeScanId)
  const setActiveScan = useAppStore((s) => s.setActiveScan)
  const rightOpen = useAppStore((s) => s.rightOpen)
  const toggleRight = useAppStore((s) => s.toggleRight)
  const wsState = useAppStore((s) => s.wsState)
  const navigate = useNavigate()
  const [leftW, setLeftW, resetLeftW] = usePersistentSize('shell.left', 240, 180, 480)
  const [rightW, setRightW, resetRightW] = usePersistentSize('shell.right', 256, 200, 560)

  const projects = useProjects()
  const scans = useScans(projectId)
  useProjectEvents(projectId)

  // Keep the selected project valid.
  useEffect(() => {
    if (!projects.data) return
    if (projectId && !projects.data.some((p) => p.id === projectId)) setProject('')
    if (!projectId && projects.data.length > 0) setProject(projects.data[0].id)
  }, [projects.data, projectId, setProject])

  // Default the active scan to the live one, else the latest. A scan that
  // was just started may not be in the (stale) list yet, so an explicit
  // selection is never overridden here.
  useEffect(() => {
    if (!scans.data?.length || activeScanId) return
    setActiveScan((scans.data.find((s) => s.live) ?? scans.data[0]).id)
  }, [scans.data, activeScanId, setActiveScan])

  return (
    <div className="flex h-full overflow-hidden">
      {/* Left sidebar */}
      <aside className="flex shrink-0 flex-col bg-panel" style={{ width: leftW }}>
        <div className="flex h-11 items-center gap-2 border-b border-line px-3">
          <ShieldCheck className="size-4 text-accent" />
          <span className="text-[13px] font-semibold tracking-tight">ToolsX</span>
          <span className="ml-auto" title={`Live updates: ${wsState}`}>
            {wsState === 'open' ? <Wifi className="size-3.5 text-ok" /> : <WifiOff className="size-3.5 text-faint" />}
          </span>
        </div>

        <nav className="flex flex-col gap-px p-1.5">
          {nav.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                cn(
                  'flex h-7 items-center gap-2 rounded-md px-2 text-[12.5px] transition-colors',
                  isActive ? 'bg-elevated text-fg' : 'text-muted hover:bg-panel-2 hover:text-fg',
                )
              }
            >
              <Icon className="size-3.5" />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-line p-2.5">
          <div className="mb-1 flex items-center justify-between">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Project</span>
            <Button variant="ghost" size="icon" className="h-5 w-5" title="New project" onClick={() => navigate('/projects?new=1')}>
              <Plus />
            </Button>
          </div>
          <Select value={projectId} onChange={(e) => setProject(e.target.value)} aria-label="Select project" disabled={!projects.data?.length}>
            {!projects.data?.length && <option value="">No projects</option>}
            {projects.data?.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </Select>
        </div>

        {projectId && (
          <>
            <ScanControls scanId={activeScanId} />
            <div className="flex min-h-0 flex-1 flex-col border-t border-line">
              <div className="px-2.5 pb-1 pt-2 text-[10.5px] font-semibold uppercase tracking-wider text-faint">Scan history</div>
              <ScanHistory projectId={projectId} />
            </div>
          </>
        )}
      </aside>
      <ResizeHandle direction="horizontal" size={leftW} onSize={setLeftW} onReset={resetLeftW} min={180} max={480} label="Resize navigation sidebar" />

      {/* Center workspace */}
      <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <Outlet />
      </main>

      {/* Right sidebar: live statistics */}
      {rightOpen
        ? <ResizeHandle direction="horizontal" size={rightW} onSize={setRightW} onReset={resetRightW} min={200} max={560} invert label="Resize statistics sidebar" />
        : <div className="w-px shrink-0 bg-line" />}
      <aside className="flex shrink-0 flex-col bg-panel" style={{ width: rightOpen ? rightW : 36 }}>
        <div className="flex h-11 items-center border-b border-line px-1.5">
          <Button variant="ghost" size="icon" onClick={toggleRight} title={rightOpen ? 'Collapse statistics' : 'Expand statistics'} aria-label="Toggle statistics panel">
            {rightOpen ? <PanelRightClose /> : <PanelRightOpen />}
          </Button>
          {rightOpen && <span className="ml-1 text-[11px] font-semibold uppercase tracking-wider text-muted">Live statistics</span>}
        </div>
        {rightOpen && <StatsPanel scanId={activeScanId} />}
      </aside>
      <ToastHost />
      <TestbenchDialog />
    </div>
  )
}

function ToastHost() {
  const toast = useAppStore((s) => s.toast)
  const dismiss = useAppStore((s) => s.dismissToast)
  useEffect(() => {
    if (!toast) return
    const t = setTimeout(dismiss, toast.tone === 'bad' ? 7000 : 4000)
    return () => clearTimeout(t)
  }, [toast, dismiss])
  if (!toast) return null
  return (
    <div role="status" className={cn('fixed bottom-4 left-1/2 z-[90] flex -translate-x-1/2 items-center gap-3 rounded-md border bg-elevated px-3 py-2 text-[12px] shadow-xl shadow-black/50',
      toast.tone === 'bad' ? 'border-bad/50 text-bad' : 'border-line-strong text-fg')}>
      <span>{toast.text}</span>
      {toast.action && <Link to={toast.action.to} onClick={dismiss} className="font-medium text-accent hover:underline">{toast.action.label}</Link>}
      <button onClick={dismiss} aria-label="Dismiss" className="rounded p-0.5 text-faint hover:text-fg"><X className="size-3" /></button>
    </div>
  )
}
