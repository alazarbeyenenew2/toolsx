import { Navigate, Route, Routes } from 'react-router-dom'
import { useAppStore } from '@/store/app'
import { AppShell } from '@/components/layout/AppShell'
import { DashboardPage } from '@/pages/DashboardPage'
import { SpiderPage } from '@/pages/SpiderPage'
import { EndpointsPage } from '@/pages/EndpointsPage'
import { ProjectsPage } from '@/pages/ProjectsPage'
import { ConnectPage, SettingsPage } from '@/pages/OtherPages'
import { ProxyPage } from '@/pages/ProxyPage'
import { HistoryPage } from '@/pages/HistoryPage'
import { RepeaterPage } from '@/pages/RepeaterPage'
import { IntruderPage } from '@/pages/IntruderPage'
import { TestbenchPage } from '@/pages/TestbenchPage'
import { DecoderPage } from '@/pages/DecoderPage'
import { JwtPage } from '@/pages/JwtPage'
import { ComparerPage } from '@/pages/ComparerPage'
import { ReportPage } from '@/pages/ReportPage'
import { ApkPage } from '@/pages/ApkPage'
import { PcapPage } from '@/pages/PcapPage'
import { NetMapPage } from '@/pages/NetMapPage'
import { SubdomainsPage } from '@/pages/SubdomainsPage'
import { AiAssistantPage } from '@/pages/AiAssistantPage'
import { BinaryPage } from '@/pages/BinaryPage'

export default function App() {
  const token = useAppStore((s) => s.token)
  const authError = useAppStore((s) => s.authError)
  if (!token || authError) return <ConnectPage />

  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/spider" element={<SpiderPage />} />
        <Route path="/endpoints" element={<EndpointsPage />} />
        <Route path="/proxy" element={<ProxyPage />} />
        <Route path="/history" element={<HistoryPage />} />
        <Route path="/repeater" element={<RepeaterPage />} />
        <Route path="/intruder" element={<IntruderPage />} />
        <Route path="/testbench" element={<TestbenchPage />} />
        <Route path="/decoder" element={<DecoderPage />} />
        <Route path="/jwt" element={<JwtPage />} />
        <Route path="/comparer" element={<ComparerPage />} />
        <Route path="/report" element={<ReportPage />} />
        <Route path="/apk" element={<ApkPage />} />
        <Route path="/packets" element={<PcapPage />} />
        <Route path="/netmap" element={<NetMapPage />} />
        <Route path="/subdomains" element={<SubdomainsPage />} />
        <Route path="/ai" element={<AiAssistantPage />} />
        <Route path="/binary" element={<BinaryPage />} />
        <Route path="/projects" element={<ProjectsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Route>
    </Routes>
  )
}
