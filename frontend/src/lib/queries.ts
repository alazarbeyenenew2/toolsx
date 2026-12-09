import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { api } from './api'
import type { Finding, FindingCreate, RepeaterCreate, RepeaterTab, SpiderConfig } from './types'
import type { IntruderAttack, IntruderCreate } from './intruderTypes'
import { useAppStore } from '@/store/app'

export function useProjects() {
  const token = useAppStore((s) => s.token)
  return useQuery({ queryKey: ['projects'], queryFn: api.listProjects, enabled: !!token })
}

export function useProject(id: string) {
  return useQuery({ queryKey: ['project', id], queryFn: () => api.getProject(id), enabled: !!id })
}

export function useScans(projectId: string) {
  return useQuery({
    queryKey: ['scans', projectId],
    queryFn: () => api.listScans(projectId),
    enabled: !!projectId,
    refetchInterval: (q) => (q.state.data?.some((s) => s.live) ? 5000 : false),
  })
}

export function useScan(id: string) {
  return useQuery({ queryKey: ['scan', id], queryFn: () => api.getScan(id), enabled: !!id })
}

export function useEndpoints(projectId: string, q: URLSearchParams) {
  return useQuery({
    queryKey: ['endpoints', projectId, q.toString()],
    queryFn: () => api.listEndpoints(projectId, q),
    enabled: !!projectId,
    placeholderData: keepPreviousData,
  })
}

/** Infinite-scroll variant: `q` holds filters/sort/limit but no page. */
export function useInfiniteEndpoints(projectId: string, q: URLSearchParams, limit: number) {
  return useInfiniteQuery({
    queryKey: ['endpoints', projectId, q.toString()],
    queryFn: ({ pageParam }) => {
      const p = new URLSearchParams(q)
      p.set('page', String(pageParam))
      return api.listEndpoints(projectId, p)
    },
    enabled: !!projectId,
    initialPageParam: 1,
    getNextPageParam: (last, pages) => (pages.length * limit < last.total ? pages.length + 1 : undefined),
    placeholderData: keepPreviousData,
  })
}
export function useFacets(projectId: string) {
  return useQuery({ queryKey: ['facets', projectId], queryFn: () => api.facets(projectId), enabled: !!projectId })
}

export function useEndpointDetail(id: string) {
  return useQuery({ queryKey: ['endpoint', id], queryFn: () => api.getEndpoint(id), enabled: !!id })
}

export function useObservations(id: string) {
  return useQuery({ queryKey: ['observations', id], queryFn: () => api.observations(id), enabled: !!id })
}

export function useSpiderDefaults() {
  const token = useAppStore((s) => s.token)
  return useQuery({ queryKey: ['spider-defaults'], queryFn: api.spiderDefaults, enabled: !!token, staleTime: Infinity })
}

export function useScanActions() {
  const qc = useQueryClient()
  const setActiveScan = useAppStore((s) => s.setActiveScan)
  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['scans'] })
    qc.invalidateQueries({ queryKey: ['scan'] })
    qc.invalidateQueries({ queryKey: ['projects'] })
  }
  return {
    start: useMutation({
      mutationFn: ({ projectId, targets, cfg }: { projectId: string; targets: string[]; cfg: Partial<SpiderConfig> }) =>
        api.startBatch(projectId, targets, cfg),
      onSuccess: (r) => {
        if (r.items[0]) setActiveScan(r.items[0].id)
        invalidate()
        qc.invalidateQueries({ queryKey: ['targets'] })
      },
    }),
    pause: useMutation({ mutationFn: api.pauseScan, onSuccess: invalidate }),
    resume: useMutation({ mutationFn: api.resumeScan, onSuccess: invalidate }),
    stop: useMutation({ mutationFn: api.stopScan, onSuccess: invalidate }),
  }
}

export function useWordlists() {
  return useQuery({ queryKey: ['wordlists'], queryFn: api.listWordlists })
}

export function useTargets(projectId: string) {
  return useQuery({
    queryKey: ['targets', projectId],
    queryFn: () => api.listTargets(projectId),
    enabled: !!projectId,
    refetchInterval: (q) => (q.state.data?.some((t) => t.live) ? 5000 : false),
  })
}

export function useProxyStatus() {
  return useQuery({ queryKey: ['proxy-status'], queryFn: api.proxyStatus, refetchInterval: 5000 })
}

export function useRepeaterTabs(projectId: string) {
  return useQuery({ queryKey: ['repeater', projectId], queryFn: () => api.listRepeater(projectId), enabled: !!projectId })
}

/** Creates a Repeater tab from a source and opens it. */
export function useSendToRepeater() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const projectId = useAppStore((s) => s.projectId)
  const setActive = useAppStore((s) => s.setRepeaterActive)
  return useMutation({
    mutationFn: (src: RepeaterCreate) => api.createRepeater(projectId, src),
    onSuccess: (tab) => {
      // Add the tab to the cached list first so the Repeater page opens on it.
      qc.setQueryData<RepeaterTab[]>(['repeater', projectId], (old) => [...(old ?? []).filter((t) => t.id !== tab.id), tab])
      setActive(projectId, tab.id)
      qc.invalidateQueries({ queryKey: ['repeater', projectId] })
      navigate('/repeater')
    },
  })
}

export function useFindings(projectId: string) {
  return useQuery({ queryKey: ['findings', projectId], queryFn: () => api.listFindings(projectId), enabled: !!projectId })
}

export function useVulnTypes() {
  return useQuery({ queryKey: ['vuln-types'], queryFn: api.vulnTypes, staleTime: Infinity })
}

/** Creates a finding (optionally from a source) and opens it in the Report page. */
export function useAddToReport() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const projectId = useAppStore((s) => s.projectId)
  const setActive = useAppStore((s) => s.setReportActive)
  return useMutation({
    mutationFn: (src: FindingCreate) => api.createFinding(projectId, src),
    onSuccess: (f) => {
      qc.setQueryData<Finding[]>(['findings', projectId], (old) => [...(old ?? []).filter((x) => x.id !== f.id), f])
      setActive(projectId, f.id)
      qc.invalidateQueries({ queryKey: ['findings', projectId] })
      navigate('/report')
    },
  })
}

export function useIntruderAttacks(projectId: string) {
  return useQuery({ queryKey: ['intruder', projectId], queryFn: () => api.listIntruder(projectId), enabled: !!projectId })
}

export function useTestItems(projectId: string) {
  return useQuery({ queryKey: ['testbench', projectId], queryFn: () => api.listTestItems(projectId), enabled: !!projectId })
}

/** Creates an Intruder attack from a source and opens it. */
export function useSendToIntruder() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const projectId = useAppStore((s) => s.projectId)
  const setActive = useAppStore((s) => s.setIntruderActive)
  return useMutation({
    mutationFn: (src: IntruderCreate) => api.createIntruder(projectId, src),
    onSuccess: (a) => {
      qc.setQueryData<IntruderAttack[]>(['intruder', projectId], (old) => [...(old ?? []).filter((x) => x.id !== a.id), a])
      setActive(projectId, a.id)
      qc.invalidateQueries({ queryKey: ['intruder', projectId] })
      navigate('/intruder')
    },
  })
}

// --- APK reverse engineering -----------------------------------------------

export function useApkList(projectId: string) {
  return useQuery({ queryKey: ['apk', projectId], queryFn: () => api.listApk(projectId), enabled: !!projectId })
}

export function useApkAnalysis(id: string) {
  return useQuery({ queryKey: ['apk-analysis', id], queryFn: () => api.getApk(id), enabled: !!id })
}

export function useUploadApk(projectId: string) {
  const qc = useQueryClient()
  const notify = useAppStore((s) => s.notify)
  return useMutation({
    mutationFn: (file: File) => api.uploadApk(projectId, file),
    onSuccess: (a) => {
      qc.invalidateQueries({ queryKey: ['apk', projectId] })
      notify({ text: `Analysed ${a.file_name}`, tone: 'ok' })
    },
    onError: (e) => notify({ text: `APK analysis failed: ${(e as Error).message}`, tone: 'bad' }),
  })
}

export function useDeleteApk(projectId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.deleteApk(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['apk', projectId] }),
  })
}

export function useApkCorrelation(id: string, enabled: boolean) {
  return useQuery({ queryKey: ['apk-correlation', id], queryFn: () => api.apkCorrelation(id), enabled: !!id && enabled, refetchInterval: 5000 })
}

// --- Packet analyzer ------------------------------------------------------

export function usePcapList(projectId: string) {
  return useQuery({ queryKey: ['pcap', projectId], queryFn: () => api.listPcap(projectId), enabled: !!projectId })
}

export function usePcap(id: string) {
  return useQuery({ queryKey: ['pcap-capture', id], queryFn: () => api.getPcap(id), enabled: !!id, staleTime: Infinity })
}

export function usePcapTraffic(id: string) {
  return useQuery({ queryKey: ['pcap-traffic', id], queryFn: () => api.pcapTraffic(id), enabled: !!id, staleTime: Infinity, gcTime: 60_000 })
}

export function usePcapPacket(id: string, frame: number) {
  return useQuery({ queryKey: ['pcap-packet', id, frame], queryFn: () => api.pcapPacket(id, frame), enabled: !!id && frame > 0, staleTime: Infinity })
}

export function usePcapStream(id: string, flow: number) {
  return useQuery({ queryKey: ['pcap-stream', id, flow], queryFn: () => api.pcapStream(id, flow), enabled: !!id && flow >= 0, staleTime: Infinity })
}

export function useUploadPcap(projectId: string) {
  const qc = useQueryClient()
  const notify = useAppStore((s) => s.notify)
  return useMutation({
    mutationFn: (file: File) => api.uploadPcap(projectId, file),
    onSuccess: (c) => {
      qc.invalidateQueries({ queryKey: ['pcap', projectId] })
      notify({ text: `Analysed ${c.file_name}: ${c.packets.toLocaleString()} packets`, tone: 'ok' })
    },
    onError: (e) => notify({ text: `Capture analysis failed: ${(e as Error).message}`, tone: 'bad' }),
  })
}

export function useLiveEnv(enabled: boolean) {
  return useQuery({ queryKey: ['live-env'], queryFn: () => api.liveEnv(), enabled, staleTime: 10_000 })
}

export function useLiveList(projectId: string) {
  return useQuery({ queryKey: ['live', projectId], queryFn: () => api.listLive(projectId), enabled: !!projectId, refetchInterval: 3000 })
}

export function useDeletePcap(projectId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.deletePcap(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['pcap', projectId] }),
  })
}

// --- Network map ----------------------------------------------------------

export function useNetmapDefaults() {
  return useQuery({ queryKey: ['netmap-defaults'], queryFn: () => api.netmapDefaults(), staleTime: 60_000 })
}

export function useNetmapList(projectId: string) {
  return useQuery({ queryKey: ['netmap', projectId], queryFn: () => api.listNetmap(projectId), enabled: !!projectId })
}

export function useNetmapScan(id: string) {
  return useQuery({
    queryKey: ['netmap-scan', id], queryFn: () => api.getNetmap(id), enabled: !!id,
    // Live events refresh it; poll slowly as a fallback while it runs.
    refetchInterval: (q) => (q.state.data?.status === 'running' ? 4000 : false),
  })
}

// --- Subdomain discovery --------------------------------------------------

export function useSubdomainList(projectId: string) {
  return useQuery({ queryKey: ['subdomains', projectId], queryFn: () => api.listSubdomains(projectId), enabled: !!projectId })
}

export function useSubdomainScan(id: string) {
  return useQuery({
    queryKey: ['subdomain-scan', id], queryFn: () => api.getSubdomains(id), enabled: !!id,
    refetchInterval: (q) => (q.state.data?.status === 'running' ? 4000 : false),
  })
}
