export interface NetTLS {
  version: string
  subject: string
  issuer: string
  dns_names?: string[]
  not_after: string
  self_signed: boolean
}

export interface NetPort {
  port: number
  service: string
  product?: string
  banner?: string
  tls?: NetTLS
}

export interface NetHost {
  ip: string
  hostname?: string
  latency_ms: number
  ports: NetPort[]
  found_at: string
}

export interface NetScanOptions {
  ports: string
  discovery?: boolean
  banners?: boolean
  reverse_dns?: boolean
  concurrency: number
  timeout_ms: number
}

export type NetScanStatus = 'running' | 'completed' | 'stopped' | 'failed' | 'interrupted'

export interface NetScan {
  id: string
  project_id: string
  name: string
  targets: string
  options: NetScanOptions
  status: NetScanStatus
  total_hosts: number
  done_hosts: number
  up_hosts: number
  open_ports: number
  error?: string
  created_at: string
  started_at?: string
  finished_at?: string
  hosts?: NetHost[]
}

export interface NetScanCreate {
  name?: string
  targets: string
  options: NetScanOptions
}

export interface NetDefaults {
  allow_private_networks: boolean
  max_concurrent_scans: number
  port_presets: Record<string, number[]>
  limits: { hosts: number; probes: number; concurrency: number; timeout_ms: number }
}

export interface SubResult {
  name: string
  ips: string[]
  cname?: string
  sources: string[]
  found_at: string
}

export type SubStatus = 'running' | 'completed' | 'stopped' | 'interrupted'

export interface SubScan {
  id: string
  project_id: string
  domain: string
  options: { wordlist: string; ct?: boolean; concurrency: number }
  status: SubStatus
  total: number
  done: number
  found: number
  wildcard_ips: string[]
  notes: string[]
  created_at: string
  finished_at?: string
  results?: SubResult[]
}

export interface SubScanCreate {
  domain: string
  options: { wordlist: string; ct: boolean; concurrency: number }
}
