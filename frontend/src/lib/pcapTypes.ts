// Types for the packet analyzer (mirror internal/pcap).

export interface PcapPkt {
  i: number // frame number (1-based)
  t: number // seconds since first packet
  s: number // source host index (-1 none)
  d: number
  sp?: number
  dp?: number
  p: string // protocol label
  l: number // wire length
  f: number // flow index (-1 none)
  r?: number // 1 = server→client
  n: string // info
  tf?: string // TCP flags compact (S, A, F, R, P, U)
  sq?: number
  ak?: number
  w?: number
  pl?: number
  re?: boolean
  o: number
  cl: number
  lt: number
}

export interface PcapHost {
  id: number
  addr: string
  kind: 'ipv4' | 'ipv6' | 'mac'
  scope: 'private' | 'public' | 'multicast' | 'broadcast' | 'loopback' | 'local'
  mac?: string
  names: string[]
  hostname?: string
  pkts_out: number
  pkts_in: number
  bytes_out: number
  bytes_in: number
  first: number
  last: number
  protocols: string[]
  ports: number[]
  peers: number
  ttl?: number
  os_guess?: string
}

export interface PcapFlow {
  id: number
  proto: string
  app: string
  a: number
  b: number
  ap?: number
  bp?: number
  pkts_ab: number
  pkts_ba: number
  bytes_ab: number
  bytes_ba: number
  payload_ab: number
  payload_ba: number
  start: number
  end: number
  state: string
  retrans: number
  name?: string
  rtt?: number
}

export interface PcapDNSAnswer { name: string; type: string; value: string; ttl: number }
export interface PcapDNS {
  t: number; pkt: number; client: number; server: number; proto: string; id: number
  name: string; type: string; rcode: string; answers: PcapDNSAnswer[] | null; latency_ms: number
}
export interface PcapHTTP {
  t: number; pkt: number; flow: number; client: number; server: number
  method: string; host: string; uri: string; user_agent?: string; content_type?: string
  status?: number; resp_type?: string; resp_pkt?: number; latency_ms?: number
}
export interface PcapTLS {
  t: number; pkt: number; flow: number; client: number; server: number
  sni: string; offered: string; version?: string; alpn?: string[] | null
  ja3: string; ja3_hash: string; ja3s?: string; cipher?: string
}
export interface PcapCred {
  t: number; pkt: number; flow: number; proto: string; kind: string
  user?: string; secret: string; client: number; server: number
}
export interface PcapInsight {
  severity: 'high' | 'medium' | 'low' | 'info'
  category: string
  title: string
  detail: string
  hosts?: number[] | null
  flows?: number[] | null
  packets?: number[] | null
}
export interface PcapProtoStat { name: string; packets: number; bytes: number }

export interface PcapResult {
  format: string
  link_types: string[] | null
  packets: number
  bytes: number
  start: string
  end: string
  duration: number
  listed: number
  protocols: PcapProtoStat[] | null
  hosts: PcapHost[] | null
  dns: PcapDNS[] | null
  http: PcapHTTP[] | null
  tls: PcapTLS[] | null
  credentials: PcapCred[] | null
  insights: PcapInsight[] | null
  warnings: string[] | null
  flow_count: number
  tcp_retrans: number
}

export interface PcapCapture {
  id: string
  project_id: string
  file_name: string
  size_bytes: number
  sha256: string
  packets: number
  duration: number
  created_at: string
  result?: PcapResult
}

export interface PcapTraffic { flows: PcapFlow[] | null; packets: PcapPkt[] | null }

export interface PcapField { name: string; value: string; start: number; end: number }
export interface PcapLayer { name: string; summary: string; start: number; end: number; fields: PcapField[] | null }
export interface PcapPacketDetail { packet: PcapPkt; layers: PcapLayer[] | null; hex: string }

export interface PcapChunk { dir: number; t: number; pkt: number; data: string /* base64 */ }
export interface PcapStream { flow: number; chunks: PcapChunk[] | null; bytes_ab: number; bytes_ba: number; truncated: boolean; gaps: number }
