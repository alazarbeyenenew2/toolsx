import type { NetHost } from '@/lib/netmapTypes'

const RISKY = new Set(['telnet', 'ftp', 'smb', 'netbios-ssn', 'msrpc', 'rdp', 'vnc', 'redis', 'mongodb', 'mysql', 'mssql', 'postgresql',
  'memcached', 'docker', 'elasticsearch', 'winrm', 'rpcbind', 'nfs', 'kubelet'])
const WEB = new Set(['http', 'https', 'http-proxy', 'kibana', 'squid'])

export type HostKind = 'risky' | 'web' | 'open' | 'none'

export function hostKind(h: NetHost): HostKind {
  if (h.ports.some((p) => RISKY.has(p.service))) return 'risky'
  if (h.ports.some((p) => WEB.has(p.service))) return 'web'
  if (h.ports.length) return 'open'
  return 'none'
}

export const KIND_COLOR: Record<HostKind, string> = {
  risky: 'var(--color-warn)',
  web: 'var(--color-info)',
  open: 'var(--color-accent)',
  none: 'var(--color-faint)',
}
export const KIND_LABEL: Record<HostKind, string> = {
  risky: 'Exposes a commonly attacked service',
  web: 'Web server',
  open: 'Other open ports',
  none: 'Up, no open ports in the scanned set',
}

export function subnetOf(ip: string): string {
  if (ip.includes(':')) {
    const parts = ip.split(':')
    return parts.slice(0, 4).join(':') + '::/64'
  }
  return ip.split('.').slice(0, 3).join('.') + '.0/24'
}
