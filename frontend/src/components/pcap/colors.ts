// Protocol → color. Color follows the protocol family (never its rank), from
// the validated 8-slot categorical palette (dark steps, checked against the
// app surface #0a0c0f: CVD ΔE ≥ 8.4, normal-vision ΔE ≥ 19.3, ≥ 3:1 contrast).
export const FAMILY = [
  { key: 'tls', label: 'TLS / HTTPS / QUIC', color: '#3987e5' },
  { key: 'http', label: 'HTTP', color: '#d95926' },
  { key: 'dns', label: 'DNS / name services', color: '#199e70' },
  { key: 'tcp', label: 'Other TCP', color: '#c98500' },
  { key: 'udp', label: 'Other UDP', color: '#d55181' },
  { key: 'icmp', label: 'ICMP', color: '#008300' },
  { key: 'link', label: 'ARP / DHCP / link', color: '#9085e9' },
  { key: 'clear', label: 'Remote access & mail', color: '#e66767' },
  { key: 'other', label: 'Other', color: '#5c6576' },
] as const

export type Family = (typeof FAMILY)[number]['key']

const map: Record<string, Family> = {
  TLS: 'tls', HTTPS: 'tls', 'HTTPS-Alt': 'tls', QUIC: 'tls', IMAPS: 'tls', POP3S: 'tls', SMTPS: 'tls', LDAPS: 'tls',
  HTTP: 'http', 'HTTP-Alt': 'http', SSDP: 'http',
  DNS: 'dns', mDNS: 'dns', LLMNR: 'dns', NBNS: 'dns',
  TCP: 'tcp', UDP: 'udp',
  ICMP: 'icmp', ICMPv6: 'icmp', IGMP: 'icmp',
  ARP: 'link', DHCP: 'link', DHCPv6: 'link', LLDP: 'link', STP: 'link', LLC: 'link', EAPOL: 'link', NTP: 'link',
  SSH: 'clear', Telnet: 'clear', FTP: 'clear', 'FTP-DATA': 'clear', SMTP: 'clear', POP3: 'clear', IMAP: 'clear', RDP: 'clear',
  VNC: 'clear', SMB: 'clear', MSRPC: 'clear', NetBIOS: 'clear', Kerberos: 'clear', LDAP: 'clear',
}

const UDPish = new Set(['SNMP', 'TFTP', 'Syslog', 'IKE', 'STUN', 'WireGuard', 'IPsec-NAT', 'NetBIOS'])

export function familyOf(proto: string): Family {
  return map[proto] ?? (UDPish.has(proto) ? 'udp' : proto ? 'tcp' : 'other')
}

const colorByFamily = Object.fromEntries(FAMILY.map((f) => [f.key, f.color])) as Record<Family, string>

export function protoColor(proto: string): string {
  if (proto === 'Other' || proto === 'IPv4' || proto === 'IPv6' || proto === '802.11') return colorByFamily.other
  return colorByFamily[familyOf(proto)]
}

export function familyColor(f: Family): string { return colorByFamily[f] }

export const SEVERITY_TONE = { high: 'bad', medium: 'warn', low: 'info', info: 'neutral' } as const
