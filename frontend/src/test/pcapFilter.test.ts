import { describe, expect, it } from 'vitest'
import { compileFilter, type FilterCtx } from '@/components/pcap/filter'
import type { PcapFlow, PcapHost, PcapPkt } from '@/lib/pcapTypes'

const h = (id: number, addr: string, extra: Partial<PcapHost> = {}): PcapHost => ({
  id, addr, kind: 'ipv4', scope: 'private', names: [], pkts_out: 0, pkts_in: 0, bytes_out: 0, bytes_in: 0,
  first: 0, last: 0, protocols: [], ports: [], peers: 0, ...extra,
})
const ctx: FilterCtx = {
  hosts: [h(0, '192.168.1.10'), h(1, '93.184.216.34', { scope: 'public', names: ['example.com'] }), h(2, '10.0.0.1')],
  flows: [
    { id: 0, proto: 'TCP', app: 'TLS', a: 0, b: 1, ap: 50000, bp: 443, pkts_ab: 0, pkts_ba: 0, bytes_ab: 0, bytes_ba: 0, payload_ab: 0, payload_ba: 0, start: 0, end: 0, state: 'open', retrans: 0, name: 'example.com' } as PcapFlow,
    { id: 1, proto: 'UDP', app: 'DNS', a: 0, b: 2, ap: 5555, bp: 53, pkts_ab: 0, pkts_ba: 0, bytes_ab: 0, bytes_ba: 0, payload_ab: 0, payload_ba: 0, start: 0, end: 0, state: '', retrans: 0 } as PcapFlow,
  ],
}
const pk = (x: Partial<PcapPkt>): PcapPkt => ({ i: 1, t: 0, s: 0, d: 1, p: 'TCP', l: 60, f: 0, n: '', o: 0, cl: 60, lt: 1, ...x })
const syn = pk({ i: 1, tf: 'S', sp: 50000, dp: 443 })
const hello = pk({ i: 2, p: 'TLS', l: 1500, sp: 50000, dp: 443, n: 'Client Hello (SNI=example.com)', tf: 'PA', pl: 500 })
const dns = pk({ i: 3, p: 'DNS', f: 1, d: 2, sp: 5555, dp: 53, n: 'Standard query 0x0007 A example.com' })
const all = [syn, hello, dns]
const run = (f: string) => {
  const p = compileFilter(f)!
  return all.filter((x) => p(x, ctx)).map((x) => x.i)
}

describe('display filter', () => {
  it('matches protocols by packet and flow', () => {
    expect(run('tls')).toEqual([1, 2])
    expect(run('tcp')).toEqual([1, 2])
    expect(run('dns')).toEqual([3])
    expect(run('dns || http')).toEqual([3])
  })
  it('supports addresses, CIDR and negation', () => {
    expect(run('ip.dst == 10.0.0.0/8')).toEqual([3])
    expect(run('ip.addr == 93.184.216.34 && !syn')).toEqual([2])
    expect(run('not ip.addr == 10.0.0.1')).toEqual([1, 2])
  })
  it('supports numeric comparisons and shorthand', () => {
    expect(run('len > 1000')).toEqual([2])
    expect(run('port 53')).toEqual([3])
    expect(run('tcp port 443')).toEqual([1, 2])
  })
  it('supports contains, regex, sets and strings', () => {
    expect(run('tcp.flags contains S')).toEqual([1])
    expect(run('host ~ ^example')).toEqual([1, 2])
    expect(run('dst.port in {53, 443}')).toEqual([1, 2, 3])
    expect(run('"client hello"')).toEqual([2])
    expect(run('scope == public')).toEqual([1, 2])
  })
  it('reports errors', () => {
    expect(() => compileFilter('ip.addr ==')).toThrow()
    expect(() => compileFilter('(tcp')).toThrow()
    expect(() => compileFilter('bogus.field == 1')).toThrow()
    expect(compileFilter('   ')).toBeNull()
  })
})
