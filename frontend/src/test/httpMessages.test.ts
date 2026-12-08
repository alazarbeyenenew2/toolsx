import { describe, expect, it } from 'vitest'
import { extractHttp } from '@/components/pcap/httpMessages'
import type { PcapChunk, PcapHTTP } from '@/lib/pcapTypes'

const ch = (dir: number, pkt: number, s: string): PcapChunk => ({ dir, t: pkt, pkt, data: btoa(s) })
const rec = (o: Partial<PcapHTTP>): PcapHTTP => ({ t: 0, pkt: 1, flow: 0, client: 0, server: 1, method: 'GET', host: 'x', uri: '/', ...o })

describe('extractHttp', () => {
  it('pairs a single request with its response', () => {
    const chunks = [
      ch(0, 4, 'GET /admin HTTP/1.1\r\nHost: x\r\n\r\n'),
      ch(1, 6, 'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello'),
    ]
    const m = extractHttp(chunks, rec({ pkt: 4, uri: '/admin', resp_pkt: 6 }))
    expect(m.req).toBe('GET /admin HTTP/1.1\r\nHost: x\r\n')
    expect(m.resp).toBe('HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello')
  })

  it('picks the right message on a keep-alive connection', () => {
    const chunks = [
      ch(0, 4, 'GET /a HTTP/1.1\r\nHost: x\r\n\r\n'),
      ch(1, 6, 'HTTP/1.1 200 OK\r\n\r\nA'),
      ch(0, 8, 'GET /b HTTP/1.1\r\nHost: x\r\n\r\nGET /c HTTP/1.1\r\nHost: x\r\n\r\n'),
      ch(1, 10, 'HTTP/1.1 404 Not Found\r\n\r\nB\r\nHTTP/1.1 302 Found\r\nLocation: /\r\n\r\n'),
    ]
    const c = extractHttp(chunks, rec({ pkt: 8, uri: '/c', resp_pkt: 10 }))
    expect(c.req.startsWith('GET /c ')).toBe(true)
    expect(c.resp.startsWith('HTTP/1.1 302 Found')).toBe(true)
    const a = extractHttp(chunks, rec({ pkt: 4, uri: '/a' }))
    expect(a.resp).toBe('HTTP/1.1 200 OK\r\n\r\nA')
  })

  it('returns an empty response when the server never answered', () => {
    const m = extractHttp([ch(0, 4, 'POST /x HTTP/1.1\r\n\r\n')], rec({ pkt: 4, method: 'POST', uri: '/x' }))
    expect(m.req.startsWith('POST /x')).toBe(true)
    expect(m.resp).toBe('')
  })
})
