// Pull one HTTP request and its response out of a reassembled TCP stream.
import type { PcapChunk, PcapHTTP } from '@/lib/pcapTypes'

function b64text(s: string): string {
  const bin = atob(s)
  let out = ''
  for (let i = 0; i < bin.length; i++) {
    const c = bin.charCodeAt(i)
    out += c === 10 || c === 13 || c === 9 || (c >= 32 && c < 127) ? bin[i] : '·'
  }
  return out
}

const REQ_START = /(?:^|\r?\n)(?=[A-Z]{3,10} \S+ HTTP\/\d(?:\.\d)?\r?\n)/g
const RESP_START = /(?:^|\r?\n)(?=HTTP\/\d(?:\.\d)? \d{3}[^\r\n]*\r?\n)/g

/** Split a reassembled chunk into individual messages by start-line. */
function splitMessages(text: string, re: RegExp): string[] {
  const starts: number[] = []
  re.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = re.exec(text))) {
    const at = m.index + m[0].length
    if (starts[starts.length - 1] !== at) starts.push(at)
    if (m[0].length === 0) re.lastIndex++
  }
  if (starts.length === 0) return [text]
  if (starts[0] > 0 && text.slice(0, starts[0]).trim()) starts.unshift(0)
  return starts.map((s, i) => text.slice(s, starts[i + 1] ?? text.length).replace(/\r?\n$/, ''))
}

/** Last chunk in direction `dir` that starts at or before frame `pkt`. */
function chunkAt(chunks: PcapChunk[], dir: number, pkt: number): number {
  let ix = -1
  chunks.forEach((c, i) => { if (c.dir === dir && c.pkt <= pkt) ix = i })
  return ix
}

export function extractHttp(chunks: PcapChunk[], rec: PcapHTTP): { req: string; resp: string } {
  const ri = chunkAt(chunks, 0, rec.pkt)
  if (ri < 0) return { req: '', resp: '' }
  const reqs = splitMessages(b64text(chunks[ri].data), REQ_START)
  const line = `${rec.method} ${rec.uri}`
  let k = reqs.findIndex((r) => r.startsWith(line))
  if (k < 0) k = 0
  const req = reqs[k] ?? ''

  // The response is the server chunk holding resp_pkt, or else the next one
  // after the request.
  let si = rec.resp_pkt ? chunkAt(chunks, 1, rec.resp_pkt) : -1
  if (si < ri) si = chunks.findIndex((c, i) => i > ri && c.dir === 1)
  if (si < 0) return { req, resp: '' }
  const resps = splitMessages(b64text(chunks[si].data), RESP_START)
  // Pipelined/keep-alive: the k-th request in a client run pairs with the
  // k-th response in the following server run.
  const resp = resps[Math.min(k, resps.length - 1)] ?? ''
  return { req, resp }
}
