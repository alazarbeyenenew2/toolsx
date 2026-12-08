// A small Wireshark-style display-filter language, compiled to a predicate.
//
//   tcp && ip.addr == 10.0.0.5          dns || http
//   port 443 and !tls                    ip.src == 192.168.0.0/16
//   len > 1000                            info contains "login"
//   tcp.flags contains S                  host ~ google
//   tcp.stream == 4   frame >= 100   retrans   syn   rst
//
// Operators: == != > < >= <= contains ~ (regex), in {a,b}; and/&&, or/||, not/!.
import type { PcapFlow, PcapHost, PcapPkt } from '@/lib/pcapTypes'

export interface FilterCtx { hosts: PcapHost[]; flows: PcapFlow[] }
export type Predicate = (p: PcapPkt, ctx: FilterCtx) => boolean

type Tok = { k: 'op' | 'word' | 'str' | 'lp' | 'rp' | 'lb' | 'rb' | 'comma'; v: string }

function lex(src: string): Tok[] {
  const out: Tok[] = []
  let i = 0
  while (i < src.length) {
    const c = src[i]
    if (/\s/.test(c)) { i++; continue }
    if (c === '(') { out.push({ k: 'lp', v: c }); i++; continue }
    if (c === ')') { out.push({ k: 'rp', v: c }); i++; continue }
    if (c === '{') { out.push({ k: 'lb', v: c }); i++; continue }
    if (c === '}') { out.push({ k: 'rb', v: c }); i++; continue }
    if (c === ',') { out.push({ k: 'comma', v: c }); i++; continue }
    const two = src.slice(i, i + 2)
    if (['&&', '||', '==', '!=', '>=', '<='].includes(two)) { out.push({ k: 'op', v: two }); i += 2; continue }
    if ('!<>~='.includes(c)) { out.push({ k: 'op', v: c === '=' ? '==' : c }); i++; continue }
    if (c === '"' || c === "'") {
      let j = i + 1
      let s = ''
      while (j < src.length && src[j] !== c) {
        if (src[j] === '\\' && j + 1 < src.length) j++
        s += src[j++]
      }
      if (j >= src.length) throw new Error('unterminated string')
      out.push({ k: 'str', v: s })
      i = j + 1
      continue
    }
    let j = i
    while (j < src.length && !/[\s(){},!<>=~&|"']/.test(src[j])) j++
    // IPv6 addresses contain ':' (allowed above); '!' inside a word is not.
    if (j === i) throw new Error(`unexpected '${c}'`)
    out.push({ k: 'word', v: src.slice(i, j) })
    i = j
  }
  return out
}

const AND = new Set(['&&', 'and'])
const OR = new Set(['||', 'or'])

// --- IP / CIDR -------------------------------------------------------------

function ip4ToInt(s: string): number | null {
  const m = s.split('.')
  if (m.length !== 4) return null
  let n = 0
  for (const x of m) {
    if (!/^\d{1,3}$/.test(x) || +x > 255) return null
    n = n * 256 + +x
  }
  return n
}

function addrMatcher(v: string): (addr: string) => boolean {
  const [base, bits] = v.split('/')
  if (bits !== undefined) {
    const b = ip4ToInt(base)
    const n = +bits
    if (b !== null && n >= 0 && n <= 32) {
      const mask = n === 0 ? 0 : (0xffffffff << (32 - n)) >>> 0
      return (a) => {
        const x = ip4ToInt(a)
        return x !== null && ((x & mask) >>> 0) === ((b & mask) >>> 0)
      }
    }
    // IPv6 prefix: compare textual prefix of the expanded form (good enough for /16../64 on full addresses).
    const lower = base.toLowerCase().replace(/::$/, ':')
    return (a) => a.toLowerCase().startsWith(lower)
  }
  const lv = v.toLowerCase()
  return (a) => a.toLowerCase() === lv
}

// --- Fields ----------------------------------------------------------------

type Getter = (p: PcapPkt, c: FilterCtx) => (string | number | undefined)[]

const host = (c: FilterCtx, i: number) => (i >= 0 ? c.hosts[i] : undefined)
const flow = (c: FilterCtx, p: PcapPkt) => (p.f >= 0 ? c.flows[p.f] : undefined)

const fields: Record<string, Getter> = {
  'ip.addr': (p, c) => [host(c, p.s)?.addr, host(c, p.d)?.addr],
  'ip.src': (p, c) => [host(c, p.s)?.addr],
  'ip.dst': (p, c) => [host(c, p.d)?.addr],
  'eth.addr': (p, c) => [host(c, p.s)?.mac, host(c, p.d)?.mac],
  host: (p, c) => [host(c, p.s)?.addr, host(c, p.d)?.addr, ...(host(c, p.s)?.names ?? []), ...(host(c, p.d)?.names ?? []), host(c, p.s)?.hostname, host(c, p.d)?.hostname, flow(c, p)?.name],
  'host.id': (p) => [p.s, p.d],
  port: (p) => [p.sp, p.dp],
  'tcp.port': (p, c) => (flow(c, p)?.proto === 'TCP' ? [p.sp, p.dp] : []),
  'udp.port': (p, c) => (flow(c, p)?.proto === 'UDP' ? [p.sp, p.dp] : []),
  'src.port': (p) => [p.sp],
  'dst.port': (p) => [p.dp],
  'tcp.srcport': (p) => [p.sp],
  'tcp.dstport': (p) => [p.dp],
  len: (p) => [p.l],
  'frame.len': (p) => [p.l],
  frame: (p) => [p.i],
  'frame.number': (p) => [p.i],
  time: (p) => [p.t],
  'frame.time_relative': (p) => [p.t],
  proto: (p, c) => [p.p, flow(c, p)?.app, flow(c, p)?.proto],
  protocol: (p, c) => [p.p, flow(c, p)?.app, flow(c, p)?.proto],
  info: (p) => [p.n],
  'tcp.flags': (p) => [p.tf ?? ''],
  'tcp.stream': (p) => [p.f],
  stream: (p) => [p.f],
  flow: (p) => [p.f],
  'tcp.len': (p) => [p.pl ?? 0],
  payload: (p) => [p.pl ?? 0],
  'tcp.seq': (p) => [p.sq ?? 0],
  'tcp.ack': (p) => [p.ak ?? 0],
  'tcp.window_size': (p) => [p.w ?? 0],
  'flow.state': (p, c) => [flow(c, p)?.state],
  'flow.name': (p, c) => [flow(c, p)?.name],
  'dns.qry.name': (p, c) => (p.p === 'DNS' || p.p === 'mDNS' ? [flow(c, p)?.name, p.n] : []),
  'http.host': (p, c) => (flow(c, p)?.app === 'HTTP' ? [flow(c, p)?.name] : []),
  'tls.sni': (p, c) => (flow(c, p)?.app === 'TLS' ? [flow(c, p)?.name] : []),
  scope: (p, c) => [host(c, p.s)?.scope, host(c, p.d)?.scope],
}

const ADDR_FIELDS = new Set(['ip.addr', 'ip.src', 'ip.dst'])

/** Bare words that are predicates on their own. */
function bare(w: string): Predicate {
  const lw = w.toLowerCase()
  switch (lw) {
    case 'retrans':
    case 'tcp.analysis.retransmission':
      return (p) => !!p.re
    case 'syn':
      return (p) => !!p.tf?.includes('S')
    case 'rst':
      return (p) => !!p.tf?.includes('R')
    case 'fin':
      return (p) => !!p.tf?.includes('F')
    case 'data':
      return (p) => (p.pl ?? 0) > 0
    case 'ip':
      return (p, c) => host(c, p.s)?.kind === 'ipv4'
    case 'ipv6':
      return (p, c) => host(c, p.s)?.kind === 'ipv6'
    case 'tls':
    case 'ssl':
      return (p, c) => p.p === 'TLS' || flow(c, p)?.app === 'TLS'
    case 'https':
      return (p, c) => p.p === 'TLS' || flow(c, p)?.app === 'TLS' || flow(c, p)?.app === 'HTTPS'
    case 'icmp':
      return (p) => p.p === 'ICMP' || p.p === 'ICMPv6'
    case 'broadcast':
      return (p, c) => host(c, p.d)?.scope === 'broadcast'
    case 'multicast':
      return (p, c) => host(c, p.d)?.scope === 'multicast'
    case 'public':
    case 'external':
      return (p, c) => host(c, p.s)?.scope === 'public' || host(c, p.d)?.scope === 'public'
  }
  if (/^[a-z][a-z0-9-]*$/i.test(w)) {
    return (p, c) => {
      if (p.p.toLowerCase() === lw) return true
      const f = flow(c, p)
      return !!f && (f.app.toLowerCase() === lw || f.proto.toLowerCase() === lw)
    }
  }
  throw new Error(`unknown filter term '${w}'`)
}

function compare(field: string, op: string, value: string | string[]): Predicate {
  const get = fields[field.toLowerCase()]
  if (!get) throw new Error(`unknown field '${field}'`)
  if (Array.isArray(value)) {
    const preds = value.map((v) => compare(field, '==', v))
    return (p, c) => preds.some((f) => f(p, c))
  }
  const num = Number(value)
  const isNum = value !== '' && !Number.isNaN(num)
  if (op === '==' || op === '!=') {
    let eq: (x: string | number | undefined) => boolean
    if (ADDR_FIELDS.has(field.toLowerCase())) {
      const m = addrMatcher(value)
      eq = (x) => typeof x === 'string' && m(x)
    } else if (isNum) {
      eq = (x) => x !== undefined && x !== '' && Number(x) === num
    } else {
      const lv = value.toLowerCase()
      eq = (x) => x !== undefined && String(x).toLowerCase() === lv
    }
    // Wireshark semantics: a != b on a multi-valued field means "no value equals b".
    return op === '==' ? (p, c) => get(p, c).some(eq) : (p, c) => !get(p, c).some(eq)
  }
  if (op === 'contains') {
    const lv = value.toLowerCase()
    return (p, c) => get(p, c).some((x) => x !== undefined && String(x).toLowerCase().includes(lv))
  }
  if (op === '~' || op === 'matches') {
    let re: RegExp
    try { re = new RegExp(value, 'i') } catch { throw new Error(`bad regex '${value}'`) }
    return (p, c) => get(p, c).some((x) => x !== undefined && re.test(String(x)))
  }
  if (!isNum) throw new Error(`'${op}' needs a number`)
  const cmp: Record<string, (x: number) => boolean> = {
    '>': (x) => x > num, '<': (x) => x < num, '>=': (x) => x >= num, '<=': (x) => x <= num,
  }
  const f = cmp[op]
  if (!f) throw new Error(`unknown operator '${op}'`)
  return (p, c) => get(p, c).some((x) => x !== undefined && x !== '' && f(Number(x)))
}

class Parser {
  i = 0
  t: Tok[]
  constructor(t: Tok[]) { this.t = t }
  peek() { return this.t[this.i] }
  next() { return this.t[this.i++] }
  isWord(set: Set<string>) {
    const t = this.peek()
    return !!t && (t.k === 'op' || t.k === 'word') && set.has(t.v.toLowerCase())
  }
  or(): Predicate {
    let l = this.and()
    while (this.isWord(OR)) {
      this.next()
      const a = l, b = this.and()
      l = (p, c) => a(p, c) || b(p, c)
    }
    return l
  }
  and(): Predicate {
    let l = this.not()
    while (this.peek() && (this.isWord(AND) || this.startsTerm())) {
      if (this.isWord(AND)) this.next() // juxtaposition also means AND
      const a = l, b = this.not()
      l = (p, c) => a(p, c) && b(p, c)
    }
    return l
  }
  startsTerm() {
    const t = this.peek()
    if (!t) return false
    if (t.k === 'lp' || t.k === 'str') return true
    if (t.k === 'op') return t.v === '!'
    return t.k === 'word' && !OR.has(t.v.toLowerCase()) && !AND.has(t.v.toLowerCase())
  }
  not(): Predicate {
    const t = this.peek()
    if (t && ((t.k === 'op' && t.v === '!') || (t.k === 'word' && t.v.toLowerCase() === 'not'))) {
      this.next()
      const inner = this.not()
      return (p, c) => !inner(p, c)
    }
    return this.primary()
  }
  value(): string | string[] {
    const t = this.next()
    if (!t) throw new Error('expected a value')
    if (t.k === 'lb') {
      const vals: string[] = []
      while (this.peek() && this.peek().k !== 'rb') {
        const v = this.next()
        if (v.k === 'comma') continue
        if (v.k !== 'word' && v.k !== 'str') throw new Error('bad set')
        vals.push(v.v)
      }
      if (!this.next()) throw new Error("missing '}'")
      return vals
    }
    if (t.k !== 'word' && t.k !== 'str') throw new Error('expected a value')
    return t.v
  }
  primary(): Predicate {
    const t = this.next()
    if (!t) throw new Error('unexpected end of filter')
    if (t.k === 'lp') {
      const e = this.or()
      if (this.next()?.k !== 'rp') throw new Error("missing ')'")
      return e
    }
    if (t.k === 'str') {
      const lv = t.v.toLowerCase()
      return (p) => p.n.toLowerCase().includes(lv)
    }
    if (t.k !== 'word') throw new Error(`unexpected '${t.v}'`)
    const nx = this.peek()
    const lw = t.v.toLowerCase()
    // "port 443", "host x" shorthand (BPF-like)
    if ((lw === 'port' || lw === 'host') && nx && (nx.k === 'word' || nx.k === 'str') && !AND.has(nx.v.toLowerCase()) && !OR.has(nx.v.toLowerCase())) {
      const v = this.value()
      return lw === 'port' ? compare('port', '==', v) : compare('host', 'contains', v)
    }
    if (nx && nx.k === 'op' && ['==', '!=', '>', '<', '>=', '<=', '~'].includes(nx.v)) {
      this.next()
      return compare(t.v, nx.v, this.value())
    }
    if (nx && nx.k === 'word' && ['contains', 'matches', 'in', 'eq', 'ne', 'gt', 'lt', 'ge', 'le'].includes(nx.v.toLowerCase())) {
      this.next()
      const op = ({ in: '==', eq: '==', ne: '!=', gt: '>', lt: '<', ge: '>=', le: '<=' } as Record<string, string>)[nx.v.toLowerCase()] ?? nx.v.toLowerCase()
      return compare(t.v, op, this.value())
    }
    return bare(t.v)
  }
}

/** Compile a filter; empty input matches everything. Throws on syntax errors. */
export function compileFilter(src: string): Predicate | null {
  if (!src.trim()) return null
  const p = new Parser(lex(src))
  const e = p.or()
  if (p.peek()) throw new Error(`unexpected '${p.peek().v}'`)
  return e
}

export const FILTER_EXAMPLES = [
  'tcp && port 443',
  'dns || http',
  'ip.addr == 192.168.0.0/16 && !tls',
  'len > 1000',
  'tcp.flags contains R',
  'retrans',
  'host ~ google',
  'info contains "password"',
  'tcp.stream == 3',
  'proto in {ssh, telnet, ftp}',
]
