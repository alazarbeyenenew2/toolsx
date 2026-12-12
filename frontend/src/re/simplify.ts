/**
 * Expression clean-up after structuring:
 *  - propagate single-use / copy temporaries into their use sites,
 *  - recognise compiler "magic number" division and modulo by constants.
 */
import { eqE, mapE, walkE, hasSideEffect } from './ir';
import type { E, Node, Var } from './ir';
import { mapNodes, walkNodes } from './struct';

const N = (v: number | bigint, size: number): E => ({ t: 'num', v: BigInt(v), size });

/** strip integer casts */
const core = (e: E): E => (e.t === 'cast' && !e.float ? core(e.a) : e);

/** (x * M) >> n  (high half of a widening multiply): x, M and the total shift */
function highMul(e: E): { x: E; m: bigint; shift: number } | null {
  e = core(e);
  if (e.t === 'intr' && e.name === 'MUL_HIGH' && e.args[1]?.t === 'num') return { x: core(e.args[0]), m: BigInt.asUintN(e.size * 8, e.args[1].v), shift: e.size * 8 };
  if (e.t !== 'bin' || e.op !== '>>' || e.b.t !== 'num') return null;
  const sh = Number(e.b.v);
  const inner = core(e.a);
  if (inner.t === 'bin' && inner.op === '*' && inner.b.t === 'num' && sh >= 32) return { x: core(inner.a), m: BigInt.asUintN(64, inner.b.v), shift: sh };
  const h = highMul(inner);
  if (h) return { ...h, shift: h.shift + sh };
  return null;
}

/** divisor d for which M is a valid multiplier: M*d - 2^shift must be tiny (Granlund–Montgomery) */
function divisorFor(m: bigint, shift: number, bits: number, signed: boolean): number | null {
  if (!m || shift < bits) return null;
  const p = 1n << BigInt(shift);
  const d = (p + m / 2n) / m;
  if (d < 2n || d >= 1n << BigInt(bits - 1)) return null;
  const err = m * d - p;
  const lim = 1n << BigInt(shift - bits + (signed ? 1 : 0));
  if (err < 0n || err > lim || (signed && err === 0n && d & (d - 1n))) return null;
  return Number(d);
}

/** match signed / unsigned division by a constant */
export function matchDiv(e: E): { x: E; d: number; uns: boolean } | null {
  // signed:  q = (hi(x*M) [+ x]) >> s  -  (x >> 31)
  if (e.t === 'bin' && e.op === '-') {
    const sign = core(e.b);
    if (sign.t === 'bin' && sign.op === '>>' && sign.b.t === 'num' && (sign.b.v === 31n || sign.b.v === 63n)) {
      const x = core(sign.a);
      const bits = sign.b.v === 31n ? 32 : 64;
      let a = core(e.a);
      let s = 0;
      if (a.t === 'bin' && a.op === '>>' && a.b.t === 'num' && !a.uns && !highMul(a)) {
        s = Number(a.b.v);
        a = core(a.a);
      }
      if (a.t === 'bin' && a.op === '+' && eqE(core(a.b), x)) a = core(a.a); // multiplier >= 2^31: hi(x*M) + x
      const h = highMul(a);
      if (h && eqE(h.x, x)) {
        const d = divisorFor(BigInt.asUintN(bits, h.m), h.shift + s, bits, true);
        if (d) return { x, d, uns: false };
      }
    }
  }
  // clang signed:  q = (hi(x*M) >> s) + (x*M >>> 63)   (adds the sign bit of the product)
  if (e.t === 'bin' && e.op === '+') {
    const sb = core(e.b);
    if (sb.t === 'bin' && sb.op === '>>' && sb.b.t === 'num' && sb.b.v === 63n) {
      const prod = core(sb.a);
      if (prod.t === 'bin' && prod.op === '*' && prod.b.t === 'num') {
        const x = core(prod.a);
        let a = core(e.a);
        let s = 0;
        if (a.t === 'bin' && a.op === '>>' && a.b.t === 'num' && !a.uns && core(a.a).t !== 'bin') {
          s = Number(a.b.v);
          a = core(a.a);
        }
        const h = highMul(a);
        if (h && eqE(h.x, x) && h.m === BigInt.asUintN(64, prod.b.v)) {
          const d = divisorFor(BigInt.asUintN(32, h.m), h.shift + s, 32, true);
          if (d) return { x, d, uns: false };
        }
      }
    }
  }
  // unsigned:  q = hi(x*M) >> s
  const h = highMul(e);
  if (h) {
    const d = divisorFor(h.m, h.shift, 32, false) ?? divisorFor(h.m, h.shift, 64, false);
    if (d) return { x: h.x, d, uns: true };
  }
  return null;
}

/** k such that e == k*q */
function multipleOf(e: E, q: E): number | null {
  e = core(e);
  if (eqE(e, core(q))) return 1;
  if (e.t !== 'bin') return null;
  if (e.op === '+' || e.op === '-') {
    const a = multipleOf(e.a, q);
    const b = multipleOf(e.b, q);
    if (a === null || b === null) return null;
    return e.op === '+' ? a + b : a - b;
  }
  if (e.op === '*' && e.b.t === 'num') {
    const a = multipleOf(e.a, q);
    return a === null ? null : a * Number(e.b.v);
  }
  if (e.op === '<<' && e.b.t === 'num') {
    const a = multipleOf(e.a, q);
    return a === null ? null : a * 2 ** Number(e.b.v);
  }
  return null;
}

function findDiv(e: E): Extract<E, { t: 'bin' }> | null {
  let r: Extract<E, { t: 'bin' }> | null = null;
  walkE(e, (x) => {
    if (!r && x.t === 'bin' && x.op === '/') r = x;
  });
  return r;
}

export function simplifyE(e0: E): E {
  return mapE(e0, (e) => {
    const dv = matchDiv(e);
    if (dv) {
      if (dv.uns && dv.x.t === 'var' && !dv.x.v.elem) dv.x.v.unsigned = true;
      return { t: 'bin', op: '/', a: dv.x, b: N(dv.d, 4), size: 4, uns: dv.uns };
    }
    // x - (x / d) * d  ->  x % d
    if (e.t === 'bin' && e.op === '-') {
      const q = findDiv(e.b);
      if (q && eqE(core(q.a), core(e.a)) && q.b.t === 'num' && multipleOf(e.b, q) === Number(q.b.v)) return { t: 'bin', op: '%', a: e.a, b: q.b, size: e.size, uns: q.uns };
    }
    if (e.t === 'un' && e.op === '-' && e.a.t === 'un' && e.a.op === '-') return e.a.a;
    return e;
  });
}

// ---------------------------------------------------------------- temporaries

function varsIn(e: E): Set<Var> {
  const s = new Set<Var>();
  walkE(e, (x) => {
    if (x.t === 'var' || x.t === 'addr') s.add(x.v);
  });
  return s;
}

const readsMemory = (e: E) => {
  let m = false;
  walkE(e, (x) => {
    if (x.t === 'load' || x.t === 'idx' || x.t === 'call' || (x.t === 'var' && (x.v.kind === 'global' || x.v.addrTaken))) m = true;
  });
  return m;
};

function effects(n: Node): { vars: Set<Var>; mem: boolean; side: boolean } {
  const vars = new Set<Var>();
  let mem = false;
  let side = false;
  walkNodes(
    [n],
    (e) => {
      if (e.t === 'call' || (e.t === 'intr' && /^(memset|memcpy|syscall)/.test(e.name))) {
        mem = true;
        side = true;
      }
    },
    (s) => {
      if (s.t === 'assign') {
        if (s.dst.t === 'var') {
          vars.add(s.dst.v);
          if (s.dst.v.kind === 'global' || s.dst.v.addrTaken) mem = true;
        } else mem = true;
      }
      if (s.t === 'asm') mem = side = true;
    },
  );
  return { vars, mem, side };
}

function occurrences(list: Node[], v: Var): number {
  let n = 0;
  walkNodes(list, (e) => {
    if ((e.t === 'var' || e.t === 'addr') && e.v === v) n++;
  });
  return n;
}

/** Propagate single-definition temporaries into later statements of the same list. */
export function propagate(body: Node[]): Node[] {
  const defs = new Map<Var, number>();
  walkNodes(
    body,
    () => {},
    (s) => {
      if (s.t === 'assign' && s.dst.t === 'var') defs.set(s.dst.v, (defs.get(s.dst.v) ?? 0) + 1);
    },
  );
  const total = new Map<Var, number>();
  walkNodes(body, (e) => {
    if (e.t === 'var' || e.t === 'addr') total.set(e.v, (total.get(e.v) ?? 0) + 1);
  });

  const run = (list: Node[]): Node[] => {
    let out = list.map((n): Node => {
      if (n.t === 'if') return { ...n, then: run(n.then), else: run(n.else) };
      if (n.t === 'while' || n.t === 'dowhile' || n.t === 'for') return { ...n, body: run(n.body) } as Node;
      if (n.t === 'switch') return { ...n, cases: n.cases.map((c) => ({ ...c, body: run(c.body) })) };
      return n;
    });
    // copy coalescing:  A = f();  B = A;  ...A...   ->   B = f();  ...B...
    for (let i = 0; i + 1 < out.length; i++) {
      const a = out[i];
      const b = out[i + 1];
      if (a.t !== 'stmt' || a.s.t !== 'assign' || a.s.dst.t !== 'var' || b.t !== 'stmt' || b.s.t !== 'assign' || b.s.dst.t !== 'var' || b.s.src.t !== 'var') continue;
      const A = a.s.dst.v;
      const B = b.s.dst.v;
      if (b.s.src.v !== A || !A.fresh || defs.get(A) !== 1 || B.kind === 'global' || B.addrTaken || A === B || B.size < A.size) continue;
      if (varsIn(a.s.src).has(B)) continue;
      const rest = out.slice(i + 2);
      if (occurrences(rest, A) + 1 !== (total.get(A) ?? 0) - 1) continue;
      let bad = false;
      for (const r of rest) if (occurrences([r], A) && effects(r).vars.has(B)) bad = true;
      if (bad) continue;
      if (!B.elem && A.elem) B.elem = A.elem;
      const repl = (e: E): E => (e.t === 'var' && e.v === A ? { t: 'var', v: B } : e);
      out = [...out.slice(0, i), { ...a, s: { ...a.s, dst: { t: 'var', v: B }, addrs: [...a.s.addrs, ...b.s.addrs] } }, ...mapNodes(rest, repl)];
    }
    for (let i = 0; i < out.length; i++) {
      const n = out[i];
      if (n.t !== 'stmt' || n.s.t !== 'assign' || n.s.dst.t !== 'var') continue;
      const T = n.s.dst.v;
      if (!T.fresh || defs.get(T) !== 1) continue;
      const src = simplifyE(n.s.src);
      const uses = (total.get(T) ?? 0) - 1;
      if (uses <= 0 || occurrences(out.slice(i + 1), T) !== uses) continue;
      const isCopy = src.t === 'var' || src.t === 'num' || src.t === 'addr' || src.t === 'str' || src.t === 'fn';
      const isDiv = src.t === 'bin' && (src.op === '/' || src.op === '%') && src.b.t === 'num' && (src.a.t === 'var' || src.a.t === 'num');
      // x * MAGIC products feed division patterns: duplicating them is cheap and lets them be recognised
      const isMagic = src.t === 'bin' && src.op === '*' && src.b.t === 'num' && core(src.a).t === 'var' && BigInt.asUintN(64, src.b.v) > 0xffffn;
      if (uses > 1 && !isCopy && !isDiv && !isMagic) continue;
      const side = hasSideEffect(src);
      if (side && uses !== 1) continue;
      // nothing between the definition and the last use may change what src reads
      let last = i + 1;
      for (let k = i + 1; k < out.length; k++) if (occurrences([out[k]], T)) last = k;
      const deps = varsIn(src);
      const mem = readsMemory(src) || side;
      let ok = true;
      for (let k = i + 1; k <= last; k++) {
        const a = effects(out[k]);
        const useHere = k === last;
        // in the statement that uses T, only earlier side effects matter; be conservative for non-copies
        if (useHere && (isCopy || (!side && !mem))) break;
        if (useHere) {
          if (out[k].t !== 'stmt' && !side) break;
          if (side && a.side && !(out[k].t === 'stmt' && callCount(out[k]) <= 1)) ok = false;
          break;
        }
        if ([...deps].some((d) => a.vars.has(d)) || (mem && a.mem) || (side && a.side)) ok = false;
      }
      if (!ok) continue;
      const repl = (e: E): E => (e.t === 'var' && e.v === T ? src : e);
      const defAddrs = n.s.addrs;
      const rest = out.slice(i + 1).map((m) => (occurrences([m], T) ? withAddrs(m, defAddrs) : m));
      out = [...out.slice(0, i), ...mapNodes(rest, repl)];
      i--;
    }
    return out;
  };
  let res = run(body);
  res = mapNodes(res, (e) => simplifyE(e));
  return res;
}

/** credit the instructions of a folded definition to the statement that now contains it */
function withAddrs(n: Node, addrs: number[]): Node {
  if (!addrs.length) return n;
  if (n.t === 'stmt') return { ...n, s: { ...n.s, addrs: [...n.s.addrs, ...addrs] } };
  if (n.t === 'if' || n.t === 'while' || n.t === 'dowhile' || n.t === 'for' || n.t === 'switch') return { ...n, addrs: [...n.addrs, ...addrs] } as Node;
  return n;
}

function callCount(n: Node): number {
  let c = 0;
  walkNodes([n], (e) => {
    if (e.t === 'call') c++;
  });
  return c;
}
