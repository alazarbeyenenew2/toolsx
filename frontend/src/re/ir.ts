/** Expression / statement IR shared by the decompiler passes and the printer. */

export interface Var {
  name: string;
  kind: 'param' | 'local' | 'reg' | 'global' | 'in' | 'stack';
  size: number;
  /** stack offset relative to the entry RSP (locals < 0) */
  off?: number;
  addr?: number;
  float?: boolean;
  /** element size when the variable is used as a pointer */
  elem?: number;
  elemFloat?: boolean;
  /** array element size and length (address-taken stack arrays / global arrays) */
  arrayElem?: number;
  arrayLen?: number;
  addrTaken?: boolean;
  unsigned?: boolean;
  /** register family for register-backed variables */
  fam?: string;
  index?: number;
  /** single-block temporary (safe to propagate) */
  fresh?: boolean;
  /** explicit C type (e.g. main's argv) */
  ctype?: string;
}

export type BinOp = '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '<<' | '>>';
export type CmpOp = '==' | '!=' | '<' | '<=' | '>' | '>=';

export type E =
  | { t: 'num'; v: bigint; size: number; hex?: boolean; float?: boolean }
  | { t: 'var'; v: Var }
  | { t: 'bin'; op: BinOp; a: E; b: E; size: number; uns?: boolean; float?: boolean }
  | { t: 'un'; op: '-' | '~' | '!'; a: E; size: number }
  | { t: 'load'; addr: E; size: number; float?: boolean }
  | { t: 'addr'; v: Var }
  | { t: 'fn'; name: string; addr: number }
  | { t: 'str'; s: string; wide: boolean }
  | { t: 'call'; fn: E; args: E[]; size: number; float?: boolean; ptr?: boolean }
  | { t: 'cast'; size: number; signed: boolean; float?: boolean; a: E }
  | { t: 'cmp'; op: CmpOp; a: E; b: E; uns: boolean }
  | { t: 'tern'; c: E; a: E; b: E; size: number }
  | { t: 'logic'; op: '&&' | '||'; a: E; b: E }
  | { t: 'intr'; name: string; args: E[]; size: number }
  | { t: 'idx'; base: E; index: E; size: number; float?: boolean }
  | { t: 'raw'; text: string; size: number };

export type S =
  | { t: 'assign'; dst: E; src: E; addrs: number[] }
  | { t: 'expr'; e: E; addrs: number[] }
  | { t: 'ret'; e?: E; addrs: number[] }
  | { t: 'asm'; text: string; addrs: number[] }
  | { t: 'comment'; text: string; addrs: number[] };

export type Node =
  | { t: 'stmt'; s: S }
  | { t: 'if'; c: E; then: Node[]; else: Node[]; addrs: number[] }
  | { t: 'while'; c: E | null; body: Node[]; addrs: number[] }
  | { t: 'dowhile'; c: E; body: Node[]; addrs: number[] }
  | { t: 'for'; init: S | null; c: E; step: S | null; body: Node[]; addrs: number[] }
  | { t: 'switch'; e: E; cases: { values: number[]; body: Node[] }[]; addrs: number[] }
  | { t: 'break' }
  | { t: 'continue' }
  | { t: 'goto'; label: string; addrs: number[] }
  | { t: 'label'; name: string; block: number };

export const num = (v: bigint | number, size: number, hex = false): E => ({ t: 'num', v: BigInt(v), size, hex });

export function sizeOf(e: E): number {
  switch (e.t) {
    case 'num':
    case 'bin':
    case 'un':
    case 'load':
    case 'call':
    case 'cast':
    case 'tern':
    case 'intr':
    case 'idx':
    case 'raw':
      return e.size;
    case 'var':
      return e.v.size;
    case 'cmp':
    case 'logic':
      return 1;
    default:
      return 8;
  }
}

export function isFloat(e: E): boolean {
  switch (e.t) {
    case 'num':
    case 'bin':
    case 'load':
    case 'call':
    case 'cast':
    case 'idx':
      return !!e.float;
    case 'var':
      return !!e.v.float;
    case 'tern':
      return isFloat(e.a);
    default:
      return false;
  }
}

export function eqE(a: E, b: E): boolean {
  if (a.t !== b.t) return false;
  switch (a.t) {
    case 'num':
      return a.v === (b as typeof a).v;
    case 'var':
    case 'addr':
      return a.v === (b as typeof a).v;
    case 'fn':
      return a.addr === (b as typeof a).addr;
    case 'str':
      return a.s === (b as typeof a).s;
    case 'bin': {
      const o = b as typeof a;
      return a.op === o.op && eqE(a.a, o.a) && eqE(a.b, o.b);
    }
    case 'un':
      return a.op === (b as typeof a).op && eqE(a.a, (b as typeof a).a);
    case 'load':
      return a.size === (b as typeof a).size && eqE(a.addr, (b as typeof a).addr);
    case 'cast':
      return a.size === (b as typeof a).size && a.signed === (b as typeof a).signed && eqE(a.a, (b as typeof a).a);
    case 'idx': {
      const o = b as typeof a;
      return a.size === o.size && eqE(a.base, o.base) && eqE(a.index, o.index);
    }
    case 'cmp': {
      const o = b as typeof a;
      return a.op === o.op && eqE(a.a, o.a) && eqE(a.b, o.b);
    }
    default:
      return false;
  }
}

/** Visit every sub-expression. */
export function walkE(e: E, f: (x: E) => void) {
  f(e);
  switch (e.t) {
    case 'bin':
    case 'cmp':
    case 'logic':
      walkE(e.a, f);
      walkE(e.b, f);
      break;
    case 'un':
    case 'cast':
      walkE(e.a, f);
      break;
    case 'load':
      walkE(e.addr, f);
      break;
    case 'call':
      walkE(e.fn, f);
      e.args.forEach((x) => walkE(x, f));
      break;
    case 'tern':
      walkE(e.c, f);
      walkE(e.a, f);
      walkE(e.b, f);
      break;
    case 'intr':
      e.args.forEach((x) => walkE(x, f));
      break;
    case 'idx':
      walkE(e.base, f);
      walkE(e.index, f);
      break;
  }
}

/** Rebuild an expression bottom-up. */
export function mapE(e: E, f: (x: E) => E): E {
  let n: E;
  switch (e.t) {
    case 'bin':
      n = { ...e, a: mapE(e.a, f), b: mapE(e.b, f) };
      break;
    case 'cmp':
      n = { ...e, a: mapE(e.a, f), b: mapE(e.b, f) };
      break;
    case 'logic':
      n = { ...e, a: mapE(e.a, f), b: mapE(e.b, f) };
      break;
    case 'un':
      n = { ...e, a: mapE(e.a, f) };
      break;
    case 'cast':
      n = { ...e, a: mapE(e.a, f) };
      break;
    case 'load':
      n = { ...e, addr: mapE(e.addr, f) };
      break;
    case 'call':
      n = { ...e, fn: mapE(e.fn, f), args: e.args.map((x) => mapE(x, f)) };
      break;
    case 'tern':
      n = { ...e, c: mapE(e.c, f), a: mapE(e.a, f), b: mapE(e.b, f) };
      break;
    case 'intr':
      n = { ...e, args: e.args.map((x) => mapE(x, f)) };
      break;
    case 'idx':
      n = { ...e, base: mapE(e.base, f), index: mapE(e.index, f) };
      break;
    default:
      n = e;
  }
  return f(n);
}

export function hasSideEffect(e: E): boolean {
  let s = false;
  walkE(e, (x) => {
    if (x.t === 'call' || (x.t === 'intr' && /^(syscall|__|memcpy|memset)/.test(x.name))) s = true;
  });
  return s;
}

const NEG: Record<CmpOp, CmpOp> = { '==': '!=', '!=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>' };

export function negate(c: E): E {
  if (c.t === 'cmp') return { ...c, op: NEG[c.op] };
  if (c.t === 'un' && c.op === '!') return c.a;
  if (c.t === 'logic') return { t: 'logic', op: c.op === '&&' ? '||' : '&&', a: negate(c.a), b: negate(c.b) };
  return { t: 'un', op: '!', a: c, size: 1 };
}
