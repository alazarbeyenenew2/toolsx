/** Decompiler front door: function -> structured, tokenised C with an address <-> line map. */
import type { Func, Program } from './analyze';
import { Lifter } from './lift';
import type { LiftedFunc } from './lift';
import { structure, mapNodes, walkNodes } from './struct';
import { Printer, typeName, varType, lineText } from './print';
import type { CLine } from './print';
import type { E, Node, Var } from './ir';
import { propagate } from './simplify';

export interface Decompiled {
  addr: number;
  name: string;
  lines: CLine[];
  /** instruction address -> indexes of C lines produced from it */
  addrLines: Map<number, number[]>;
  /** jumps, dead stores etc. with no C of their own -> the nearest statement of the same block */
  weakLines: Map<number, number>;
  warnings: string[];
  text: string;
}

export function decompile(_prog: Program, lifter: Lifter, f: Func): Decompiled {
  const pr = new Printer();
  if (f.kind === 'thunk') {
    pr.tok('comment', `/* Thunk: jumps to the imported function ${f.thunkOf} (resolved by the dynamic linker) */`);
    pr.endLine();
    pr.tok('kw', 'extern ');
    pr.tok('fn', f.thunkOf ?? f.name);
    pr.tok('punc', '();');
    pr.endLine(f.order.flatMap((b) => f.blocks.get(b)!.ins.map((i) => i.addr)));
    return finish(f, pr.lines, []);
  }
  const lf = lifter.lift(f);
  let body = structure(lf);
  body = postpass(body, lf);

  // declarations
  const used = new Set<Var>();
  walkNodes(body, (e) => {
    if ((e.t === 'var' || e.t === 'addr') && e.v.kind !== 'param' && e.v.kind !== 'global') used.add(e.v);
  });
  const decl = [...used].sort((a, b) => {
    const ka = a.kind === 'local' || a.kind === 'stack' ? 1 : 0;
    const kb = b.kind === 'local' || b.kind === 'stack' ? 1 : 0;
    if (ka !== kb) return ka - kb;
    if (ka) return (a.off ?? 0) - (b.off ?? 0);
    return a.name.localeCompare(b.name, undefined, { numeric: true });
  });

  // register temporaries get names from their final type: iVar, uVar, lVar, pcVar, piVar ...
  let vn = 0;
  for (const v of decl) {
    if (v.kind !== 'reg') continue;
    vn++;
    const t = varType(v);
    const base = (x: string) => ({ char: 'c', uchar: 'b', short: 's', ushort: 'us', int: 'i', uint: 'u', long: 'l', ulong: 'ul', float: 'f', double: 'd' })[x] ?? 'x';
    const pre = t.endsWith('*') ? 'p' + base(t.replace(/\s*\*+$/, '').trim()) : base(t);
    v.name = `${pre}Var${vn}`;
  }

  // signature
  const isMain = f.name === 'main';
  if (isMain) {
    const [a, b, c] = lf.params;
    if (a) Object.assign(a, { name: 'argc', ctype: 'int' });
    if (b) Object.assign(b, { name: 'argv', ctype: 'char **', elem: 8 });
    if (c) Object.assign(c, { name: 'envp', ctype: 'char **', elem: 8 });
  }
  pr.tok('type', lf.sig.ret ? (lf.sig.retFloat ? typeName(lf.sig.ret, { float: true }) : returnType(body, lf.sig.ret)) : 'void');
  pr.tok('plain', ' ');
  pr.tok('fn', f.name);
  pr.tok('punc', '(');
  if (!lf.params.length) pr.tok('type', 'void');
  lf.params.forEach((p, i) => {
    if (i) pr.tok('punc', ', ');
    pr.tok('type', varType(p));
    pr.tok('plain', varType(p).endsWith('*') ? '' : ' ');
    pr.tok('param', p.name);
  });
  pr.tok('punc', ')');
  pr.endLine([...lf.frameAddrs, ...spillAddrs]);
  pr.tok('punc', '{');
  pr.endLine();
  for (const v of decl) {
    pr.tok('plain', '  ');
    const t = v.arrayLen ? typeName(v.arrayElem ?? 1, { float: v.float }) : varType(v);
    pr.tok('type', t);
    pr.tok('plain', t.endsWith('*') ? '' : ' ');
    pr.tok('var', v.name);
    if (v.arrayLen) pr.tok('punc', ` [${v.arrayLen}]`);
    pr.tok('punc', ';');
    pr.endLine();
  }
  if (decl.length) {
    pr.endLine();
  }
  const start = pr.lines.length;
  let endAddrs: number[] = [];
  const lastN = body[body.length - 1];
  if (lastN && lastN.t === 'stmt' && lastN.s.t === 'ret' && !lastN.s.e) {
    endAddrs = lastN.s.addrs;
    body = body.slice(0, -1);
  }
  pr.block(body);
  for (let i = start; i < pr.lines.length; i++) pr.lines[i].indent++;
  pr.tok('punc', '}');
  pr.endLine(endAddrs);
  spillAddrs = [];
  return finish(f, pr.lines, lf.warnings);
}

let spillAddrs: number[] = [];

/** return type from what is returned: string literals / typed pointers give pointer types */
function returnType(body: Node[], size: number): string {
  let t: string | null = null;
  let uns = false;
  walkNodes(
    body,
    () => {},
    (s) => {
      if (s.t !== 'ret' || !s.e || t) return;
      const e = s.e;
      if (e.t === 'str' || (e.t === 'tern' && (e.a.t === 'str' || e.b.t === 'str'))) t = 'char *';
      else if (e.t === 'var' && e.v.elem) t = varType(e.v);
      else if (e.t === 'var' && e.v.unsigned) uns = true;
      else if (e.t === 'bin' && e.uns && (e.op === '/' || e.op === '%' || e.op === '>>')) uns = true;
    },
  );
  return t ?? typeName(size, { uns });
}

function finish(f: Func, lines: CLine[], warnings: string[]): Decompiled {
  const addrLines = new Map<number, number[]>();
  lines.forEach((l, i) => {
    for (const a of l.addrs) {
      const arr = addrLines.get(a) ?? [];
      if (!arr.includes(i)) arr.push(i);
      addrLines.set(a, arr);
    }
  });
  // instructions that produced no C of their own: attach to the nearest statement in their basic block
  const weakLines = new Map<number, number>();
  for (const ba of f.order) {
    const ins = f.blocks.get(ba)!.ins;
    for (let k = 0; k < ins.length; k++) {
      if (addrLines.has(ins[k].addr)) continue;
      let line: number | undefined;
      for (let d = 1; d < ins.length && line === undefined; d++) {
        const prev = ins[k - d] && addrLines.get(ins[k - d].addr);
        const next = ins[k + d] && addrLines.get(ins[k + d].addr);
        if (prev) line = prev[prev.length - 1];
        else if (next) line = next[0];
      }
      if (line !== undefined) weakLines.set(ins[k].addr, line);
    }
  }
  const asm = lines.reduce((n, l) => n + (l.toks.some((t) => t.s === '__asm') ? 1 : 0), 0);
  if (asm) warnings = [...warnings, `${asm} instruction(s) had no C equivalent and are shown as __asm blocks.`];
  if (lines.some((l) => l.toks.some((t) => t.k === 'label'))) warnings = [...warnings, 'Some control flow could not be structured and uses goto.'];
  return { addr: f.addr, name: f.name, lines, addrLines, weakLines, warnings, text: lines.map(lineText).join('\n') };
}

// ---------------------------------------------------------------- post passes

function countVar(body: Node[], v: Var): number {
  let n = 0;
  walkNodes(body, (e) => {
    if ((e.t === 'var' || e.t === 'addr') && e.v === v) n++;
  });
  return n;
}

function postpass(body: Node[], lf: LiftedFunc): Node[] {
  // 1. parameter spills: "local_1c = param_1;" at the start, param never used again -> use param_1 directly
  const ren = new Map<Var, Var>();
  const keep: Node[] = [];
  let k = 0;
  for (; k < body.length; k++) {
    const n = body[k];
    if (n.t === 'label') {
      keep.push(n);
      continue;
    }
    if (n.t !== 'stmt' || n.s.t !== 'assign') break;
    const { dst, src } = n.s;
    const spillTarget = dst.t === 'var' && (dst.v.kind === 'local' || dst.v.kind === 'stack' || (dst.v.kind === 'reg' && !dst.v.fresh));
    if (dst.t === 'var' && spillTarget && !dst.v.addrTaken && src.t === 'var' && src.v.kind === 'param' && countVar(body, src.v) === 1 && !ren.has(dst.v) && dst.v.size >= src.v.size) {
      ren.set(dst.v, src.v);
      if (dst.v.elem && !src.v.elem) src.v.elem = dst.v.elem;
      if (dst.v.unsigned) src.v.unsigned = true;
      if (dst.v.elemFloat) src.v.elemFloat = true;
      src.v.size = Math.max(src.v.size, dst.v.size);
      spillAddrs.push(...n.s.addrs);
      continue;
    }
    keep.push(n);
  }
  if (ren.size) {
    body = [...keep, ...body.slice(k)];
    body = mapNodes(body, (e) => (e.t === 'var' && ren.has(e.v) ? { t: 'var', v: ren.get(e.v)! } : e));
  }

  // 2. stack arrays: an address-taken local indexed with [i] absorbs the scalars that follow it
  const stackVars = new Map<number, Var>();
  walkNodes(body, (e) => {
    if ((e.t === 'var' || e.t === 'addr') && (e.v.kind === 'local' || e.v.kind === 'stack') && e.v.off !== undefined) stackVars.set(e.v.off, e.v);
  });
  const offs = [...stackVars.keys()].sort((a, b) => a - b);
  const elemMap = new Map<Var, { arr: Var; k: number }>();
  for (const off of offs) {
    const A = stackVars.get(off)!;
    if (elemMap.has(A)) continue;
    if (!A.arrayElem && A.addrTaken && A.size) {
      // &local passed somewhere and followed by same-sized scalars only ever initialised: an array
      let n = 1;
      while (stackVars.has(off + n * A.size) && stackVars.get(off + n * A.size)!.size === A.size && !stackVars.get(off + n * A.size)!.addrTaken) n++;
      if (n >= 3) A.arrayElem = A.size;
    }
    if (!A.arrayElem) continue;
    const el = A.arrayElem;
    let n = 1;
    while (stackVars.has(off + n * el) && stackVars.get(off + n * el)!.size <= el && !stackVars.get(off + n * el)!.arrayElem) n++;
    const next = offs.find((o) => o >= off + n * el);
    const top = lf.frame ? -8 : 0;
    const limit = Math.min(next ?? top, top);
    let len = n >= 2 ? n : Math.max(n, Math.floor((limit - off) / el));
    if (len * el > 0x4000 || len < 1) len = n;
    for (let i = 1; i < n; i++) elemMap.set(stackVars.get(off + i * el)!, { arr: A, k: i });
    A.arrayLen = len;
    A.size = el;
    elemMap.set(A, { arr: A, k: 0 });
  }
  if (elemMap.size) {
    body = mapNodes(body, (e): E => {
      if (e.t === 'var' && elemMap.has(e.v)) {
        const m = elemMap.get(e.v)!;
        return { t: 'idx', base: { t: 'addr', v: m.arr }, index: { t: 'num', v: BigInt(m.k), size: 8 }, size: m.arr.arrayElem!, float: e.v.float };
      }
      if (e.t === 'addr' && elemMap.has(e.v) && elemMap.get(e.v)!.k > 0) {
        const m = elemMap.get(e.v)!;
        return { t: 'bin', op: '+', a: { t: 'addr', v: m.arr }, b: { t: 'num', v: BigInt(m.k), size: 8 }, size: 8 };
      }
      if (e.t === 'idx' && e.base.t === 'var' && e.base.v.arrayLen) return { ...e, base: { t: 'addr', v: e.base.v } };
      return e;
    });
  }

  // 3. fold temporaries, recognise division by constants
  body = propagate(body);

  // 4. pointer types from usage: string literals are char *, pointer arithmetic keeps the element type
  for (let round = 0; round < 3; round++)
    walkNodes(
      body,
      () => {},
      (s) => {
        if (s.t !== 'assign' || s.dst.t !== 'var' || s.dst.v.elem || s.dst.v.size !== 8) return;
        const r = s.src;
        if (r.t === 'str') s.dst.v.elem = 1;
        else if (r.t === 'var' && r.v.elem) s.dst.v.elem = r.v.elem;
        else if (r.t === 'bin' && (r.op === '+' || r.op === '-') && r.a.t === 'var' && r.a.v.elem) s.dst.v.elem = r.a.v.elem;
      },
    );
  return body;
}
