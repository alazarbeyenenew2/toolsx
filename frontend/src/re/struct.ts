/**
 * Control-flow structuring: CFG of lifted blocks -> nested C statements
 * (if/else, while, do-while, for, switch, with goto as the fallback).
 */
import type { LiftedFunc } from './lift';
import { negate, eqE, walkE, mapE } from './ir';
import type { E, Node, S, Var } from './ir';

interface LoopCtx {
  header: number;
  body: Set<number>;
  follow?: number;
}
interface Ctx {
  stop: Set<number>;
  loop?: LoopCtx;
  inSwitch?: boolean;
}

export const labelName = (a: number) => `LAB_${a.toString(16).padStart(8, '0')}`;

export function structure(lf: LiftedFunc): Node[] {
  const f = lf.func;
  const blocks = lf.blocks;
  const nodes = [...blocks.keys()];
  const succ = (a: number) => (f.blocks.get(a)?.succs ?? []).filter((s) => blocks.has(s));
  const preds = new Map<number, number[]>();
  for (const a of nodes) for (const s of succ(a)) (preds.get(s) ?? preds.set(s, []).get(s)!).push(a);

  // reverse post order
  const rpo: number[] = [];
  {
    const seen = new Set<number>();
    const visit = (a: number) => {
      if (seen.has(a)) return;
      seen.add(a);
      for (const s of succ(a)) visit(s);
      rpo.push(a);
    };
    visit(f.addr);
    rpo.reverse();
  }
  const idx = new Map(rpo.map((a, i) => [a, i]));

  // dominators (Cooper–Harvey–Kennedy)
  const idom = new Map<number, number>([[f.addr, f.addr]]);
  const intersect = (a: number, b: number, dom: Map<number, number>, order: Map<number, number>) => {
    while (a !== b) {
      while (order.get(a)! > order.get(b)!) a = dom.get(a)!;
      while (order.get(b)! > order.get(a)!) b = dom.get(b)!;
    }
    return a;
  };
  for (let ch = true; ch; ) {
    ch = false;
    for (const a of rpo.slice(1)) {
      const ps = (preds.get(a) ?? []).filter((p) => idom.has(p));
      if (!ps.length) continue;
      let nd = ps[0];
      for (const p of ps.slice(1)) nd = intersect(p, nd, idom, idx);
      if (idom.get(a) !== nd) {
        idom.set(a, nd);
        ch = true;
      }
    }
  }
  const dominates = (a: number, b: number) => {
    for (let x = b, g = 0; g < 10000; g++) {
      if (x === a) return true;
      const n = idom.get(x);
      if (n === undefined || n === x) return x === a;
      x = n;
    }
    return false;
  };

  // post-dominators on the reverse graph with a virtual exit (-1)
  const EXIT = -1;
  const rsucc = (a: number) => (a === EXIT ? rpo.filter((n) => succ(n).length === 0) : preds.get(a) ?? []);
  const prpo: number[] = [];
  {
    const seen = new Set<number>();
    const visit = (a: number) => {
      if (seen.has(a)) return;
      seen.add(a);
      for (const s of rsucc(a)) visit(s);
      prpo.push(a);
    };
    visit(EXIT);
    prpo.reverse();
  }
  const pidx = new Map(prpo.map((a, i) => [a, i]));
  const ipdom = new Map<number, number>([[EXIT, EXIT]]);
  for (let ch = true; ch; ) {
    ch = false;
    for (const a of prpo.slice(1)) {
      const ps = (a === EXIT ? [] : succ(a).length ? succ(a) : [EXIT]).filter((p) => ipdom.has(p));
      if (!ps.length) continue;
      let nd = ps[0];
      for (const p of ps.slice(1)) nd = intersect(p, nd, ipdom, pidx);
      if (ipdom.get(a) !== nd) {
        ipdom.set(a, nd);
        ch = true;
      }
    }
  }
  const joinOf = (a: number) => {
    const j = ipdom.get(a);
    return j === undefined || j === EXIT ? undefined : skip(j);
  };

  // natural loops
  const loops = new Map<number, Set<number>>();
  for (const u of rpo)
    for (const h of succ(u)) {
      if (!dominates(h, u)) continue;
      const body = loops.get(h) ?? new Set([h]);
      const stack = [u];
      while (stack.length) {
        const x = stack.pop()!;
        if (body.has(x)) continue;
        body.add(x);
        for (const p of preds.get(x) ?? []) stack.push(p);
      }
      loops.set(h, body);
    }
  /** look through empty blocks that only jump onwards */
  const skip = (b: number | undefined): number | undefined => {
    let x = b;
    for (let k = 0; x !== undefined && k < 16; k++) {
      const lb = blocks.get(x);
      if (!lb || lb.stmts.length || loops.has(x) || (lb.term.k !== 'fall' && lb.term.k !== 'jmp')) break;
      const ss = succ(x);
      if (ss.length !== 1 || ss[0] === x) break;
      x = ss[0];
    }
    return x;
  };
  const commonPdom = (list: number[]): number | undefined => {
    let r: number | undefined = list[0];
    for (const x of list.slice(1)) {
      if (r === undefined || !ipdom.has(r) || !ipdom.has(x)) return undefined;
      r = intersect(r, x, ipdom, pidx);
    }
    return r === EXIT ? undefined : r;
  };
  const loopFollow = (h: number, body: Set<number>): number | undefined => {
    const exits = new Map<number, number>();
    for (const n of body) for (const s of succ(n)) if (!body.has(s)) exits.set(skip(s)!, (exits.get(skip(s)!) ?? 0) + 1);
    if (!exits.size) return undefined;
    if (exits.size === 1) return [...exits.keys()][0];
    const cp = commonPdom([...exits.keys()]);
    if (cp !== undefined && !body.has(cp)) return skip(cp);
    const fromHeader = succ(h).find((s) => !body.has(s));
    if (fromHeader !== undefined) return skip(fromHeader);
    // prefer an exit from a latch (do-while)
    for (const n of body) if (succ(n).includes(h)) {
      const e = succ(n).find((s) => !body.has(s));
      if (e !== undefined) return e;
    }
    return [...exits.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0])[0][0];
  };

  const emitted = new Set<number>();
  const gotoTargets = new Set<number>();

  const trueFalse = (a: number): [number | undefined, number | undefined] => {
    const b = f.blocks.get(a)!;
    const last = b.ins[b.ins.length - 1];
    const t = last.target !== undefined && blocks.has(last.target) ? last.target : undefined;
    const fl = blocks.has(b.end) ? b.end : undefined;
    return [t, fl];
  };

  const jumpFor = (b: number, ctx: Ctx): Node | null => {
    if (ctx.loop && b === ctx.loop.header) return { t: 'continue' };
    if (ctx.loop && b === ctx.loop.follow && !ctx.inSwitch) return { t: 'break' };
    if (emitted.has(b)) {
      gotoTargets.add(b);
      return { t: 'goto', label: labelName(b), addrs: [] };
    }
    return null;
  };

  const returnNode = (e: E | undefined, addrs: number[]): Node => ({ t: 'stmt', s: { t: 'ret', e, addrs } });

  const region = (start: number | undefined, ctx: Ctx, first = false): Node[] => {
    const out: Node[] = [];
    let b = start;
    let firstIter = first;
    while (b !== undefined) {
      if (!firstIter) b = skip(b)!;
      if (!firstIter) {
        if (ctx.stop.has(b)) break;
        const j = jumpFor(b, ctx);
        if (j) {
          out.push(j);
          break;
        }
        if (loops.has(b) && ctx.loop?.header !== b) {
          const body = loops.get(b)!;
          const L: LoopCtx = { header: b, body, follow: loopFollow(b, body) };
          const inner = region(b, { stop: new Set(ctx.stop), loop: L }, true);
          out.push({ t: 'while', c: null, body: inner, addrs: [] });
          b = L.follow;
          continue;
        }
      } else if (emitted.has(b)) {
        gotoTargets.add(b);
        out.push({ t: 'goto', label: labelName(b), addrs: [] });
        break;
      }
      firstIter = false;
      emitted.add(b);
      out.push({ t: 'label', name: labelName(b), block: b });
      const lb = blocks.get(b)!;
      for (const s of lb.stmts) out.push({ t: 'stmt', s });
      const term = lb.term;
      const ss = succ(b);
      if (term.k === 'ret') {
        out.push(returnNode(term.e, term.addrs));
        break;
      }
      if (term.k === 'tail') {
        if (term.void || !lf.sig.ret) {
          out.push({ t: 'stmt', s: { t: 'expr', e: term.e, addrs: term.addrs } });
          out.push(returnNode(undefined, []));
        } else out.push(returnNode(term.e, term.addrs));
        break;
      }
      if (term.k === 'halt') break;
      if (term.k === 'ijmp') {
        out.push({ t: 'stmt', s: { t: 'comment', text: 'WARNING: could not resolve indirect jump', addrs: term.addrs } });
        out.push({ t: 'stmt', s: { t: 'expr', e: { t: 'intr', name: 'goto *', args: [term.e], size: 0 }, addrs: term.addrs } });
        break;
      }
      if (term.k === 'switch') {
        const sw = f.blocks.get(b)!.sw!;
        let join = joinOf(b);
        if (join !== undefined && ctx.loop && !ctx.loop.body.has(join)) join = undefined;
        const byT = new Map<number, number[]>();
        for (const c of sw.cases) (byT.get(c.target) ?? byT.set(c.target, []).get(c.target)!).push(c.value);
        const cases: { values: number[]; body: Node[] }[] = [];
        for (const [t, values] of byT) {
          const sub: Ctx = { stop: new Set([...ctx.stop, ...(join !== undefined ? [join] : [])]), loop: ctx.loop, inSwitch: true };
          const body = skip(t) === join ? [] : region(t, sub);
          const last = body[body.length - 1];
          if (!last || !(last.t === 'goto' || last.t === 'continue' || (last.t === 'stmt' && last.s.t === 'ret'))) body.push({ t: 'break' });
          cases.push({ values, body });
        }
        out.push({ t: 'switch', e: term.e, cases, addrs: term.addrs });
        b = join;
        continue;
      }
      if (term.k === 'cond' && ss.length === 2) {
        const [t, fl] = trueFalse(b);
        let join = joinOf(b);
        if (join !== undefined && ctx.loop && !ctx.loop.body.has(join)) join = undefined;
        const sub: Ctx = { stop: new Set([...ctx.stop, ...(join !== undefined ? [join] : [])]), loop: ctx.loop, inSwitch: ctx.inSwitch };
        const thenN = skip(t) === join ? [] : region(t, sub);
        const elseN = skip(fl) === join ? [] : region(fl, sub);
        out.push({ t: 'if', c: term.c, then: thenN, else: elseN, addrs: term.addrs });
        b = join;
        continue;
      }
      // fall / jmp (or a cond whose arms coincide)
      b = ss[0];
    }
    return out;
  };

  let body = region(f.addr, { stop: new Set() }, true);
  // blocks reachable only through unstructured edges
  for (let guard = 0; guard < 50; guard++) {
    const pending = [...gotoTargets].filter((b) => !emitted.has(b));
    if (!pending.length) break;
    for (const b of pending) body.push(...region(b, { stop: new Set() }, true));
  }
  body = cleanup(body, gotoTargets);
  return body;
}

// ---------------------------------------------------------------- cleanup passes

const isJump = (n: Node | undefined) => !!n && (n.t === 'break' || n.t === 'continue' || n.t === 'goto' || (n.t === 'stmt' && n.s.t === 'ret'));

function cleanup(nodes: Node[], gotoTargets: Set<number>): Node[] {
  const used = new Set([...gotoTargets].map(labelName));
  const pass = (list: Node[], inLoop: boolean): Node[] => {
    const out: Node[] = [];
    for (const n0 of list) {
      let n = n0;
      if (n.t === 'label' && !used.has(n.name)) continue;
      if (n.t === 'if') {
        n = { ...n, then: pass(n.then, inLoop), else: pass(n.else, inLoop) };
        if (!n.then.length && !n.else.length) continue;
        if (!n.then.length) n = { ...n, c: negate(n.c), then: n.else, else: [] };
        // prefer "else if" chains: if (c) { if (..) .. } else { X }  ->  if (!c) { X } else if (..)
        if (n.then.length === 1 && n.then[0].t === 'if' && n.else.length && !(n.else.length === 1 && n.else[0].t === 'if')) n = { ...n, c: negate(n.c), then: n.else, else: n.then };
        // if (a) { if (b) { X } }  ->  if (a && b) { X }
        if (!n.else.length && n.then.length === 1 && n.then[0].t === 'if' && !n.then[0].else.length) {
          const inner = n.then[0];
          n = { ...n, c: { t: 'logic', op: '&&', a: n.c, b: inner.c }, then: inner.then, addrs: [...n.addrs, ...inner.addrs] };
        }
        // if (c) { ...; return } else { X }  ->  if (c) { ... return } X
        if (n.else.length && isJump(n.then[n.then.length - 1])) {
          out.push({ ...n, else: [] });
          out.push(...n.else);
          continue;
        }
      } else if (n.t === 'while') {
        n = shapeLoop({ ...n, body: pass(n.body, true) });
        if (n.t === 'while' || n.t === 'dowhile' || n.t === 'for') n = { ...n, body: pass(n.body, true) } as Node;
      } else if (n.t === 'switch') {
        n = { ...n, cases: n.cases.map((c) => ({ ...c, body: pass(c.body, inLoop) })) };
      }
      out.push(n);
    }
    // for-loop formation: v = init; while (cond(v)) { ...; v = v + k; }
    for (let k = 0; k + 1 < out.length; k++) {
      const a = out[k];
      const w = out[k + 1];
      if (a.t !== 'stmt' || a.s.t !== 'assign' || a.s.dst.t !== 'var' || w.t !== 'while' || !w.c || !w.body.length) continue;
      const v = a.s.dst.v;
      const last = w.body[w.body.length - 1];
      if (last.t !== 'stmt' || last.s.t !== 'assign' || last.s.dst.t !== 'var' || last.s.dst.v !== v) continue;
      if (!mentions(w.c, v) || !isStep(last.s, v) || hasContinue(w.body)) continue;
      out.splice(k, 2, { t: 'for', init: a.s, c: w.c, step: last.s, body: w.body.slice(0, -1), addrs: [...w.addrs] });
    }
    return out;
  };
  let res = pass(nodes, false);
  // drop a final "return;" in void functions
  const last = res[res.length - 1];
  if (last && last.t === 'stmt' && last.s.t === 'ret' && !last.s.e && !last.s.addrs.length) res = res.slice(0, -1);
  return res;
}

function hasContinue(list: Node[]): boolean {
  for (const n of list) {
    if (n.t === 'continue') return true;
    if (n.t === 'if' && (hasContinue(n.then) || hasContinue(n.else))) return true;
    if (n.t === 'switch' && n.cases.some((c) => hasContinue(c.body))) return true;
  }
  return false;
}

function mentions(e: E, v: Var): boolean {
  let m = false;
  walkE(e, (x) => {
    if (x.t === 'var' && x.v === v) m = true;
  });
  return m;
}

function isStep(s: S, v: Var): boolean {
  if (s.t !== 'assign') return false;
  const r = s.src;
  return r.t === 'bin' && (r.op === '+' || r.op === '-' || r.op === '<<' || r.op === '>>' || r.op === '*') && r.a.t === 'var' && r.a.v === v;
}

function stripTrailingContinue(list: Node[]): Node[] {
  if (!list.length) return list;
  const last = list[list.length - 1];
  if (last.t === 'continue') return list.slice(0, -1);
  if (last.t === 'if') return [...list.slice(0, -1), { ...last, then: stripTrailingContinue(last.then), else: stripTrailingContinue(last.else) }];
  return list;
}

const only = (l: Node[], t: 'break' | 'continue') => l.length === 1 && l[0].t === t;

function shapeLoop(w: Extract<Node, { t: 'while' }>): Node {
  let body = w.body;
  const first = body[0];
  // while (c) { X }  from  while (true) { if (c) { X } else break; }
  if (first?.t === 'if') {
    if (only(first.else, 'break')) return { t: 'while', c: first.c, body: stripTrailingContinue([...first.then, ...body.slice(1)]), addrs: first.addrs };
    if (only(first.then, 'break')) return { t: 'while', c: negate(first.c), body: stripTrailingContinue([...first.else, ...body.slice(1)]), addrs: first.addrs };
    if (!first.else.length && body.length === 2 && body[1].t === 'break') return { t: 'while', c: first.c, body: stripTrailingContinue(first.then), addrs: first.addrs };
  }
  // do { X } while (c)  from  while (true) { X; if (c) continue; else break; }
  const last = body[body.length - 1];
  if (last?.t === 'if' && body.length >= 1) {
    if (only(last.then, 'continue') && (only(last.else, 'break') || !last.else.length)) {
      if (!hasContinue(body.slice(0, -1))) return { t: 'dowhile', c: last.c, body: body.slice(0, -1), addrs: last.addrs };
    }
    if (only(last.then, 'break') && (only(last.else, 'continue') || !last.else.length)) {
      if (!hasContinue(body.slice(0, -1))) return { t: 'dowhile', c: negate(last.c), body: body.slice(0, -1), addrs: last.addrs };
    }
  }
  // do { X } while (c)  from  while (true) { X; if (c) continue; break; }
  const n = body.length;
  if (n >= 2 && body[n - 1].t === 'break' && body[n - 2].t === 'if') {
    const c = body[n - 2] as Extract<Node, { t: 'if' }>;
    if (only(c.then, 'continue') && !c.else.length && !hasContinue(body.slice(0, -2))) return { t: 'dowhile', c: c.c, body: body.slice(0, -2), addrs: c.addrs };
  }
  // do { X } while (!c)  from  while (true) { X; if (c) break; }
  if (n >= 2 && body[n - 1].t === 'if') {
    const c = body[n - 1] as Extract<Node, { t: 'if' }>;
    if (only(c.then, 'break') && !c.else.length && !hasContinue(body.slice(0, -1))) return { t: 'dowhile', c: negate(c.c), body: body.slice(0, -1), addrs: c.addrs };
  }
  body = stripTrailingContinue(body);
  return { ...w, body };
}

/** Replace variables throughout a node tree. */
export function mapNodes(list: Node[], f: (e: E) => E): Node[] {
  const ms = (s: S): S => {
    switch (s.t) {
      case 'assign':
        return { ...s, dst: mapE(s.dst, f), src: mapE(s.src, f) };
      case 'expr':
        return { ...s, e: mapE(s.e, f) };
      case 'ret':
        return { ...s, e: s.e && mapE(s.e, f) };
      default:
        return s;
    }
  };
  return list.map((n): Node => {
    switch (n.t) {
      case 'stmt':
        return { ...n, s: ms(n.s) };
      case 'if':
        return { ...n, c: mapE(n.c, f), then: mapNodes(n.then, f), else: mapNodes(n.else, f) };
      case 'while':
        return { ...n, c: n.c && mapE(n.c, f), body: mapNodes(n.body, f) };
      case 'dowhile':
        return { ...n, c: mapE(n.c, f), body: mapNodes(n.body, f) };
      case 'for':
        return { ...n, init: n.init && ms(n.init), c: mapE(n.c, f), step: n.step && ms(n.step), body: mapNodes(n.body, f) };
      case 'switch':
        return { ...n, e: mapE(n.e, f), cases: n.cases.map((c) => ({ ...c, body: mapNodes(c.body, f) })) };
      default:
        return n;
    }
  });
}

/** Visit every expression in a node tree. */
export function walkNodes(list: Node[], f: (e: E) => void, fs?: (s: S, n: Node) => void) {
  const ws = (s: S, n: Node) => {
    fs?.(s, n);
    if (s.t === 'assign') {
      walkE(s.dst, f);
      walkE(s.src, f);
    } else if (s.t === 'expr') walkE(s.e, f);
    else if (s.t === 'ret' && s.e) walkE(s.e, f);
  };
  for (const n of list) {
    if (n.t === 'stmt') ws(n.s, n);
    else if (n.t === 'if') {
      walkE(n.c, f);
      walkNodes(n.then, f, fs);
      walkNodes(n.else, f, fs);
    } else if (n.t === 'while' || n.t === 'dowhile') {
      if (n.c) walkE(n.c, f);
      walkNodes(n.body, f, fs);
    } else if (n.t === 'for') {
      if (n.init) ws(n.init, n);
      walkE(n.c, f);
      if (n.step) ws(n.step, n);
      walkNodes(n.body, f, fs);
    } else if (n.t === 'switch') {
      walkE(n.e, f);
      for (const c of n.cases) walkNodes(c.body, f, fs);
    }
  }
}

export { eqE };
