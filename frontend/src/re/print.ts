/** Pretty-printer: node tree -> tokenised C lines, each tagged with the instruction addresses it came from. */
import { sizeOf, isFloat, eqE } from './ir';
import type { E, Node, S, Var } from './ir';

export type TokKind = 'kw' | 'type' | 'fn' | 'var' | 'param' | 'global' | 'num' | 'str' | 'op' | 'punc' | 'comment' | 'label' | 'plain';
export interface CTok {
  k: TokKind;
  s: string;
}
export interface CLine {
  indent: number;
  toks: CTok[];
  addrs: number[];
}

export function typeName(size: number, o: { float?: boolean; uns?: boolean } = {}): string {
  if (o.float) return size === 4 ? 'float' : size === 10 ? 'long double' : 'double';
  const u = o.uns ? 'u' : '';
  switch (size) {
    case 1:
      return u + 'char';
    case 2:
      return u + 'short';
    case 4:
      return u + 'int';
    case 8:
      return u + 'long';
    case 0:
      return 'undefined';
    default:
      return `undefined${size}`;
  }
}

export function varType(v: Var): string {
  if (v.ctype) return v.ctype;
  if (v.elem && !v.float) return `${typeName(v.elem, { float: v.elemFloat })} *`;
  return typeName(v.size || 8, { float: v.float, uns: v.unsigned });
}

const PREC: Record<string, number> = { '*': 13, '/': 13, '%': 13, '+': 12, '-': 12, '<<': 11, '>>': 11, '<': 10, '<=': 10, '>': 10, '>=': 10, '==': 9, '!=': 9, '&': 8, '^': 7, '|': 6, '&&': 5, '||': 4 };

function esc(s: string): string {
  return s.replace(/[\\"\n\t\r\x00-\x1f\x7f]/g, (c) => ({ '\\': '\\\\', '"': '\\"', '\n': '\\n', '\t': '\\t', '\r': '\\r' })[c] ?? `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
}

export class Printer {
  lines: CLine[] = [];
  private cur: CTok[] = [];
  private indent = 0;

  tok(k: TokKind, s: string) {
    this.cur.push({ k, s });
  }
  endLine(addrs: number[] = []) {
    this.lines.push({ indent: this.indent, toks: this.cur, addrs });
    this.cur = [];
  }

  numText(e: Extract<E, { t: 'num' }>, ctxChar = false): string {
    if (e.float) return e.v === 0n ? '0.0' : String(e.v);
    let v = e.v;
    const bits = BigInt(Math.max(1, e.size || 8) * 8);
    if (ctxChar && v >= 0x20n && v < 0x7fn && v !== 0x27n && v !== 0x5cn) return `'${String.fromCharCode(Number(v))}'`;
    if (ctxChar && v === 0n) return `'\\0'`;
    if (e.hex) {
      const u = BigInt.asUintN(Number(bits), v);
      return u < 10n ? u.toString() : '0x' + u.toString(16);
    }
    v = BigInt.asIntN(Number(bits), v);
    const a = v < 0n ? -v : v;
    if (a < 0x10000n) return v.toString();
    return (v < 0n ? '-0x' : '0x') + a.toString(16);
  }

  expr(e: E, prec = 0, ctxChar = false): void {
    const paren = (p: number, f: () => void) => {
      if (p < prec) this.tok('punc', '(');
      f();
      if (p < prec) this.tok('punc', ')');
    };
    switch (e.t) {
      case 'num':
        this.tok('num', this.numText(e, ctxChar));
        return;
      case 'var':
        this.tok(e.v.kind === 'param' ? 'param' : e.v.kind === 'global' ? 'global' : 'var', e.v.name);
        return;
      case 'str':
        this.tok('str', `${e.wide ? 'L' : ''}"${esc(e.s)}"`);
        return;
      case 'fn':
        this.tok('fn', e.name);
        return;
      case 'raw':
        this.tok('plain', e.text);
        return;
      case 'addr': {
        if (e.v.arrayLen || e.v.kind === 'global' && e.v.arrayElem) {
          this.tok(e.v.kind === 'global' ? 'global' : 'var', e.v.name);
          return;
        }
        paren(14, () => {
          this.tok('op', '&');
          this.tok(e.v.kind === 'global' ? 'global' : e.v.kind === 'param' ? 'param' : 'var', e.v.name);
        });
        return;
      }
      case 'bin': {
        const p = PREC[e.op];
        // pointer arithmetic on a typed pointer: p + i*sizeof(*p) -> p + i
        if ((e.op === '+' || e.op === '-') && e.a.t === 'var' && e.a.v.elem && e.b.t === 'bin' && e.b.op === '*' && e.b.b.t === 'num' && Number(e.b.b.v) === e.a.v.elem) {
          const idx = e.b.a.t === 'cast' && e.b.a.signed ? e.b.a.a : e.b.a;
          paren(p, () => {
            this.expr(e.a, p);
            this.tok('op', ` ${e.op} `);
            this.expr(idx, p + 1);
          });
          return;
        }
        // pointer arithmetic on a typed pointer: scale the constant
        if ((e.op === '+' || e.op === '-') && e.a.t === 'var' && e.a.v.elem && e.b.t === 'num') {
          const el = e.a.v.elem;
          const k = Number(e.b.v);
          paren(p, () => {
            if (k % el === 0) {
              this.expr(e.a, p);
              this.tok('op', ` ${e.op} `);
              this.tok('num', String(k / el));
            } else {
              this.tok('punc', '(');
              this.tok('type', 'char *');
              this.tok('punc', ')');
              this.expr(e.a, 14);
              this.tok('op', ` ${e.op} `);
              this.expr(e.b, p + 1);
            }
          });
          return;
        }
        // pointer + byte offset where the pointer has a larger element type: make the byte arithmetic explicit
        const ptrElem = (x: E) => (x.t === 'var' ? x.v.elem ?? (x.v.arrayLen || x.v.arrayElem ? x.v.arrayElem : 0) : x.t === 'addr' ? x.v.arrayElem ?? x.v.size : 0) || 0;
        if (e.op === '+' && e.b.t !== 'num') {
          const [P, I] = ptrElem(e.a) > 1 ? [e.a, e.b] : ptrElem(e.b) > 1 && ptrElem(e.a) === 0 ? [e.b, e.a] : [null, null];
          if (P && I && !(I.t === 'bin' && I.op === '*' && I.b.t === 'num' && Number(I.b.v) === ptrElem(P))) {
            paren(p, () => {
              this.tok('punc', '(');
              this.tok('type', 'char *');
              this.tok('punc', ')');
              this.expr(P, 14);
              this.tok('op', ' + ');
              this.expr(I, p + 1);
            });
            return;
          }
        }
        paren(p, () => {
          if (e.uns && e.op === '>>' && !isFloat(e.a)) {
            this.tok('punc', '(');
            this.tok('type', typeName(e.size, { uns: true }));
            this.tok('punc', ')');
            this.expr(e.a, 14);
          } else this.expr(e.a, p);
          this.tok('op', ` ${e.op} `);
          this.expr(e.b, p + 1);
        });
        return;
      }
      case 'un':
        paren(14, () => {
          this.tok('op', e.op);
          this.expr(e.a, 14);
        });
        return;
      case 'cmp': {
        const p = PREC[e.op];
        const ch = (e.op === '==' || e.op === '!=') && (sizeOf(e.a) === 1 || sizeOf(e.b) === 1);
        const ptr = (x: E) => (x.t === 'var' && !!x.v.elem) || x.t === 'addr' || x.t === 'str';
        if ((e.op === '==' || e.op === '!=') && e.b.t === 'num' && e.b.v === 0n && ptr(e.a)) {
          paren(p, () => {
            this.expr(e.a, p + 1);
            this.tok('op', ` ${e.op} `);
            this.tok('kw', 'NULL');
          });
          return;
        }
        const castU = e.uns && !(e.b.t === 'num' && e.b.v === 0n) && !ptr(e.a) && !(e.a.t === 'var' && e.a.v.unsigned);
        paren(p, () => {
          if (castU && e.a.t !== 'num') {
            this.tok('punc', '(');
            this.tok('type', typeName(sizeOf(e.a), { uns: true }));
            this.tok('punc', ')');
            this.expr(e.a, 14);
          } else this.expr(e.a, p + 1, ch);
          this.tok('op', ` ${e.op} `);
          this.expr(e.b, p + 1, ch);
        });
        return;
      }
      case 'logic':
        paren(PREC[e.op], () => {
          this.expr(e.a, PREC[e.op]);
          this.tok('op', ` ${e.op} `);
          this.expr(e.b, PREC[e.op] + 1);
        });
        return;
      case 'tern':
        paren(3, () => {
          this.expr(e.c, 4);
          this.tok('op', ' ? ');
          this.expr(e.a, 4);
          this.tok('op', ' : ');
          this.expr(e.b, 3);
        });
        return;
      case 'cast': {
        if (e.a.t === 'num') {
          this.expr(e.float ? { ...e.a, float: true } : { ...e.a, size: e.size }, prec, ctxChar);
          return;
        }
        paren(14, () => {
          this.tok('punc', '(');
          this.tok('type', typeName(e.size, { float: e.float, uns: !e.signed && !e.float && e.size > sizeOf(e.a) }));
          this.tok('punc', ')');
          this.expr(e.a, 14);
        });
        return;
      }
      case 'load': {
        if (e.addr.t === 'var' && e.addr.v.elem === e.size) {
          paren(14, () => {
            this.tok('op', '*');
            this.expr(e.addr, 14);
          });
          return;
        }
        paren(14, () => {
          this.tok('op', '*');
          this.tok('punc', '(');
          this.tok('type', `${typeName(e.size, { float: e.float })} *`);
          this.tok('punc', ')');
          this.expr(e.addr, 14);
        });
        return;
      }
      case 'idx': {
        const b = e.base;
        const typed = (b.t === 'var' && (b.v.elem === e.size || b.v.arrayElem === e.size)) || (b.t === 'addr' && b.v.arrayElem === e.size) || b.t === 'str';
        if (typed && b.t === 'addr') this.tok(b.v.kind === 'global' ? 'global' : 'var', b.v.name);
        else if (typed) this.expr(b, 15);
        else {
          this.tok('punc', '(');
          this.tok('punc', '(');
          this.tok('type', `${typeName(e.size, { float: e.float })} *`);
          this.tok('punc', ')');
          this.expr(b, 14);
          this.tok('punc', ')');
        }
        this.tok('punc', '[');
        this.expr(e.index, 0);
        this.tok('punc', ']');
        return;
      }
      case 'call': {
        if (e.fn.t === 'fn') this.tok('fn', e.fn.name);
        else {
          this.tok('punc', '(');
          this.tok('op', '*');
          this.tok('punc', '(');
          this.tok('type', 'code *');
          this.tok('punc', ')');
          this.expr(e.fn, 14);
          this.tok('punc', ')');
        }
        this.args(e.args);
        return;
      }
      case 'intr':
        if (e.name === 'VEC16') {
          if (e.args.every((x) => x.t === 'num' && x.v === 0n)) this.tok('num', '0.0');
          else {
            this.tok('punc', '{');
            e.args.forEach((x, i) => {
              if (i) this.tok('punc', ', ');
              this.expr(x, 2);
            });
            this.tok('punc', '}');
          }
          return;
        }
        this.tok('fn', e.name);
        this.args(e.args);
        return;
    }
  }

  args(a: E[]) {
    this.tok('punc', '(');
    a.forEach((x, i) => {
      if (i) this.tok('punc', ', ');
      this.expr(x, 2);
    });
    this.tok('punc', ')');
  }

  stmtInline(s: S) {
    if (s.t === 'assign') {
      const r = s.src;
      if (r.t === 'bin' && eqE(r.a, s.dst) && !(s.dst.t === 'var' && s.dst.v.elem && r.b.t === 'num' && Number(r.b.v) % s.dst.v.elem !== 0)) {
        if ((r.op === '+' || r.op === '-') && r.b.t === 'num' && (r.b.v === 1n || (s.dst.t === 'var' && s.dst.v.elem && Number(r.b.v) === s.dst.v.elem))) {
          this.expr(s.dst, 15);
          this.tok('op', r.op === '+' ? '++' : '--');
          return;
        }
        this.expr(s.dst, 2);
        this.tok('op', ` ${r.op}= `);
        if (s.dst.t === 'var' && s.dst.v.elem && r.b.t === 'num') this.tok('num', String(Number(r.b.v) / s.dst.v.elem));
        else this.expr(r.b, 2);
        return;
      }
      this.expr(s.dst, 2);
      this.tok('op', ' = ');
      this.expr(s.src, 2, sizeOf(s.dst) === 1 && s.src.t === 'num');
    } else if (s.t === 'expr') this.expr(s.e, 0);
  }

  stmt(s: S) {
    switch (s.t) {
      case 'assign':
      case 'expr':
        this.stmtInline(s);
        this.tok('punc', ';');
        this.endLine(s.addrs);
        return;
      case 'ret':
        this.tok('kw', 'return');
        if (s.e) {
          this.tok('plain', ' ');
          this.expr(s.e, 0);
        }
        this.tok('punc', ';');
        this.endLine(s.addrs);
        return;
      case 'asm':
        this.tok('kw', '__asm');
        this.tok('punc', ' { ');
        this.tok('plain', s.text);
        this.tok('punc', ' }');
        this.tok('comment', '  /* not translated */');
        this.endLine(s.addrs);
        return;
      case 'comment':
        this.tok('comment', `/* ${s.text} */`);
        this.endLine(s.addrs);
        return;
    }
  }

  block(nodes: Node[]) {
    for (const n of nodes) this.node(n);
  }

  braceBody(nodes: Node[]) {
    this.tok('punc', ' {');
    this.endLine();
    this.indent++;
    this.block(nodes);
    this.indent--;
  }

  node(n: Node) {
    switch (n.t) {
      case 'stmt':
        return this.stmt(n.s);
      case 'label': {
        const save = this.indent;
        this.indent = Math.max(0, this.indent - 1);
        this.tok('label', n.name + ':');
        this.endLine();
        this.indent = save;
        return;
      }
      case 'break':
        this.tok('kw', 'break');
        this.tok('punc', ';');
        this.endLine();
        return;
      case 'continue':
        this.tok('kw', 'continue');
        this.tok('punc', ';');
        this.endLine();
        return;
      case 'goto':
        this.tok('kw', 'goto ');
        this.tok('label', n.label);
        this.tok('punc', ';');
        this.endLine(n.addrs);
        return;
      case 'if': {
        let cur: Extract<Node, { t: 'if' }> = n;
        let first = true;
        for (;;) {
          this.tok('kw', first ? 'if' : '} else if');
          this.tok('punc', ' (');
          this.expr(cur.c, 0);
          this.tok('punc', ')');
          const addrs = cur.addrs;
          this.tok('punc', ' {');
          this.endLine(addrs);
          this.indent++;
          this.block(cur.then);
          this.indent--;
          first = false;
          if (cur.else.length === 1 && cur.else[0].t === 'if') {
            cur = cur.else[0];
            continue;
          }
          if (cur.else.length) {
            this.tok('punc', '} ');
            this.tok('kw', 'else');
            this.tok('punc', ' {');
            this.endLine();
            this.indent++;
            this.block(cur.else);
            this.indent--;
          }
          break;
        }
        this.tok('punc', '}');
        this.endLine();
        return;
      }
      case 'while':
        this.tok('kw', 'while');
        this.tok('punc', ' (');
        if (n.c) this.expr(n.c, 0);
        else this.tok('kw', 'true');
        this.tok('punc', ') {');
        this.endLine(n.addrs);
        this.indent++;
        this.block(n.body);
        this.indent--;
        this.tok('punc', '}');
        this.endLine();
        return;
      case 'dowhile':
        this.tok('kw', 'do');
        this.tok('punc', ' {');
        this.endLine();
        this.indent++;
        this.block(n.body);
        this.indent--;
        this.tok('punc', '} ');
        this.tok('kw', 'while');
        this.tok('punc', ' (');
        this.expr(n.c, 0);
        this.tok('punc', ');');
        this.endLine(n.addrs);
        return;
      case 'for': {
        this.tok('kw', 'for');
        this.tok('punc', ' (');
        if (n.init) this.stmtInline(n.init);
        this.tok('punc', '; ');
        this.expr(n.c, 0);
        this.tok('punc', '; ');
        if (n.step) this.stmtInline(n.step);
        this.tok('punc', ') {');
        const addrs = [...n.addrs, ...(n.init?.addrs ?? []), ...(n.step?.addrs ?? [])];
        this.endLine(addrs);
        this.indent++;
        this.block(n.body);
        this.indent--;
        this.tok('punc', '}');
        this.endLine();
        return;
      }
      case 'switch':
        this.tok('kw', 'switch');
        this.tok('punc', ' (');
        this.expr(n.e, 0);
        this.tok('punc', ') {');
        this.endLine(n.addrs);
        for (const c of n.cases) {
          for (const v of c.values) {
            this.tok('kw', 'case ');
            this.tok('num', String(v));
            this.tok('punc', ':');
            this.endLine();
          }
          this.indent++;
          this.block(c.body);
          this.indent--;
        }
        this.tok('punc', '}');
        this.endLine();
        return;
    }
  }
}

export function lineText(l: CLine): string {
  return '  '.repeat(l.indent) + l.toks.map((t) => t.s).join('');
}
