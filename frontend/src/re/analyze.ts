/**
 * Disassembly (via iced-x86) and control-flow recovery: functions, basic blocks, thunks.
 */
import type * as IcedNs from 'iced-x86';
import { fileOffset, isExec, readU64, sectionAt } from './binfmt';
import type { BinaryImage } from './binfmt';

export type Iced = typeof IcedNs;

// ---------------------------------------------------------------- registers

export interface RegRef {
  /** canonical 64-bit family: rax…r15, rip, xmm0…, or the segment / other register name */
  fam: string;
  size: number; // bytes
  hi?: boolean; // AH/BH/CH/DH
  name: string; // as written, lower case
}

const GP = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi'];
const REGMAP = new Map<string, RegRef>();
(() => {
  const legacy: [string, string, string, string, string?][] = [
    ['rax', 'eax', 'ax', 'al', 'ah'],
    ['rcx', 'ecx', 'cx', 'cl', 'ch'],
    ['rdx', 'edx', 'dx', 'dl', 'dh'],
    ['rbx', 'ebx', 'bx', 'bl', 'bh'],
    ['rsp', 'esp', 'sp', 'spl'],
    ['rbp', 'ebp', 'bp', 'bpl'],
    ['rsi', 'esi', 'si', 'sil'],
    ['rdi', 'edi', 'di', 'dil'],
  ];
  for (const [q, d, w, b, h] of legacy) {
    REGMAP.set(q, { fam: q, size: 8, name: q });
    REGMAP.set(d, { fam: q, size: 4, name: d });
    REGMAP.set(w, { fam: q, size: 2, name: w });
    REGMAP.set(b, { fam: q, size: 1, name: b });
    if (h) REGMAP.set(h, { fam: q, size: 1, hi: true, name: h });
  }
  for (let i = 8; i < 16; i++) {
    const q = `r${i}`;
    REGMAP.set(q, { fam: q, size: 8, name: q });
    REGMAP.set(q + 'd', { fam: q, size: 4, name: q + 'd' });
    REGMAP.set(q + 'w', { fam: q, size: 2, name: q + 'w' });
    REGMAP.set(q + 'l', { fam: q, size: 1, name: q + 'l' });
    REGMAP.set(q + 'b', { fam: q, size: 1, name: q + 'b' });
  }
  for (let i = 0; i < 32; i++) {
    REGMAP.set(`xmm${i}`, { fam: `xmm${i}`, size: 16, name: `xmm${i}` });
    REGMAP.set(`ymm${i}`, { fam: `xmm${i}`, size: 32, name: `ymm${i}` });
    REGMAP.set(`zmm${i}`, { fam: `xmm${i}`, size: 64, name: `zmm${i}` });
  }
  REGMAP.set('rip', { fam: 'rip', size: 8, name: 'rip' });
})();
export const GP_FAMILIES = [...GP, ...Array.from({ length: 8 }, (_, i) => `r${i + 8}`)];

export function regRef(name: string): RegRef {
  const n = name.toLowerCase();
  return REGMAP.get(n) ?? { fam: n, size: n.startsWith('st') ? 10 : n.startsWith('k') ? 8 : 2, name: n };
}

// ---------------------------------------------------------------- instructions

export type Opnd =
  | { k: 'reg'; reg: RegRef }
  | { k: 'imm'; v: bigint; size: number }
  | { k: 'mem'; base?: RegRef; index?: RegRef; scale: number; disp: number; seg?: string; size: number; abs?: number }
  | { k: 'br'; target: number };

export type Flow = 'next' | 'jmp' | 'ijmp' | 'jcc' | 'ret' | 'call' | 'icall' | 'int' | 'halt';

export interface Ins {
  addr: number;
  len: number;
  bytes: string;
  text: string;
  mn: string;
  ops: Opnd[];
  flow: Flow;
  target?: number;
  cc?: string;
  rep?: 'rep' | 'repe' | 'repne';
  invalid?: boolean;
}

function memBytes(name: string): number {
  if (/^(U?Int8|Int8|UInt8)$/.test(name) || name === 'Int8' || name === 'UInt8') return 1;
  if (/^(U?Int16|WordOffset|Float16|SegPtr16)$/.test(name)) return 2;
  if (/^(U?Int32|Float32|DwordOffset|SegPtr32)$/.test(name)) return 4;
  if (/^(U?Int64|Float64|QwordOffset|Packed64_.*)$/.test(name)) return 8;
  if (/^(Float80|Bcd|SegPtr64)$/.test(name)) return 10;
  if (/^(U?Int128|Float128|Packed128_.*|Broadcast128_.*)$/.test(name)) return 16;
  if (/^(U?Int256|Packed256_.*)$/.test(name)) return 32;
  if (/^(U?Int512|Packed512_.*)$/.test(name)) return 64;
  return 0;
}

const NORETURN = new Set(['exit', '_exit', '_Exit', 'abort', '__stack_chk_fail', '__assert_fail', 'ExitProcess', '__fortify_fail', 'err', 'errx', 'longjmp', 'siglongjmp', 'pthread_exit', 'quick_exit', '__cxa_throw', '_CxxThrowException', 'FatalExit', '__libc_start_main']);

export class Disassembler {
  private fmt: InstanceType<Iced['Formatter']>;
  cache = new Map<number, Ins>();
  private iced: Iced;
  private img: BinaryImage;
  constructor(iced: Iced, img: BinaryImage) {
    this.iced = iced;
    this.img = img;
    const f = new iced.Formatter(iced.FormatterSyntax.Intel);
    f.hexPrefix = '0x';
    f.hexSuffix = '';
    f.uppercaseHex = false;
    f.leadingZeros = false;
    f.branchLeadingZeros = false;
    f.spaceAfterOperandSeparator = true;
    f.showBranchSize = false;
    f.ripRelativeAddresses = false;
    f.smallHexNumbersInDecimal = true;
    this.fmt = f;
  }

  /** Decode a straight-line run starting at addr (until a branch/ret), caching every instruction. */
  decodeRun(addr: number, max = 512): void {
    if (this.cache.has(addr)) return;
    const off = fileOffset(this.img, addr);
    if (off < 0) return;
    const sec = sectionAt(this.img, addr);
    const endOff = sec ? Math.min(this.img.bytes.length, sec.offset + sec.fileSize) : Math.min(this.img.bytes.length, off + 4096);
    const data = this.img.bytes.subarray(off, Math.min(endOff, off + 15 * max));
    if (!data.length) return;
    const I = this.iced;
    const dec = new I.Decoder(this.img.bits, data, I.DecoderOptions.None);
    dec.ip = BigInt(addr);
    try {
      for (let n = 0; n < max && dec.canDecode; n++) {
        const ip = Number(dec.ip);
        if (n > 0 && this.cache.has(ip)) break;
        const ins = dec.decode();
        const conv = this.convert(ins, data, ip - addr);
        ins.free();
        this.cache.set(ip, conv);
        if (conv.flow !== 'next' && conv.flow !== 'call' && conv.flow !== 'icall' && conv.flow !== 'jcc') break;
        if (conv.invalid) break;
      }
    } finally {
      dec.free();
    }
  }

  get(addr: number): Ins | undefined {
    if (!this.cache.has(addr)) this.decodeRun(addr);
    return this.cache.get(addr);
  }

  private convert(i: InstanceType<Iced['Instruction']>, data: Uint8Array, rel: number): Ins {
    const I = this.iced;
    const addr = Number(i.ip);
    const len = i.length;
    const bytes = Array.from(data.subarray(rel, rel + len), (b) => b.toString(16).padStart(2, '0')).join(' ');
    if (i.isInvalid || i.code === 0) return { addr, len: Math.max(1, len), bytes, text: '(bad)', mn: '(bad)', ops: [], flow: 'halt', invalid: true };
    const mn = (I.Mnemonic[i.mnemonic] as unknown as string).toLowerCase();
    const ops: Opnd[] = [];
    const msize = memBytes(I.MemorySize[i.memorySize] as unknown as string);
    for (let k = 0; k < i.opCount; k++) {
      const kind = I.OpKind[i.opKind(k)] as unknown as string;
      if (kind === 'Register') ops.push({ k: 'reg', reg: regRef(I.Register[i.opRegister(k)] as unknown as string) });
      else if (kind === 'NearBranch64' || kind === 'NearBranch32' || kind === 'NearBranch16') ops.push({ k: 'br', target: Number(i.nearBranchTarget) });
      else if (kind.startsWith('Immediate')) {
        const raw = i.immediate(k);
        const sz = kind === 'Immediate8' || kind === 'Immediate8_2nd' ? 1 : kind === 'Immediate16' ? 2 : kind === 'Immediate64' ? 8 : kind === 'Immediate32' ? 4 : 0;
        ops.push({ k: 'imm', v: BigInt.asIntN(64, raw), size: sz });
      } else if (kind === 'Memory') {
        const base = I.Register[i.memoryBase] as unknown as string;
        const index = I.Register[i.memoryIndex] as unknown as string;
        const seg = I.Register[i.memorySegment] as unknown as string;
        // sign-extend the displacement in the address size (so [ebp-4] reads as -4, not 0xfffffffc on 32-bit)
        const abits = BigInt(this.img.bits);
        const m: Opnd = { k: 'mem', scale: i.memoryIndexScale, disp: Number(BigInt.asIntN(Number(abits), i.memoryDisplacement)), size: msize };
        if (i.isIpRelMemoryOperand) {
          m.abs = Number(i.ipRelMemoryAddress);
          m.disp = m.abs;
        } else {
          if (base !== 'None') m.base = regRef(base);
          if (index !== 'None') m.index = regRef(index);
          if (!m.base && !m.index) m.abs = Number(BigInt.asUintN(Number(abits), i.memoryDisplacement) & 0xffffffffffffn);
        }
        if (seg === 'FS' || seg === 'GS') m.seg = seg.toLowerCase();
        ops.push(m);
      } else ops.push({ k: 'imm', v: 0n, size: 0 });
    }
    const fc = I.FlowControl[i.flowControl] as unknown as string;
    let flow: Flow =
      fc === 'UnconditionalBranch' ? 'jmp' : fc === 'IndirectBranch' ? 'ijmp' : fc === 'ConditionalBranch' ? 'jcc' : fc === 'Return' ? 'ret' : fc === 'Call' ? 'call' : fc === 'IndirectCall' ? 'icall' : fc === 'Interrupt' ? 'int' : 'next';
    if (mn === 'hlt' || mn === 'ud2' || mn === 'int3') flow = 'halt';
    if (fc === 'Exception') flow = 'halt';
    const ccName = I.ConditionCode[i.conditionCode] as unknown as string;
    const out: Ins = { addr, len, bytes, text: this.fmt.format(i), mn, ops, flow };
    if (flow === 'jmp' || flow === 'jcc' || flow === 'call') {
      const t = ops.find((o) => o.k === 'br');
      if (t && t.k === 'br') out.target = t.target;
      else if (flow === 'jcc') flow = out.flow = 'ijmp';
    }
    if (ccName && ccName !== 'None') out.cc = ccName;
    if (i.hasRepPrefix) out.rep = 'rep';
    if (i.hasRepePrefix) out.rep = 'repe';
    if (i.hasRepnePrefix && flow === 'next') out.rep = 'repne';
    return out;
  }
}

// ---------------------------------------------------------------- functions

export type Term = 'fall' | 'jmp' | 'cond' | 'ret' | 'ijmp' | 'tail' | 'halt' | 'switch';

export interface SwitchInfo {
  /** case value -> target */
  cases: { value: number; target: number }[];
  /** instruction that reads the (original) index register */
  idxAddr: number;
  idxFam: string;
  table: number;
}

export interface Block {
  start: number;
  end: number;
  ins: Ins[];
  succs: number[];
  term: Term;
  sw?: SwitchInfo;
}

export interface Func {
  addr: number;
  name: string;
  kind: 'func' | 'thunk';
  /** for import thunks: the imported name */
  thunkOf?: string;
  blocks: Map<number, Block>;
  order: number[];
  calls: number[];
  size: number;
  /** total number of instructions */
  count: number;
}

export interface Program {
  img: BinaryImage;
  dis: Disassembler;
  funcs: Map<number, Func>;
  names: Map<number, string>;
  /** resolve a call/jump target to a display name */
  nameOf(addr: number): string | undefined;
  /** import name for a memory slot (GOT/IAT) */
  importAt(slot: number): string | undefined;
  noReturn(name: string): boolean;
  /** after bytes in [lo, hi) changed, drop stale decode cache and re-disassemble + rebuild the function at `start` */
  rebuild(start: number, lo: number, hi: number): Func;
}

const hex8 = (a: number) => a.toString(16).padStart(8, '0');

export function analyze(img: BinaryImage, iced: Iced, opts: { maxFuncs?: number } = {}): Program {
  const dis = new Disassembler(iced, img);
  const maxFuncs = opts.maxFuncs ?? 20000;
  const known = new Map<number, number>(); // start -> size bound (0 = unknown)
  const names = new Map<number, string>();
  for (const s of img.symbols.values()) {
    if (s.kind === 'func' && isExec(img, s.addr)) {
      known.set(s.addr, s.size);
      names.set(s.addr, s.name);
    } else if (s.kind === 'object') names.set(s.addr, s.name);
  }
  for (const a of img.funcStarts) if (isExec(img, a) && !known.has(a)) known.set(a, 0);
  if (isExec(img, img.entry)) {
    if (!known.has(img.entry)) known.set(img.entry, 0);
    if (!names.has(img.entry)) names.set(img.entry, img.format === 'ELF' ? '_start' : 'entry');
  }

  const thunkName = (addr: number): string | undefined => {
    let a = addr;
    for (let k = 0; k < 3; k++) {
      const i = dis.get(a);
      if (!i) return undefined;
      if (i.mn === 'endbr64' || i.mn === 'endbr32' || i.mn === 'nop') {
        a += i.len;
        continue;
      }
      if (i.flow === 'ijmp' && i.ops[0]?.k === 'mem' && i.ops[0].abs !== undefined) return img.imports.get(i.ops[0].abs);
      return undefined;
    }
    return undefined;
  };

  const prog: Program = {
    img,
    dis,
    funcs: new Map(),
    names,
    nameOf: (a) => names.get(a) ?? (prog.funcs.has(a) ? `FUN_${hex8(a)}` : undefined),
    importAt: (slot) => img.imports.get(slot),
    noReturn: (n) => NORETURN.has(n),
    rebuild: (start, lo, hi) => {
      // The patched bytes may change instruction boundaries anywhere in the function, so clear
      // the whole function's cache (plus a little slack) and re-decode from each leader.
      const f0 = prog.funcs.get(start);
      const from = Math.min(lo, start, f0 ? f0.addr : lo);
      const to = Math.max(hi, f0 ? f0.addr + Math.max(f0.size, 1) : hi) + 16;
      for (let a = from - 16; a < to; a++) dis.cache.delete(a);
      const f = buildFunction(prog, start, known.get(start) ?? 0, known, thunkName);
      f.name = names.get(start) ?? f.name;
      prog.funcs.set(start, f);
      // newly reachable call targets become functions too
      for (const c of f.calls)
        if (!prog.funcs.has(c) && isExec(img, c)) {
          known.set(c, 0);
          prog.funcs.set(c, buildFunction(prog, c, 0, known, thunkName));
        }
      return f;
    },
  };

  const queue = [...known.keys()].sort((a, b) => a - b);
  const queued = new Set(queue);
  const enqueue = (c: number) => {
    if (!queued.has(c) && isExec(img, c)) {
      queued.add(c);
      if (!known.has(c)) known.set(c, 0);
      queue.push(c);
    }
  };
  const runQueue = () => {
    while (queue.length && prog.funcs.size < maxFuncs) {
      const start = queue.shift()!;
      if (prog.funcs.has(start)) continue;
      const f = buildFunction(prog, start, known.get(start) ?? 0, known, thunkName);
      prog.funcs.set(start, f);
      if (f.thunkOf && !names.has(start)) names.set(start, f.thunkOf);
      for (const c of f.calls) enqueue(c);
    }
  };
  runQueue();

  // ELF: find main via __libc_start_main(main, ...) in _start
  const entryF = prog.funcs.get(img.entry);
  if (img.format === 'ELF' && entryF && ![...names.values()].includes('main')) {
    const ins = entryF.order.flatMap((b) => entryF.blocks.get(b)!.ins);
    for (let k = 0; k < ins.length; k++) {
      const i = ins[k];
      const callee = i.flow === 'call' && i.target !== undefined ? prog.nameOf(i.target) : i.flow === 'icall' && i.ops[0]?.k === 'mem' && i.ops[0].abs !== undefined ? img.imports.get(i.ops[0].abs) : undefined;
      if (callee !== '__libc_start_main') continue;
      for (let j = k - 1; j >= 0; j--) {
        const p = ins[j];
        const d = p.ops[0];
        if (d?.k !== 'reg' || d.reg.fam !== 'rdi') continue;
        const s = p.ops[1];
        let m: number | undefined;
        if (p.mn === 'lea' && s?.k === 'mem' && s.abs !== undefined) m = s.abs;
        if (p.mn === 'mov' && s?.k === 'imm') m = Number(s.v);
        if (m !== undefined && isExec(img, m)) {
          names.set(m, 'main');
          prog.funcs.get(m) && (prog.funcs.get(m)!.name = 'main');
          enqueue(m);
        }
        break;
      }
    }
    runQueue();
  }

  // stripped binaries: code addresses taken as pointers (callbacks), then endbr64/endbr32 entry markers in gaps
  const covered = new Set<number>();
  const cover = () => {
    for (const f of prog.funcs.values()) for (const b of f.blocks.values()) for (const i of b.ins) covered.add(i.addr);
  };
  cover();
  for (const f of [...prog.funcs.values()])
    for (const b of f.blocks.values())
      for (const i of b.ins) {
        const s = i.ops[1];
        if ((i.mn === 'lea' || i.mn === 'mov') && s?.k === 'mem' && i.mn === 'lea' && s.abs !== undefined && !covered.has(s.abs) && isExec(img, s.abs)) enqueue(s.abs);
        if (i.mn === 'mov' && s?.k === 'imm' && s.v > 0x1000n && isExec(img, Number(s.v)) && !covered.has(Number(s.v))) enqueue(Number(s.v));
      }
  runQueue();
  cover();
  if (prog.funcs.size < maxFuncs) {
    for (const sec of img.sections) {
      if (!sec.exec || !sec.fileSize || /^\.(plt|init|fini)/.test(sec.name)) continue;
      const bytes = img.bytes.subarray(sec.offset, sec.offset + sec.fileSize);
      for (let k = 0; k + 4 <= bytes.length; k++) {
        if (bytes[k] !== 0xf3 || bytes[k + 1] !== 0x0f || bytes[k + 2] !== 0x1e || (bytes[k + 3] !== 0xfa && bytes[k + 3] !== 0xfb)) continue;
        const a = sec.addr + k;
        if (covered.has(a) || prog.funcs.has(a)) continue;
        enqueue(a);
        runQueue();
        const f = prog.funcs.get(a);
        if (f) for (const b of f.blocks.values()) for (const i of b.ins) covered.add(i.addr);
        for (const c of f?.calls ?? []) void c;
      }
    }
    cover();
  }
  return prog;
}

function buildFunction(prog: Program, start: number, bound: number, known: Map<number, number>, thunkName: (a: number) => string | undefined): Func {
  const { dis, img } = prog;
  const thunk = thunkName(start);
  const seen = new Map<number, Ins>();
  const targets = new Set<number>([start]);
  const tails = new Set<number>(); // jmp instructions that leave the function
  const haltAfter = new Set<number>(); // calls that do not return
  const calls = new Set<number>();
  const inBounds = (a: number) => (bound > 0 ? a >= start && a < start + bound : true) && isExec(img, a);
  const switches = new Map<number, SwitchInfo>();
  const work = [start];
  let guard = 0;
  while (work.length && guard++ < 100000) {
    let a = work.pop()!;
    const recent: Ins[] = [];
    while (!seen.has(a) && inBounds(a)) {
      if (a !== start && known.has(a) && !(bound > 0)) break; // ran into another function
      const i = dis.get(a);
      if (!i) break;
      seen.set(a, i);
      recent.push(i);
      if (recent.length > 16) recent.shift();
      if (seen.size > 50000) break;
      const next = a + i.len;
      if (i.flow === 'call' && i.target !== undefined) {
        calls.add(i.target);
        const n = prog.nameOf(i.target) ?? thunkName(i.target);
        if (n && prog.noReturn(n) && n !== '__libc_start_main') {
          haltAfter.add(a);
          break;
        }
        if (n === '__libc_start_main') {
          haltAfter.add(a);
          break;
        }
      }
      if (i.flow === 'icall' && i.ops[0]?.k === 'mem' && i.ops[0].abs !== undefined) {
        const n = img.imports.get(i.ops[0].abs);
        if (n && prog.noReturn(n)) {
          haltAfter.add(a);
          break;
        }
      }
      if (i.flow === 'jcc' && i.target !== undefined) {
        if (inBounds(i.target) && !(known.has(i.target) && i.target !== start && !bound)) {
          targets.add(i.target);
          work.push(i.target);
        } else tails.add(a);
        targets.add(next);
        a = next;
        continue;
      }
      if (i.flow === 'jmp' && i.target !== undefined) {
        const t = i.target;
        const isOther = (known.has(t) && t !== start) || !inBounds(t) || !!thunkName(t);
        if (isOther && !(bound > 0 && t >= start && t < start + bound)) {
          tails.add(a);
          if (isExec(img, t)) calls.add(t);
        } else {
          targets.add(t);
          work.push(t);
        }
        break;
      }
      if (i.flow === 'ijmp') {
        const sw = resolveJumpTable(prog, recent, seen, inBounds);
        if (sw) {
          switches.set(a, sw);
          for (const c of sw.cases) {
            targets.add(c.target);
            work.push(c.target);
          }
        }
        break;
      }
      if (i.flow === 'ret' || i.flow === 'halt') break;
      a = next;
    }
  }
  // basic blocks
  const addrs = [...seen.keys()].sort((x, y) => x - y);
  const leaders = new Set<number>([start]);
  for (const a of addrs) {
    const i = seen.get(a)!;
    if (targets.has(a)) leaders.add(a);
    if (i.flow === 'jcc' || i.flow === 'jmp' || i.flow === 'ret' || i.flow === 'ijmp' || i.flow === 'halt' || haltAfter.has(a)) leaders.add(a + i.len);
  }
  const blocks = new Map<number, Block>();
  let cur: Block | null = null;
  for (const a of addrs) {
    const i = seen.get(a)!;
    if (!cur || leaders.has(a) || cur.end !== a) {
      if (cur && cur.term === 'fall') cur.succs = seen.has(cur.end) ? [cur.end] : [];
      cur = { start: a, end: a, ins: [], succs: [], term: 'fall' };
      blocks.set(a, cur);
    }
    cur.ins.push(i);
    cur.end = a + i.len;
    const nx = a + i.len;
    if (haltAfter.has(a)) cur.term = 'halt';
    else if (i.flow === 'jcc') {
      cur.term = tails.has(a) ? 'cond' : 'cond';
      cur.succs = [i.target!, nx].filter((t) => seen.has(t));
      if (tails.has(a)) cur.succs = [nx].filter((t) => seen.has(t));
      if (tails.has(a)) cur.term = 'fall';
    } else if (i.flow === 'jmp') {
      if (tails.has(a)) cur.term = 'tail';
      else {
        cur.term = 'jmp';
        cur.succs = seen.has(i.target!) ? [i.target!] : [];
      }
    } else if (i.flow === 'ret') cur.term = 'ret';
    else if (i.flow === 'ijmp') {
      const sw = switches.get(a);
      if (sw) {
        cur.term = 'switch';
        cur.sw = sw;
        cur.succs = Array.from(new Set(sw.cases.map((c) => c.target))).filter((t) => seen.has(t));
      } else cur.term = 'ijmp';
    }
    else if (i.flow === 'halt') cur.term = 'halt';
    if (cur.term !== 'fall') cur = null;
  }
  if (cur && cur.term === 'fall') cur.succs = seen.has(cur.end) ? [cur.end] : [];
  const order = [...blocks.keys()].sort((x, y) => x - y);
  const last = addrs.length ? addrs[addrs.length - 1] : start;
  const lastIns = seen.get(last);
  return {
    addr: start,
    name: prog.names.get(start) ?? thunk ?? `FUN_${hex8(start)}`,
    kind: thunk ? 'thunk' : 'func',
    thunkOf: thunk,
    blocks,
    order,
    calls: [...calls],
    size: lastIns ? last + lastIns.len - start : 0,
    count: addrs.length,
  };
}

// ---------------------------------------------------------------- jump tables

type Track = { k: 'tbl'; t: number } | { k: 'scaled'; fam: string; scale: number; at: number } | { k: 'entry'; t: number; size: number; fam: string; at: number } | { k: 'target'; t: number; size: number; fam: string; at: number; rel: boolean };

/**
 * Recognise compiler jump tables before an indirect jmp:
 *   lea rT,[rip+T] ; movsxd rX,[rT+rI*4] ; add rX,rT ; jmp rX     (PIC, 4-byte relative entries)
 *   jmp [T+rI*8]                                                   (absolute 8-byte entries)
 * The number of entries comes from the preceding "cmp rI, N ; ja default" bound check.
 */
function resolveJumpTable(prog: Program, recent: Ins[], seen: Map<number, Ins>, inBounds: (a: number) => boolean): SwitchInfo | null {
  const regs = new Map<string, Track>();
  const jmp = recent[recent.length - 1];
  let result: { t: number; size: number; fam: string; at: number; rel: boolean } | null = null;
  const memTrack = (m: Extract<Opnd, { k: 'mem' }>, at: number): { t: number; fam: string; scale: number; at: number } | null => {
    if (m.abs !== undefined && m.index) return { t: m.abs, fam: m.index.fam, scale: m.scale, at };
    if (!m.base || m.disp) return null;
    const b = regs.get(m.base.fam);
    const ix = m.index ? regs.get(m.index.fam) : undefined;
    if (b?.k === 'tbl' && m.index) {
      if (ix?.k === 'scaled' && m.scale === 1) return { t: b.t, fam: ix.fam, scale: ix.scale, at: ix.at };
      return { t: b.t, fam: m.index.fam, scale: m.scale, at };
    }
    if (ix?.k === 'tbl' && m.scale === 1) {
      if (b?.k === 'scaled') return { t: ix.t, fam: b.fam, scale: b.scale, at: b.at };
    }
    return null;
  };
  for (const i of recent) {
    const [d, s] = i.ops;
    if (i === jmp) {
      if (d?.k === 'reg') {
        const tr = regs.get(d.reg.fam);
        if (tr?.k === 'target') result = tr;
        else if (tr?.k === 'entry' && tr.size === 8) result = { ...tr, rel: false };
      } else if (d?.k === 'mem') {
        const m = memTrack(d, i.addr);
        if (m && m.scale === 8) result = { t: m.t, size: 8, fam: m.fam, at: m.at, rel: false };
      }
      break;
    }
    if (d?.k !== 'reg') continue;
    const f = d.reg.fam;
    if (i.mn === 'lea' && s?.k === 'mem') {
      if (s.abs !== undefined && !s.index) regs.set(f, { k: 'tbl', t: s.abs });
      else if (!s.base && s.index && !s.disp) regs.set(f, { k: 'scaled', fam: s.index.fam, scale: s.scale, at: i.addr });
      else regs.delete(f);
    } else if ((i.mn === 'mov' || i.mn === 'movsxd' || i.mn === 'movsx') && s?.k === 'mem') {
      const m = memTrack(s, i.addr);
      if (m && (m.scale === 4 || m.scale === 8)) regs.set(f, { k: 'entry', t: m.t, size: m.scale, fam: m.fam, at: m.at });
      else regs.delete(f);
    } else if (i.mn === 'add' && s?.k === 'reg') {
      const a = regs.get(f);
      const b = regs.get(s.reg.fam);
      if (a?.k === 'entry' && b?.k === 'tbl' && b.t === a.t) regs.set(f, { k: 'target', t: a.t, size: 4, fam: a.fam, at: a.at, rel: true });
      else if (b?.k === 'entry' && a?.k === 'tbl' && b.t === a.t) regs.set(f, { k: 'target', t: b.t, size: 4, fam: b.fam, at: b.at, rel: true });
      else regs.delete(f);
    } else if (i.mn === 'cdqe' || (i.mn === 'mov' && s?.k === 'reg' && s.reg.fam === f)) {
      /* sign/zero extension of the same register keeps tracking */
    } else if ((i.mn === 'shl' || i.mn === 'sal') && s?.k === 'imm' && (s.v === 2n || s.v === 3n)) {
      regs.set(f, { k: 'scaled', fam: f, scale: Number(1n << s.v), at: i.addr });
    } else if (i.mn === 'mov' && s?.k === 'reg') {
      const t = regs.get(s.reg.fam);
      if (t) regs.set(f, t);
      else regs.delete(f);
    } else regs.delete(f);
  }
  if (!result) return null;
  // bound: look for "cmp idx, N" + ja/jae shortly before the table
  let count = 0;
  const before = [...seen.values()].filter((x) => x.addr < result!.at && x.addr > result!.at - 64).sort((x, y) => x.addr - y.addr);
  for (let k = before.length - 1; k >= 0; k--) {
    const x = before[k];
    if (x.mn === 'cmp' && x.ops[1]?.k === 'imm') {
      const nx = before[k + 1];
      const n = Number(x.ops[1].v);
      if (nx && nx.flow === 'jcc' && (nx.cc === 'a' || nx.cc === 'ae')) count = nx.cc === 'a' ? n + 1 : n;
      break;
    }
  }
  const cases: { value: number; target: number }[] = [];
  const max = count || 256;
  for (let v = 0; v < max; v++) {
    const addr = result.t + v * result.size;
    const b = readU64(prog.img, addr);
    if (b === null) break;
    let target: number;
    if (result.rel) {
      const raw = b % 0x100000000;
      target = result.t + (raw >= 0x80000000 ? raw - 0x100000000 : raw);
    } else target = b;
    if (!inBounds(target)) {
      if (count) return null;
      break;
    }
    cases.push({ value: v, target });
  }
  if (!cases.length) return null;
  return { cases, idxAddr: result.at, idxFam: result.fam, table: result.t };
}
