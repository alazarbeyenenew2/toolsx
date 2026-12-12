/**
 * Lifting: x86-64 basic blocks -> statements over C-like expressions.
 *
 * Two passes per function:
 *  1. count how often each register definition is read, collect block gen/kill sets;
 *  2. lift again, inlining single-use definitions and materialising the rest as variables,
 *     using global register liveness to decide what must survive a block boundary.
 */
import type { Block, Func, Ins, Opnd, Program, RegRef } from './analyze';
import { GP_FAMILIES, regRef } from './analyze';
import { isExec, sectionAt, stringAt } from './binfmt';
import { num, sizeOf, isFloat, walkE, hasSideEffect, eqE } from './ir';
import type { E, S, Var, BinOp, CmpOp } from './ir';

export interface FuncSig {
  params: { fam: string; size: number; float?: boolean }[];
  ret: number; // 0 = void
  retFloat?: boolean;
  /** printf-style: index of the format-string argument */
  fmt?: number;
  /** fixed argument count from a known signature */
  known?: boolean;
  /** returns a pointer */
  retPtr?: boolean;
}

export const ARGS_SYSV = ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'];
export const ARGS_WIN = ['rcx', 'rdx', 'r8', 'r9'];
const XMM = Array.from({ length: 16 }, (_, i) => `xmm${i}`);
const CLOBBER_SYSV = new Set(['rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', ...XMM]);
const CLOBBER_WIN = new Set(['rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11', ...XMM.slice(0, 6)]);
const SAVED_SYSV = new Set(['rbx', 'rbp', 'r12', 'r13', 'r14', 'r15']);
const SAVED_WIN = new Set(['rbx', 'rbp', 'rdi', 'rsi', 'r12', 'r13', 'r14', 'r15']);

// Known library signatures: [argument count, return size, format-arg index]
const LIB: Record<string, [number, number, number?]> = {
  printf: [1, 4, 0], __printf_chk: [2, 4, 1], fprintf: [2, 4, 1], __fprintf_chk: [3, 4, 2], sprintf: [2, 4, 1], __sprintf_chk: [4, 4, 3],
  snprintf: [3, 4, 2], __snprintf_chk: [5, 4, 4], dprintf: [2, 4, 1], scanf: [1, 4, 0], __isoc99_scanf: [1, 4, 0], __isoc23_scanf: [1, 4, 0],
  sscanf: [2, 4, 1], __isoc99_sscanf: [2, 4, 1], __isoc23_sscanf: [2, 4, 1], fscanf: [2, 4, 1], __isoc99_fscanf: [2, 4, 1], wprintf: [1, 4, 0],
  puts: [1, 4], putchar: [1, 4], fputs: [2, 4], fputc: [2, 4], putc: [2, 4], getchar: [0, 4], fgetc: [1, 4], getc: [1, 4], fgets: [3, 8], gets: [1, 8],
  strlen: [1, 8], strnlen: [2, 8], strcpy: [2, 8], __strcpy_chk: [3, 8], strncpy: [3, 8], strcat: [2, 8], __strcat_chk: [3, 8], strncat: [3, 8],
  strcmp: [2, 4], strncmp: [3, 4], strcasecmp: [2, 4], strchr: [2, 8], strrchr: [2, 8], strstr: [2, 8], strdup: [1, 8], strtok: [2, 8],
  memcpy: [3, 8], __memcpy_chk: [4, 8], memmove: [3, 8], memset: [3, 8], __memset_chk: [4, 8], memcmp: [3, 4], memchr: [3, 8],
  malloc: [1, 8], calloc: [2, 8], realloc: [2, 8], free: [1, 0], exit: [1, 0], _exit: [1, 0], abort: [0, 0], atexit: [1, 4],
  atoi: [1, 4], atol: [1, 8], atof: [1, 8], strtol: [3, 8], strtoul: [3, 8], strtod: [2, 8], rand: [0, 4], srand: [1, 0], time: [1, 8],
  fopen: [2, 8], fclose: [1, 4], fread: [4, 8], fwrite: [4, 8], fflush: [1, 4], fseek: [3, 4], ftell: [1, 8], perror: [1, 0], open: [3, 4], close: [1, 4],
  read: [3, 8], write: [3, 8], sleep: [1, 4], usleep: [1, 4], getenv: [1, 8], system: [1, 4], toupper: [1, 4], tolower: [1, 4], isalpha: [1, 4],
  isdigit: [1, 4], isspace: [1, 4], abs: [1, 4], labs: [1, 8], qsort: [4, 0], bsearch: [5, 8], __stack_chk_fail: [0, 0], __cxa_finalize: [1, 0],
  __libc_start_main: [7, 4], __assert_fail: [4, 0], setvbuf: [4, 4], signal: [2, 8], pthread_create: [4, 4], pthread_join: [2, 4],
  ExitProcess: [1, 0], GetStdHandle: [1, 8], WriteFile: [5, 4], ReadFile: [5, 4], WriteConsoleA: [5, 4], MessageBoxA: [4, 4], MessageBoxW: [4, 4],
  GetProcAddress: [2, 8], LoadLibraryA: [1, 8], LoadLibraryW: [1, 8], GetModuleHandleA: [1, 8], GetModuleHandleW: [1, 8], VirtualAlloc: [4, 8],
  VirtualFree: [3, 4], VirtualProtect: [4, 4], CreateFileA: [7, 8], CreateFileW: [7, 8], CloseHandle: [1, 4], Sleep: [1, 0], GetLastError: [0, 4],
  HeapAlloc: [3, 8], HeapFree: [3, 4], GetProcessHeap: [0, 8], GetTickCount: [0, 4], GetCommandLineA: [0, 8], GetCommandLineW: [0, 8],
  lstrlenA: [1, 4], lstrlenW: [1, 4], CreateThread: [6, 8], WaitForSingleObject: [2, 4], OutputDebugStringA: [1, 0],
};
const RET_PTR = new Set(['malloc', 'calloc', 'realloc', 'strdup', 'strcpy', '__strcpy_chk', 'strncpy', 'strcat', 'strchr', 'strrchr', 'strstr', 'strtok', 'memcpy', '__memcpy_chk', 'memmove', 'memset', 'fopen', 'fgets', 'getenv', 'HeapAlloc', 'VirtualAlloc', 'GetProcAddress', 'LoadLibraryA', 'LoadLibraryW', 'GetModuleHandleA', 'GetModuleHandleW', 'GetCommandLineA']);
const VOID_LIKE = new Set(['free', 'exit', '_exit', 'abort', 'srand', 'perror', 'qsort', '__stack_chk_fail', 'ExitProcess', 'Sleep', '__cxa_finalize', '__assert_fail', 'OutputDebugStringA']);

/** Count conversions in a printf-style format string. */
export function formatArgs(fmt: string): number {
  let n = 0;
  for (let i = 0; i < fmt.length; i++) {
    if (fmt[i] !== '%') continue;
    i++;
    if (fmt[i] === '%') continue;
    while (i < fmt.length && /[-+ #0'*\d.$hlLqjzt]/.test(fmt[i])) {
      if (fmt[i] === '*') n++;
      i++;
    }
    if (i < fmt.length) n++;
  }
  return n;
}

/** conversion characters of a printf-style format string */
export function formatTypes(fmt: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < fmt.length; i++) {
    if (fmt[i] !== '%') continue;
    i++;
    if (fmt[i] === '%') continue;
    while (i < fmt.length && /[-+ #0'*\d.$hlLqjzt]/.test(fmt[i])) {
      if (fmt[i] === '*') out.push('*');
      i++;
    }
    if (i < fmt.length) out.push(fmt[i]);
  }
  return out;
}

export function libSig(name: string): FuncSig | undefined {
  const base = name.replace(/^_+(?=[a-z])/, (m) => (LIB[name] ? m : '')).replace(/@.*$/, '');
  const s = LIB[name] ?? LIB[base];
  if (!s) return undefined;
  return { params: Array.from({ length: s[0] }, () => ({ fam: '', size: 8 })), ret: VOID_LIKE.has(name) ? 0 : s[1], fmt: s[2], known: true, retPtr: RET_PTR.has(name) };
}

// ---------------------------------------------------------------- pending register values

interface Pending {
  e: E;
  size: number;
  id: string;
  addrs: number[];
  deps: Set<string>;
  side: boolean;
  mat: boolean;
  seq: number;
  hi?: boolean;
  reads?: number;
}

interface FlagSrc {
  id: string;
  kind: 'cmp' | 'test' | 'res' | 'fcmp' | 'bt';
  a: E;
  b: E;
  size: number;
  addrs: number[];
}

export type Term =
  | { k: 'fall' }
  | { k: 'jmp' }
  | { k: 'cond'; c: E; addrs: number[] }
  | { k: 'ret'; e?: E; addrs: number[] }
  | { k: 'tail'; e: E; void: boolean; addrs: number[] }
  | { k: 'halt'; addrs: number[] }
  | { k: 'ijmp'; e: E; addrs: number[] }
  | { k: 'switch'; e: E; addrs: number[] };

export interface LiftedBlock {
  start: number;
  stmts: S[];
  term: Term;
}

export interface LiftedFunc {
  func: Func;
  sig: FuncSig;
  blocks: Map<number, LiftedBlock>;
  vars: Var[];
  params: Var[];
  /** instruction addresses folded into the function signature (prologue/epilogue) */
  frameAddrs: number[];
  warnings: string[];
  frame: boolean;
}

const hexs = (n: number) => n.toString(16);
/** make a symbol usable as a C identifier (foo.cold -> foo_cold, std::x -> std::x kept readable) */
export const cIdent = (n: string) => (/^[A-Za-z_][\w]*$/.test(n) || n.includes('::') ? n : n.replace(/[^\w:~]/g, '_').replace(/^(\d)/, '_$1'));
function fmtFloat(v: number, size: number): string {
  if (!isFinite(v)) return v > 0 ? 'INFINITY' : v < 0 ? '-INFINITY' : 'NAN';
  let t = size === 4 ? String(Math.fround(v)) : String(v);
  if (size === 4) t = String(Number(v.toPrecision(7)));
  if (!/[.eE]/.test(t)) t += '.0';
  return size === 4 ? t + 'f' : t;
}

export class Lifter {
  sigCache = new Map<number, FuncSig>();
  private inProgress = new Set<number>();
  private callers: Map<number, { f: Func; b: Block; i: number }[]> | null = null;
  prog: Program;

  constructor(prog: Program) {
    this.prog = prog;
  }

  get conv() {
    return this.prog.img.callConv;
  }
  /** pointer / stack-slot size in bytes (8 on x86-64, 4 on i386) */
  get psize() {
    return this.prog.img.bits / 8;
  }
  /** 32-bit cdecl/stdcall pass all arguments on the stack */
  argRegs() {
    return this.conv === 'win64' ? ARGS_WIN : this.conv === 'cdecl' ? [] : ARGS_SYSV;
  }

  /** Signature of a call target (imports via the library table, internal functions via analysis). */
  sigOf(addr: number): FuncSig | undefined {
    const f = this.prog.funcs.get(addr);
    const name = this.prog.nameOf(addr) ?? f?.thunkOf;
    if (f?.thunkOf || (name && !f)) {
      const s = libSig(f?.thunkOf ?? name!);
      if (s) return s;
      if (f?.thunkOf) return undefined;
    }
    if (!f) return undefined;
    if (this.sigCache.has(addr)) return this.sigCache.get(addr);
    if (this.inProgress.has(addr)) return undefined;
    // bound the work: deep in a chain of callees, fall back to counting argument registers
    if (this.inProgress.size >= 4) return undefined;
    if (name) {
      const s = libSig(name);
      if (s && f.kind === 'thunk') return s;
    }
    this.inProgress.add(addr);
    try {
      const fl = new FnLift(this, f);
      const sig = fl.signature();
      this.sigCache.set(addr, sig);
      return sig;
    } finally {
      this.inProgress.delete(addr);
    }
  }

  lift(f: Func): LiftedFunc {
    this.inProgress.add(f.addr);
    try {
      return new FnLift(this, f).run();
    } finally {
      this.inProgress.delete(f.addr);
    }
  }

  private clobCache = new Map<number, Set<string>>();
  private clobBusy = new Set<number>();
  /** registers a call to `addr` may change: what the callee (transitively) writes, or the ABI set */
  clobbers(addr: number | undefined): Set<string> {
    const abi = this.conv === 'win64' ? CLOBBER_WIN : CLOBBER_SYSV;
    const f = addr !== undefined ? this.prog.funcs.get(addr) : undefined;
    if (!f || f.kind === 'thunk' || this.clobBusy.has(f.addr)) return abi;
    const c = this.clobCache.get(f.addr);
    if (c) return c;
    this.clobBusy.add(f.addr);
    const saved = new Set<string>();
    const out = new Set<string>(['rax']);
    let unknown = false;
    for (const b of f.blocks.values())
      for (const i of b.ins) {
        const d = i.ops[0];
        if (i.mn === 'push' && d?.k === 'reg') saved.add(d.reg.fam);
        if (i.flow === 'call') {
          for (const r of this.clobbers(i.target)) out.add(r);
          continue;
        }
        if (i.flow === 'icall' || i.flow === 'ijmp' || b.term === 'tail' || i.flow === 'int' || i.mn === 'syscall') unknown = true;
        if (d?.k === 'reg' && !['cmp', 'test', 'push', 'bt'].includes(i.mn)) out.add(d.reg.fam);
        if (i.ops[1]?.k === 'reg' && i.mn === 'xchg') out.add((i.ops[1] as { reg: RegRef }).reg.fam);
        if (['mul', 'div', 'idiv', 'cdq', 'cqo', 'cwd'].includes(i.mn) || (i.mn === 'imul' && i.ops.length === 1)) out.add('rdx');
        if (['cdqe', 'cwde', 'cbw', 'mul', 'div', 'idiv'].includes(i.mn)) out.add('rax');
        if (i.rep) ['rcx', 'rdi', 'rsi'].forEach((r) => out.add(r));
      }
    this.clobBusy.delete(f.addr);
    let res: Set<string>;
    if (unknown) res = abi;
    else res = new Set([...out].filter((r) => abi.has(r) || !saved.has(r)));
    for (const r of [...res]) if ((!abi.has(r) && saved.has(r)) || r === 'rsp' || r === 'rip') res.delete(r);
    this.clobCache.set(f.addr, res);
    return res;
  }

  /** widest read of the return register seen at call sites (0 = unknown) */
  retReadSize = new Map<number, number>();

  private objects: { addr: number; size: number; name: string }[] | null = null;
  /** data symbol that strictly contains `a` (binary search over sorted objects) */
  objectContaining(a: number): { addr: number; size: number; name: string } | undefined {
    if (!this.objects) this.objects = [...this.prog.img.symbols.values()].filter((s) => s.kind === 'object' && s.size > 0).sort((x, y) => x.addr - y.addr);
    const o = this.objects;
    let lo = 0;
    let hi = o.length - 1;
    while (lo <= hi) {
      const m = (lo + hi) >> 1;
      if (o[m].addr < a) lo = m + 1;
      else hi = m - 1;
    }
    const c = o[lo - 1];
    return c && a > c.addr && a < c.addr + c.size ? c : undefined;
  }

  callerCount(addr: number): number {
    this.returnUsed(-1);
    return (this.callers!.get(addr) ?? []).filter((c) => c.b.ins[c.i].flow === 'call').length;
  }

  /** Is RAX (or XMM0) read after calls to this function, i.e. does any caller use the return value? */
  returnUsed(addr: number, fam: 'rax' | 'xmm0' = 'rax'): boolean {
    if (!this.callers) {
      this.callers = new Map();
      for (const f of this.prog.funcs.values())
        for (const b of f.blocks.values())
          b.ins.forEach((i, k) => {
            if ((i.flow === 'call' || i.flow === 'jmp') && i.target !== undefined) {
              if (!this.callers!.has(i.target)) this.callers!.set(i.target, []);
              this.callers!.get(i.target)!.push({ f, b, i: k });
            }
          });
    }
    for (const c of this.callers.get(addr) ?? []) {
      if (c.b.ins[c.i].flow === 'jmp') continue;
      for (let k = c.i + 1; k < c.b.ins.length; k++) {
        const ins = c.b.ins[k];
        // a call to a local function that provably leaves the register alone does not end the search
        if (ins.flow === 'call' && !this.clobbers(ins.target).has(fam)) continue;
        if (fam === 'xmm0' && ins.flow === 'call' && ins.target !== undefined) {
          // passed straight on as a floating-point argument (printf("%f", f()) etc.)
          const nm = this.prog.nameOf(ins.target) ?? this.prog.funcs.get(ins.target)?.thunkOf;
          if (nm && libSig(nm)?.fmt !== undefined) return true;
          if (this.sigCache.get(ins.target)?.params.some((p) => p.float)) return true;
        }
        const r = fam === 'rax' ? raxUse(ins) : xmmUse(ins);
        if (r === 'read') {
          const sz = readSizeOf(ins, fam);
          this.retReadSize.set(addr, Math.max(this.retReadSize.get(addr) ?? 0, sz));
          return true;
        }
        if (r === 'write') break;
      }
    }
    return false;
  }
}

function readSizeOf(i: Ins, fam: string): number {
  let sz = 0;
  for (const o of i.ops) if (o.k === 'reg' && o.reg.fam === fam) sz = Math.max(sz, o.reg.size);
  if (['cdqe', 'cdq'].includes(i.mn)) sz = 4;
  if (i.mn === 'cqo') sz = 8;
  return sz || 8;
}

function xmmUse(i: Ins): 'read' | 'write' | 'none' {
  const is0 = (o: Opnd | undefined) => o?.k === 'reg' && o.reg.fam === 'xmm0';
  const [d, s, t] = i.ops;
  if (is0(s) || is0(t)) return 'read';
  if (is0(d)) {
    if (/^(movs[sd]|movap[sd]|movup[sd]|movdq[au]|movq|movd|cvt|pxor|xorp[sd])/.test(i.mn) && !(i.mn.startsWith('movs') && d?.k === 'reg' && s?.k === 'reg')) return 'write';
    return 'read';
  }
  if (i.flow === 'call' || i.flow === 'icall') return 'write';
  if (i.flow === 'ret') return 'read';
  return 'none';
}

const WRITE_ONLY = new Set(['mov', 'movzx', 'movsx', 'movsxd', 'lea', 'pop', 'cvttsd2si', 'cvttss2si', 'cvtsd2si', 'cvtss2si', 'movd', 'movq', 'movss', 'movsd', 'movaps', 'movups']);
function raxUse(i: Ins): 'read' | 'write' | 'none' {
  const reads = (o: Opnd | undefined) => !!o && ((o.k === 'reg' && o.reg.fam === 'rax') || (o.k === 'mem' && (o.base?.fam === 'rax' || o.index?.fam === 'rax')));
  const [d, s, t] = i.ops;
  if (reads(s) || reads(t) || (d?.k === 'mem' && reads(d))) return 'read';
  if (['cdqe', 'cdq', 'cqo', 'cwde'].includes(i.mn)) return 'read';
  if (d?.k === 'reg' && d.reg.fam === 'rax') {
    if (i.mn === 'xor' && s?.k === 'reg' && s.reg.fam === 'rax') return 'write';
    if (WRITE_ONLY.has(i.mn) || i.cc && i.mn.startsWith('set')) return d.reg.size >= 4 ? 'write' : 'read';
    return 'read';
  }
  if (i.flow === 'ret') return 'read';
  if (i.flow === 'call' || i.flow === 'icall') return 'write';
  if (i.flow !== 'next') return 'none';
  return 'none';
}

// ---------------------------------------------------------------- per-function lifter

class FnLift {
  prog: Program;
  img: Program['img'];
  vars = new Map<string, Var>();
  sp = new Map<number, number>(); // instruction address -> RSP offset before it
  fp: number | undefined; // RBP offset if RBP is a frame pointer
  skip = new Set<number>();
  frameAddrs: number[] = [];
  warnings: string[] = [];
  pass: 1 | 2 = 1;
  // pass-1 results
  uses = new Map<string, number>();
  lastDef = new Map<string, string>();
  gen = new Map<number, Set<string>>();
  kill = new Map<number, Set<string>>();
  readSize = new Map<string, number>();
  raxEnd = new Map<number, { kind: 'none' | 'val' | 'call'; size: number }>();
  xmmEnd = new Map<number, { kind: 'none' | 'val' | 'call'; size: number }>();
  retPendingX = new Map<number, string>();
  retPending = new Map<number, string>();
  addrTaken = new Set<string>();
  liveOut = new Map<number, Set<string>>();
  flagOut = new Map<number, FlagSrc | null>();
  params: Var[] = [];
  nparams = 0;
  returns = 0;
  retFloat = false;
  regVarCount = 0;
  tmpCount = 0;
  // per-block state
  b!: Block;
  regs = new Map<string, Pending>();
  flags: FlagSrc | null = null;
  out: S[] = [];
  col: number[] = [];
  seq = 0;
  insIdx = 0;
  curSp = 0;

  L: Lifter;
  f: Func;
  constructor(L: Lifter, f: Func) {
    this.L = L;
    this.f = f;
    this.prog = L.prog;
    this.img = L.prog.img;
    this.analyzeStack();
  }

  // ---------------------------------------------------------------- stack frame

  analyzeStack() {
    const f = this.f;
    const entry = f.blocks.get(f.addr);
    if (!entry) return;
    const saved = this.conv() === 'win64' ? SAVED_WIN : SAVED_SYSV;
    // frame pointer: "mov rbp, rsp" in the entry block
    const work: [number, number][] = [[f.addr, 0]];
    const seenB = new Set<number>();
    const written = new Set<string>();
    const framePushed = new Set<string>();
    while (work.length) {
      const [ba, sp0] = work.pop()!;
      if (seenB.has(ba)) continue;
      seenB.add(ba);
      const b = f.blocks.get(ba);
      if (!b) continue;
      let sp = sp0;
      const isExit = b.term === 'ret' || b.term === 'tail';
      for (const i of b.ins) {
        this.sp.set(i.addr, sp);
        const [d, s] = i.ops;
        const PS = this.psize;
        const isReg = (o: Opnd | undefined, fam: string) => o?.k === 'reg' && o.reg.fam === fam && o.reg.size === PS;
        if (i.mn === 'endbr64' || i.mn === 'nop' || i.mn === 'endbr32') {
          if (ba === f.addr) this.frame(i);
          else this.skip.add(i.addr);
        } else if (i.mn === 'push') {
          // saving callee-saved registers (also when shrink-wrapped into a later block), or "push rax" to realign the stack
          if (d?.k === 'reg' && (saved.has(d.reg.fam) || (ba === f.addr && ['rax', 'r10', 'r11'].includes(d.reg.fam))) && !written.has(d.reg.fam)) {
            this.frame(i);
            framePushed.add(d.reg.fam);
          }
          sp -= PS;
        } else if (i.mn === 'pop') {
          if (d?.k === 'reg' && (framePushed.has(d.reg.fam) || (isExit && ['rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11'].includes(d.reg.fam) && b.ins.indexOf(i) >= b.ins.length - 4))) this.frame(i);
          sp += PS;
        } else if (isReg(d, 'rsp') && (i.mn === 'sub' || i.mn === 'add') && s?.k === 'imm') {
          sp += i.mn === 'sub' ? -Number(s.v) : Number(s.v);
          this.frame(i);
        } else if (isReg(d, 'rsp') && i.mn === 'and') this.frame(i);
        else if (i.mn === 'mov' && isReg(d, 'rbp') && isReg(s, 'rsp')) {
          if (this.fp === undefined) this.fp = sp;
          this.frame(i);
        } else if (i.mn === 'lea' && isReg(d, 'rbp') && s?.k === 'mem' && s.base?.fam === 'rsp' && !s.index) {
          if (this.fp === undefined) this.fp = sp + s.disp;
          this.frame(i);
        } else if (i.mn === 'mov' && isReg(d, 'rsp') && isReg(s, 'rbp')) {
          if (this.fp !== undefined) sp = this.fp;
          this.frame(i);
        } else if (i.mn === 'lea' && isReg(d, 'rsp') && s?.k === 'mem' && s.base?.fam === 'rbp' && this.fp !== undefined) {
          sp = this.fp + s.disp;
          this.frame(i);
        } else if (i.mn === 'leave') {
          if (this.fp !== undefined) sp = this.fp + PS;
          this.frame(i);
        } else if (d?.k === 'reg' && i.mn !== 'cmp' && i.mn !== 'test') written.add(d.reg.fam);
      }
      for (const s of b.succs) work.push([s, sp]);
    }
    if (this.fp !== undefined) {
      // RBP is general purpose if it is written other than by the prologue
      for (const b of f.blocks.values())
        for (const i of b.ins) {
          const d = i.ops[0];
          if (!this.skip.has(i.addr) && d?.k === 'reg' && d.reg.fam === 'rbp' && i.mn !== 'push' && i.mn !== 'cmp' && i.mn !== 'test') this.fp = undefined;
        }
    }
  }

  frame(i: Ins) {
    this.skip.add(i.addr);
    this.frameAddrs.push(i.addr);
  }

  conv() {
    return this.L.conv;
  }
  get psize() {
    return this.img.bits / 8;
  }

  // ---------------------------------------------------------------- variables

  stackVar(off: number, size: number): Var {
    const key = `s:${off}`;
    let v = this.vars.get(key);
    if (!v) {
      const name = off < 0 ? `local_${hexs(-off)}` : `stack0x${hexs(off).padStart(8, '0')}`;
      v = { name, kind: off < 0 ? 'local' : 'stack', size, off };
      this.vars.set(key, v);
    } else if (size > v.size) v.size = size;
    return v;
  }

  globalVar(addr: number, size: number): Var {
    const key = `g:${addr}`;
    let v = this.vars.get(key);
    if (!v) {
      const sym = this.img.symbols.get(addr);
      const name = cIdent(sym?.name ?? this.prog.names.get(addr) ?? this.img.imports.get(addr) ?? `DAT_${hexs(addr).padStart(8, '0')}`);
      v = { name, kind: 'global', size, addr };
      this.vars.set(key, v);
    } else if (size > v.size) v.size = size;
    return v;
  }

  /** variable for a register value that crosses a block boundary (one per family and size) */
  regVar(fam: string, size: number, read = false): Var {
    const key = `r:${fam}:${size}`;
    let v = this.vars.get(key);
    if (!v && read) {
      // reader of a different width: use an existing variable of the same register
      const cands = [...this.vars.entries()].filter(([k]) => k.startsWith(`r:${fam}:`)).map(([, x]) => x);
      if (cands.length) return cands.sort((a, b) => b.size - a.size)[0];
    }
    if (!v) {
      const pi = this.argIndex(fam);
      if (pi >= 0 && pi < this.nparams) v = this.params[pi];
      else if (fam.startsWith('xmm') && this.params.some((p) => p.fam === fam)) v = this.params.find((p) => p.fam === fam)!;
      else {
        const isX = fam.startsWith('xmm');
        const live0 = this.pass === 2 && this.entryLiveIn().has(fam);
        if (live0) v = { name: `in_${fam}`, kind: 'in', size, fam, float: isX };
        else {
          v = this.freshVar(fam, size);
          v.fresh = false;
        }
      }
      this.vars.set(key, v);
    }
    return v;
  }

  /** a new temporary for a value used several times inside one block */
  freshVar(fam: string, size: number): Var {
    this.regVarCount++;
    const isX = fam.startsWith('xmm');
    const p = isX ? (size === 4 ? 'f' : 'd') : size === 1 ? 'c' : size === 2 ? 's' : size === 4 ? 'i' : 'l';
    const vec = isX && size >= 16;
    const v: Var = { name: `${vec ? 'au' : p}Var${this.regVarCount}`, kind: 'reg', size, fam, float: isX && !vec, fresh: true };
    this.vars.set(`f:${this.regVarCount}`, v);
    return v;
  }

  argIndex(fam: string) {
    return this.L.argRegs().indexOf(fam);
  }

  entryLiveIn(): Set<string> {
    return this._entryLive ?? new Set();
  }
  _entryLive?: Set<string>;

  depKey(v: Var): string {
    if (v.kind === 'global' || (v.addrTaken ?? this.addrTaken.has(v.name))) return 'mem';
    return 'v:' + v.name;
  }

  depsOf(e: E): Set<string> {
    const d = new Set<string>();
    walkE(e, (x) => {
      if (x.t === 'var') d.add(this.depKey(x.v));
      else if (x.t === 'load' || x.t === 'idx' || x.t === 'call') d.add('mem');
    });
    return d;
  }

  // ---------------------------------------------------------------- expression helpers

  varE(v: Var, size?: number): E {
    const e: E = { t: 'var', v };
    return size && size !== v.size && !v.float && v.size ? this.resize(e, v.size, size) : e;
  }

  resize(e: E, have: number, want: number, signed = false): E {
    if (want === have || !want || !have) return e;
    if (e.t === 'num') return num(want >= 8 ? e.v : BigInt.asIntN(want * 8, e.v), want, e.hex);
    if (e.t === 'cast' && sizeOf(e.a) === want) return e.a;
    if (want < have && e.t === 'cmp') return e;
    if (want > have && (e.t === 'cmp' || e.t === 'logic')) return e;
    return { t: 'cast', size: want, signed, a: e };
  }

  add(a: E, b: E, size: number): E {
    if (b.t === 'num' && b.v === 0n) return a;
    if (a.t === 'num' && a.v === 0n) return b;
    if (a.t === 'num' && b.t === 'num') return num(BigInt.asIntN(size * 8, a.v + b.v), size);
    if (a.t === 'num') return this.add(b, a, size);
    if (b.t === 'num') {
      const k = Number(b.v);
      if (a.t === 'addr' && a.v.kind !== 'global' && a.v.off !== undefined) return { t: 'addr', v: this.markAddr(this.stackVar(a.v.off + k, 0)) };
      if (a.t === 'addr' && a.v.kind === 'global' && a.v.addr !== undefined && !this.isArrayGlobal(a.v) && !this.L.objectContaining(a.v.addr + k)) return this.gaddr(a.v.addr + k);
      if (a.t === 'bin' && a.op === '+' && a.b.t === 'num') return this.add(a.a, num(a.b.v + b.v, size), size);
      if (a.t === 'bin' && a.op === '-' && a.b.t === 'num') return this.add(a.a, num(b.v - a.b.v, size), size);
      if (b.v < 0n) return { t: 'bin', op: '-', a, b: num(-b.v, size), size };
    }
    return { t: 'bin', op: '+', a, b, size };
  }

  importVar(slot: number): Var {
    const key = `i:${slot}`;
    let v = this.vars.get(key);
    if (!v) {
      v = { name: this.img.imports.get(slot) ?? `IMP_${hexs(slot)}`, kind: 'global', size: 8, addr: slot };
      this.vars.set(key, v);
    }
    return v;
  }

  isArrayGlobal(v: Var) {
    const s = v.addr !== undefined ? this.img.symbols.get(v.addr) : undefined;
    return !!s && s.kind === 'object' && s.size > 8;
  }

  markAddr(v: Var): Var {
    v.addrTaken = true;
    this.addrTaken.add(v.name);
    return v;
  }

  /** Address constant: string literal, function, import slot or global variable. */
  gaddr(a: number): E {
    const fn = this.prog.funcs.get(a);
    if (fn || (isExec(this.img, a) && this.prog.names.has(a))) return { t: 'fn', name: cIdent(this.prog.nameOf(a) ?? fn?.name ?? `FUN_${hexs(a)}`), addr: a };
    const s = stringAt(this.img, a);
    if (s && !this.img.symbols.has(a)) return { t: 'str', s: s.text, wide: s.wide };
    if (!sectionAt(this.img, a) && !this.img.imports.has(a)) return num(a, 8, true);
    // inside a known data object -> &obj + offset
    const sym = this.L.objectContaining(a);
    if (sym) return { t: 'bin', op: '+', a: { t: 'addr', v: this.globalVar(sym.addr, 0) }, b: num(a - sym.addr, 8), size: 8 };
    return { t: 'addr', v: this.globalVar(a, 0) };
  }

  /** load of `size` bytes from address expression */
  load(addr: E, size: number, float = false): E {
    if (addr.t === 'addr') {
      const v = addr.v;
      if (v.size < size) v.size = size;
      if (float) v.float = true;
      if (v.kind === 'global' && v.addr !== undefined && this.img.imports.has(v.addr) && size === 8) {
        // reading a GOT/IAT slot yields the address of the imported object/function
        return { t: 'addr', v: this.importVar(v.addr) };
      }
      return this.varE(v, size);
    }
    if (addr.t === 'str' && size === 1) return num(addr.s.charCodeAt(0) || 0, 1);
    // base + index*size  ->  base[index]
    const ix = this.indexForm(addr, size);
    if (ix) return { t: 'idx', base: ix.base, index: ix.index, size, float };
    if (addr.t === 'bin' && (addr.op === '+' || addr.op === '-') && addr.a.t === 'var' && addr.a.v.size === 8 && addr.a.v.kind !== 'global' && addr.b.t === 'num' && size && Number(addr.b.v) % size === 0) {
      addr.a.v.elem = addr.a.v.elem ?? size;
      const k = (Number(addr.b.v) / size) * (addr.op === '-' ? -1 : 1);
      if (addr.a.v.elem === size) return { t: 'idx', base: addr.a, index: num(k, 8), size, float };
    }
    if (addr.t === 'var' && addr.v.size === 8) {
      if (!addr.v.elem) addr.v.elem = size;
      if (float) addr.v.elemFloat = true;
    }
    return { t: 'load', addr, size, float };
  }

  indexForm(addr: E, size: number): { base: E; index: E } | null {
    if (addr.t !== 'bin' || addr.op !== '+') return null;
    const strip = (e: E): E => (e.t === 'cast' && e.signed !== undefined && sizeOf(e) === 8 ? e.a : e);
    const scaled = (e: E): E | null => {
      if (e.t === 'bin' && e.op === '*' && e.b.t === 'num' && Number(e.b.v) === size) return strip(e.a);
      if (e.t === 'bin' && e.op === '<<' && e.b.t === 'num' && 1 << Number(e.b.v) === size) return strip(e.a);
      if (size === 1 && e.t !== 'num' && !(e.t === 'addr')) return strip(e);
      return null;
    };
    const isPtr = (e: E) => e.t === 'addr' || (e.t === 'var' && e.v.size === 8) || e.t === 'load' || e.t === 'idx' || e.t === 'str';
    for (const [b, i] of [
      [addr.a, addr.b],
      [addr.b, addr.a],
    ] as const) {
      if (!isPtr(b)) continue;
      const idx = scaled(i);
      if (!idx) continue;
      if (size === 1 && isPtr(i)) continue;
      if (b.t === 'addr') {
        const v = b.v;
        v.arrayElem = v.arrayElem ? Math.min(v.arrayElem, size) : size;
        return { base: { t: 'var', v }, index: idx };
      }
      if (b.t === 'var') b.v.elem = b.v.elem ?? size;
      return { base: b, index: idx };
    }
    return null;
  }

  // ---------------------------------------------------------------- register file

  readReg(r: RegRef, size = r.size): E {
    const fam = r.fam;
    if (fam === 'rip') return num(this.curIns ? this.curIns.addr + this.curIns.len : 0, 8, true);
    if (fam === 'rsp' && !this.regs.has('rsp')) return { t: 'addr', v: this.markAddr(this.stackVar(this.curSp, 0)) };
    if (fam === 'rbp' && this.fp !== undefined && !this.regs.has('rbp')) return { t: 'addr', v: this.markAddr(this.stackVar(this.fp, 0)) };
    const p = this.regs.get(fam);
    if (p) {
      if (this.pass === 1) this.uses.set(p.id, (this.uses.get(p.id) ?? 0) + 1);
      else p.reads = (p.reads ?? 0) + 1;
      if (!p.mat) this.col.push(...p.addrs);
      let e = p.e;
      if (r.hi) return { t: 'cast', size: 1, signed: false, a: { t: 'bin', op: '>>', a: e, b: num(8, 1), size: p.size } };
      if (fam.startsWith('xmm')) return e;
      e = size > p.size && p.size < 4 ? this.resize(e, p.size, size) : this.resize(e, p.size, size, false);
      return e;
    }
    if (this.pass === 1) {
      const g = this.gen.get(this.b.start)!;
      if (!this.kill.get(this.b.start)!.has(fam)) {
        g.add(fam);
        if (!this.readSize.has(fam)) this.readSize.set(fam, size);
      }
    }
    const w = this.pass === 2 ? this.readWeb.get(`${this.b.start}:${fam}`) : undefined;
    const v = w ? this.webVar(w, fam, fam.startsWith('xmm') ? 8 : size) : this.regVar(fam, fam.startsWith('xmm') ? 8 : size, true);
    return this.varE(v, fam.startsWith('xmm') ? undefined : size);
  }

  curIns: Ins | null = null;

  writeReg(r: RegRef, e: E, opt: { side?: boolean } = {}) {
    const fam = r.fam;
    if (fam === 'rsp' || fam === 'rip') return;
    const size = fam.startsWith('xmm') ? (isFloat(e) ? sizeOf(e) : r.size) : r.hi ? 1 : r.size;
    const id = `${this.b.start}:${this.insIdx}:${fam}`;
    const old = this.regs.get(fam);
    if (old) this.retire(old);
    if (this.pass === 1) {
      this.kill.get(this.b.start)!.add(fam);
      this.lastDef.set(`${this.b.start}:${fam}`, id);
    }
    const p: Pending = { e, size, id, addrs: [...this.col], deps: this.depsOf(e), side: opt.side ?? hasSideEffect(e), mat: false, seq: this.seq++ };
    this.regs.set(fam, p);
    if (this.pass === 2) {
      const n = this.uses.get(id) ?? 0;
      const live = this.lastDef.get(`${this.b.start}:${fam}`) === id && this.liveOut.get(this.b.start)!.has(fam);
      if (n >= 2 || live) this.materialize(fam, p);
    }
  }

  /** a pending value is being overwritten: emit it if it had side effects and was never used */
  retire(p: Pending) {
    if (this.pass !== 2 || p.mat) return;
    if ((this.uses.get(p.id) ?? 0) === 0 && p.side) this.emit({ t: 'expr', e: p.e, addrs: p.addrs });
  }

  materialize(fam: string, p: Pending) {
    if (p.mat) return;
    const live = this.lastDef.get(`${this.b.start}:${fam}`) === p.id && this.liveOut.get(this.b.start)!.has(fam);
    const v = live ? (this.pass === 2 ? this.webVar(p.id, fam, p.size) : this.regVar(fam, p.size)) : this.freshVar(fam, p.size);
    p.mat = true; // guard against re-entry while flushing dependants
    if (p.e.t === 'call' && p.e.ptr && !v.elem) v.elem = 1;
    if (p.e.t === 'intr' && p.e.name === 'VEC16' && fam.startsWith('xmm') && p.e.args.every((x) => x.t === 'num' && x.v === 0n)) p.e = { t: 'num', v: 0n, size: 8, float: true };
    if (isFloat(p.e) && v.size <= 8) v.float = true;
    // flags computed from this very value can refer to the variable afterwards
    const fl = this.flags;
    const sameFlag = !!fl && eqE(fl.a, p.e);
    if (sameFlag) fl!.a = num(0, 1);
    this.flush(this.depKey(v), p);
    if (sameFlag) fl!.a = { t: 'var', v };
    this.out.push({ t: 'assign', dst: { t: 'var', v }, src: p.e, addrs: p.addrs });
    p.e = this.varE(v, fam.startsWith('xmm') || v.size === p.size ? undefined : p.size);
    p.mat = true;
    p.side = false;
    p.deps = new Set([this.depKey(v)]);
    p.addrs = [];
  }

  /** materialise pending values that depend on `key` (a variable about to change) */
  flush(key: string, except?: Pending, sideToo = false) {
    if (this.pass !== 2) return;
    const list = [...this.regs.entries()].filter(([, p]) => p !== except && !p.mat && (p.deps.has(key) || (sideToo && p.side))).sort((a, b) => a[1].seq - b[1].seq);
    for (const [fam, p] of list) {
      const n = this.uses.get(p.id) ?? 0;
      const lastLive = this.lastDef.get(`${this.b.start}:${fam}`) === p.id && this.liveOut.get(this.b.start)!.has(fam);
      if (n - (p.reads ?? 0) <= 0 && !lastLive) {
        if (p.side && n === 0) {
          this.emit({ t: 'expr', e: p.e, addrs: p.addrs });
          p.side = false;
        }
        p.mat = true;
        continue;
      }
      if (n === 0) {
        if (p.side) {
          this.emit({ t: 'expr', e: p.e, addrs: p.addrs });
          p.mat = true;
          p.side = false;
        }
        continue;
      }
      this.materialize(fam, p);
    }
    const fl = this.flags;
    if (fl && this.flagUsed.has(`${this.b.start}|${fl.id}`)) {
      if (this.depsOf(fl.a).has(key)) fl.a = this.tmp(fl.a);
      if (this.depsOf(fl.b).has(key)) fl.b = this.tmp(fl.b);
    }
  }

  tmp(e: E): E {
    if (e.t === 'num') return e;
    this.tmpCount++;
    const v: Var = { name: `bVar${this.tmpCount}`, kind: 'reg', size: sizeOf(e), float: isFloat(e), fresh: true };
    this.vars.set(`t:${this.tmpCount}`, v);
    this.out.push({ t: 'assign', dst: { t: 'var', v }, src: e, addrs: [] });
    return { t: 'var', v };
  }

  emit(s: S) {
    if (this.pass === 2) this.out.push(s);
  }

  // ---------------------------------------------------------------- operands

  memAddr(m: Extract<Opnd, { k: 'mem' }>, rsize = 0): E {
    const ps = this.psize;
    const rs = rsize || ps;
    if (m.seg) {
      const base: E = { t: 'raw', text: m.seg === 'fs' ? 'in_FS_OFFSET' : 'in_GS_OFFSET', size: ps };
      let a = this.add(base, num(m.disp, ps, true), ps);
      if (m.base) a = this.add(a, this.readReg(m.base, ps), ps);
      return a;
    }
    if (m.abs !== undefined && !m.index) return this.gaddr(m.abs);
    let a: E | null = null;
    if (m.base) {
      const f = m.base.fam;
      if (f === 'rsp' && !this.regs.has('rsp')) a = { t: 'addr', v: this.markAddr(this.stackVar(this.curSp + m.disp, 0)) };
      else if (f === 'rbp' && this.fp !== undefined && !this.regs.has('rbp')) a = { t: 'addr', v: this.markAddr(this.stackVar(this.fp + m.disp, 0)) };
      else a = this.add(this.readReg(m.base, rs), num(m.disp, rs), rs);
    } else if (m.abs !== undefined) a = this.gaddr(m.abs);
    if (m.index) {
      let i = this.readReg(m.index, rs);
      if (m.scale > 1) i = { t: 'bin', op: '*', a: i, b: num(m.scale, rs), size: rs };
      a = a ? this.add(a, i, rs) : this.add(i, num(m.disp, rs), rs);
    }
    return a ?? num(m.disp, ps, true);
  }

  /** direct stack/global variable for a memory operand without index, else null */
  memVar(m: Extract<Opnd, { k: 'mem' }>, size: number): Var | null {
    if (m.index || m.seg) return null;
    if (m.base?.fam === 'rsp' && !this.regs.has('rsp')) return this.stackVar(this.curSp + m.disp, size);
    if (m.base?.fam === 'rbp' && this.fp !== undefined && !this.regs.has('rbp')) return this.stackVar(this.fp + m.disp, size);
    if (!m.base && m.abs !== undefined) {
      if (this.img.imports.has(m.abs)) return null;
      const g = this.gaddr(m.abs);
      if (g.t === 'addr' && g.v.kind === 'global') {
        if (g.v.size < size) g.v.size = size;
        return g.v;
      }
      return null;
    }
    return null;
  }

  opSize(o: Opnd | undefined, fallback = 8): number {
    if (!o) return fallback;
    if (o.k === 'reg') return o.reg.size;
    if (o.k === 'mem') return o.size || fallback;
    if (o.k === 'imm') return o.size || fallback;
    return 8;
  }

  rd(o: Opnd, size?: number, float = false): E {
    if (o.k === 'reg') {
      const e = this.readReg(o.reg, size ?? o.reg.size);
      if (float && e.t === 'intr' && e.name === 'VEC16') return e.args.every((x) => x.t === 'num' && x.v === 0n) ? { t: 'num', v: 0n, size: size ?? 8, float: true } : { t: 'raw', text: 'VECTOR', size: 8 };
      return e;
    }
    if (o.k === 'imm') return num(o.v, size ?? (o.size || 8));
    if (o.k === 'br') return this.gaddr(o.target);
    const sz = o.size || size || 8;
    if (float && o.abs !== undefined && !o.index && !o.base) {
      const sec = sectionAt(this.img, o.abs);
      if (sec && !sec.write && !sec.exec) {
        const off = sec.offset + (o.abs - sec.addr);
        if (off + sz <= this.img.bytes.length && (sz === 4 || sz === 8)) {
          const dv = new DataView(this.img.bytes.buffer, this.img.bytes.byteOffset + off, sz);
          const val = sz === 8 ? dv.getFloat64(0, true) : dv.getFloat32(0, true);
          return { t: 'raw', text: fmtFloat(val, sz), size: sz };
        }
      }
    }
    const v = this.memVar(o, sz);
    if (v) {
      if (float) v.float = true;
      return this.varE(v, v.size === sz ? undefined : sz);
    }
    return this.load(this.memAddr(o), sz, float);
  }

  wr(o: Opnd, e: E, float = false) {
    if (o.k === 'reg') return this.writeReg(o.reg, e);
    if (o.k !== 'mem') return;
    const sz = o.size || sizeOf(e);
    const v = this.memVar(o, sz);
    let dst: E;
    if (v) {
      if (float) v.float = true;
      dst = this.varE(v, v.size === sz ? undefined : sz);
      const fl = this.flags;
      const sameFlag = !!fl && eqE(fl.a, e);
      if (sameFlag) fl!.a = num(0, 1);
      this.flush(this.depKey(v), undefined, true);
      if (sameFlag) fl!.a = dst;
    } else {
      dst = this.load(this.memAddr(o), sz, float);
      this.flush('mem', undefined, true);
    }
    this.emit({ t: 'assign', dst, src: e, addrs: [...this.col] });
  }

  // ---------------------------------------------------------------- flags / conditions

  setFlags(kind: FlagSrc['kind'], a: E, b: E, size: number) {
    this.flags = { id: `${this.b.start}:${this.insIdx}`, kind, a, b, size, addrs: [...this.col] };
  }
  flagUsed = new Set<string>();

  cond(cc: string): E {
    const f = this.flags;
    if (f) this.col.push(...f.addrs);
    if (f && this.pass === 1) this.flagUsed.add(`${this.b.start}|${f.id}`);
    if (!f) return { t: 'raw', text: `/* unknown condition ${cc} */ 1`, size: 1 };
    const C = (op: CmpOp, a: E, b: E, uns: boolean): E => ({ t: 'cmp', op, a, b, uns });
    const zero = num(0, f.size);
    if (f.kind === 'cmp') {
      const { a, b } = f;
      const m: Record<string, E> = {
        e: C('==', a, b, false), ne: C('!=', a, b, false), l: C('<', a, b, false), ge: C('>=', a, b, false), le: C('<=', a, b, false), g: C('>', a, b, false),
        b: C('<', a, b, true), ae: C('>=', a, b, true), be: C('<=', a, b, true), a: C('>', a, b, true), s: C('<', a, b, false), ns: C('>=', a, b, false),
      };
      return m[cc] ?? { t: 'intr', name: `FLAG_${cc.toUpperCase()}`, args: [a, b], size: 1 };
    }
    if (f.kind === 'fcmp') {
      const { a, b } = f;
      const m: Record<string, E> = { a: C('>', a, b, false), ae: C('>=', a, b, false), b: C('<', a, b, false), be: C('<=', a, b, false), e: C('==', a, b, false), ne: C('!=', a, b, false) };
      if (cc === 'p') return { t: 'intr', name: 'NAN', args: [a, b], size: 1 };
      if (cc === 'np') return { t: 'un', op: '!', a: { t: 'intr', name: 'NAN', args: [a, b], size: 1 }, size: 1 };
      return m[cc] ?? { t: 'intr', name: `FCMP_${cc}`, args: [a, b], size: 1 };
    }
    if (f.kind === 'bt') {
      const bit: E = { t: 'bin', op: '&', a: { t: 'bin', op: '>>', a: f.a, b: f.b, size: f.size }, b: num(1, f.size), size: f.size };
      return cc === 'b' ? C('!=', bit, zero, false) : cc === 'ae' ? C('==', bit, zero, false) : { t: 'intr', name: `BT_${cc}`, args: [f.a, f.b], size: 1 };
    }
    // test / result-based
    const x = f.kind === 'test' ? (eqE(f.a, f.b) ? f.a : ({ t: 'bin', op: '&', a: f.a, b: f.b, size: f.size } as E)) : f.a;
    const m: Record<string, E> = {
      e: C('==', x, zero, false), z: C('==', x, zero, false), ne: C('!=', x, zero, false), s: C('<', x, zero, false), ns: C('>=', x, zero, false),
      l: C('<', x, zero, false), ge: C('>=', x, zero, false), le: C('<=', x, zero, false), g: C('>', x, zero, false), be: C('==', x, zero, false), a: C('!=', x, zero, false),
    };
    if (f.kind === 'test' && cc === 'b') return num(0, 1);
    if (f.kind === 'test' && cc === 'ae') return num(1, 1);
    return m[cc] ?? { t: 'intr', name: `CARRY_${cc}`, args: [f.a, f.b], size: 1 };
  }

  // ---------------------------------------------------------------- calls

  callSig(target: number | undefined, name: string | undefined): FuncSig | undefined {
    if (name) {
      const s = libSig(name);
      if (s) return s;
    }
    return target !== undefined ? this.L.sigOf(target) : undefined;
  }

  doCall(fn: E, sig: FuncSig | undefined, isTail = false, target?: number): { e: E; void: boolean } {
    const regs = this.L.argRegs();
    let n: number;
    let sizes: number[] = [];
    let fmtTypes: string[] = [];
    if (sig && sig.known) {
      n = sig.params.length;
      if (sig.fmt !== undefined) {
        // printf-style: count conversions in the (literal) format string
        const fr = regs[sig.fmt];
        const p = fr ? this.regs.get(fr) : undefined;
        if (p && p.e.t === 'str') {
          n = Math.max(n, sig.fmt + 1 + formatArgs(p.e.s));
          fmtTypes = formatTypes(p.e.s);
        }
        else n = Math.max(n, this.definedArgs());
      }
    } else if (sig) {
      n = sig.params.length;
      sizes = sig.params.map((p) => p.size);
    } else n = this.definedArgs();
    const args: E[] = [];
    if (sig?.fmt !== undefined && fmtTypes.length && this.conv() === 'sysv') {
      // variadic SysV call: integer conversions use the next GP register, %f/%e/%g the next XMM register
      let gi = 0;
      let xi = 0;
      const nextGp = (sz: number): E => {
        if (gi < regs.length) {
          const fam = regs[gi++];
          return this.readReg({ fam, size: sz, name: fam }, sz);
        }
        const off = this.curSp + (gi++ - regs.length) * 8;
        return this.varE(this.stackVar(off, 8));
      };
      for (let k = 0; k <= sig.fmt; k++) args.push(nextGp(8));
      for (const c of fmtTypes) {
        if ('fFeEgGaA'.includes(c) && xi < 8) {
          const fam = `xmm${xi++}`;
          const v = this.readReg({ fam, size: 8, name: fam });
          args.push(v.t === 'intr' && v.name === 'VEC16' ? { t: 'num', v: 0n, size: 8, float: true } : v);
        } else args.push(nextGp(c === 's' || c === 'p' ? 8 : 4));
      }
      args.forEach((a, k) => {
        const c = fmtTypes[k - sig.fmt! - 1];
        if (a.t === 'var' && c === 's' && a.v.size === 8 && !a.v.elem) a.v.elem = 1;
      });
      n = -1;
    }
    for (let k = 0; k < n; k++) {
      if (k < regs.length) {
        const fam = regs[k];
        const p = this.regs.get(fam);
        const sz = sizes[k] ?? p?.size ?? 8;
        args.push(this.readReg({ fam, size: sz, name: fam }, sz));
      } else {
        // stack arguments: cdecl/stdcall pass them all here; Win64 reserves 0x20 shadow space
        const ps = this.psize;
        const off = this.curSp + (this.conv() === 'win64' ? 0x20 : 0) + (k - regs.length) * ps;
        const v = this.stackVar(off, ps);
        args.push(this.varE(v));
      }
    }
    if (sig?.fmt !== undefined)
      fmtTypes.forEach((c, k) => {
        const a = args[sig.fmt! + 1 + k];
        if (a?.t === 'var' && c === 's' && a.v.size === 8 && !a.v.elem) a.v.elem = 1;
      });
    // float arguments (SysV xmm0..7) for printf-style calls with %f
    if (sig?.fmt !== undefined) {
      for (let k = 0; k < 8 && args.length < n; k++) {
        const p = this.regs.get(`xmm${k}`);
        if (p) args.push(this.readReg({ fam: `xmm${k}`, size: 8, name: `xmm${k}` }));
      }
    }
    this.flush('mem', undefined, true);
    const retSize = sig ? sig.ret : 8;
    const isVoid = !!sig && sig.ret === 0;
    const e: E = { t: 'call', fn, args, size: retSize || 8, float: sig?.retFloat, ptr: sig?.retPtr };
    // registers the callee may change (interprocedural for local functions, ABI otherwise)
    const clob = this.L.clobbers(target);
    for (const fam of [...this.regs.keys()]) {
      if (!clob.has(fam)) continue;
      const p = this.regs.get(fam)!;
      this.retire(p);
      this.regs.delete(fam);
    }
    for (const fam of clob) {
      const id = `clob:${this.b.start}:${this.insIdx}:${fam}`;
      if (this.pass === 1) {
        this.kill.get(this.b.start)!.add(fam);
        this.lastDef.set(`${this.b.start}:${fam}`, id);
      }
      if (fam !== 'rax' || isVoid) this.regs.set(fam, { e: { t: 'raw', text: `extraout_${fam}`, size: 8 }, size: 8, id, addrs: [], deps: new Set(), side: false, mat: true, seq: this.seq++ });
    }
    this.flags = null;
    if (isTail) return { e, void: isVoid };
    if (isVoid) {
      this.emit({ t: 'expr', e, addrs: [...this.col] });
    } else if (sig?.retFloat) this.writeReg({ fam: 'xmm0', size: retSize, name: 'xmm0' }, e, { side: true });
    else this.writeReg({ fam: 'rax', size: retSize || 8, name: 'rax' }, e, { side: true });
    return { e, void: isVoid };
  }

  /** number of argument registers defined in this block (consecutive from the first) */
  definedArgs(): number {
    let n = 0;
    for (const fam of this.L.argRegs()) {
      const p = this.regs.get(fam);
      if (!p || p.id.startsWith('clob')) break;
      n++;
    }
    return n;
  }

  // ---------------------------------------------------------------- instruction semantics

  liftIns(i: Ins): Term | null {
    const [d, s, t] = i.ops;
    const mn = i.mn;
    const size = this.opSize(d);
    const bin = (op: BinOp, a: E, b: E, sz = size, uns = false): E => {
      if (a.t === 'num' && b.t === 'num' && op !== '/' && op !== '%') {
        const bits = BigInt(sz * 8);
        const A = a.v;
        const B = b.v;
        const r = op === '+' ? A + B : op === '-' ? A - B : op === '*' ? A * B : op === '&' ? A & B : op === '|' ? A | B : op === '^' ? A ^ B : op === '<<' ? A << B : A >> B;
        return num(BigInt.asIntN(Number(bits), r), sz, op === '&' || op === '|' || op === '^');
      }
      if (a.t === 'num' && (op === '*' || op === '&' || op === '|' || op === '^')) [a, b] = [b, a];
      if (op === '+') return this.add(a, b, sz);
      if (op === '-' && b.t === 'num') return this.add(a, num(-b.v, sz), sz);
      if ((op === '&' || op === '|' || op === '^') && b.t === 'num') b = { ...b, hex: true };
      return { t: 'bin', op, a, b, size: sz, uns };
    };
    const xmm = (o: Opnd | undefined) => o?.k === 'reg' && o.reg.fam.startsWith('xmm');
    const fsz = /s(s|i)?$/.test(mn) && !/sd$/.test(mn) ? 4 : 8;

    switch (mn) {
      case 'nop':
      case 'endbr64':
      case 'endbr32':
      case 'pause':
      case 'lfence':
      case 'mfence':
      case 'sfence':
      case 'prefetcht0':
      case 'prefetcht1':
      case 'prefetcht2':
      case 'prefetchnta':
      case 'leave':
        return null;
      case 'mov':
      case 'movabs': {
        if (d.k === 'reg' && d.reg.fam.startsWith('xmm')) break;
        const v = this.rd(s, size);
        this.wr(d, d.k === 'reg' && s.k === 'imm' ? num(s.v, size) : v);
        return null;
      }
      case 'movzx':
        this.wr(d, this.resize(this.rd(s), this.opSize(s, 1), size, false));
        return null;
      case 'movsx':
      case 'movsxd':
        this.wr(d, this.resize(this.rd(s), this.opSize(s, 4), size, true));
        return null;
      case 'cdqe':
        this.writeReg({ fam: 'rax', size: 8, name: 'rax' }, this.resize(this.readReg({ fam: 'rax', size: 4, name: 'eax' }), 4, 8, true));
        return null;
      case 'cwde':
        this.writeReg({ fam: 'rax', size: 4, name: 'eax' }, this.resize(this.readReg({ fam: 'rax', size: 2, name: 'ax' }), 2, 4, true));
        return null;
      case 'cbw':
        this.writeReg({ fam: 'rax', size: 2, name: 'ax' }, this.resize(this.readReg({ fam: 'rax', size: 1, name: 'al' }), 1, 2, true));
        return null;
      case 'cdq':
      case 'cqo':
      case 'cwd': {
        const sz = mn === 'cdq' ? 4 : mn === 'cqo' ? 8 : 2;
        this.writeReg({ fam: 'rdx', size: sz, name: 'edx' }, { t: 'intr', name: 'SIGN_EXTEND_HIGH', args: [], size: sz });
        return null;
      }
      case 'lea': {
        if (s.k !== 'mem') break;
        const narrow = size < 8 && !s.abs && s.base?.fam !== 'rsp' && s.base?.fam !== 'rbp';
        let a = this.memAddr(s, narrow ? size : 8);
        if (size < 8 && !narrow) a = this.resize(a, 8, size);
        this.wr(d, a);
        return null;
      }
      case 'add':
      case 'sub':
      case 'and':
      case 'or':
      case 'xor':
      case 'adc':
      case 'sbb': {
        if (xmm(d)) break;
        const same = s.k === 'reg' && d.k === 'reg' && s.reg.name === d.reg.name;
        if (same && (mn === 'xor' || mn === 'sub')) {
          this.wr(d, num(0, size));
          this.setFlags('res', num(0, size), num(0, size), size);
          return null;
        }
        const a = this.rd(d, size);
        const b = same ? a : this.rd(s, size);
        const op: BinOp = mn === 'add' || mn === 'adc' ? '+' : mn === 'sub' || mn === 'sbb' ? '-' : mn === 'and' ? '&' : mn === 'or' ? '|' : '^';
        let r = bin(op, a, b);
        if (mn === 'adc' || mn === 'sbb') r = bin(op, r, { t: 'intr', name: 'CARRY', args: [], size }, size);
        if (mn === 'sub') this.setFlags('cmp', a, b, size);
        else if (mn === 'and' && same) this.setFlags('test', a, a, size);
        else this.setFlags('res', r, num(0, size), size);
        this.wr(d, r);
        if (mn === 'sub' && this.flags) this.flags.addrs = [...this.col];
        return null;
      }
      case 'inc':
      case 'dec': {
        const a = this.rd(d, size);
        const r = bin(mn === 'inc' ? '+' : '-', a, num(1, size));
        this.setFlags('res', r, num(0, size), size);
        this.wr(d, r);
        return null;
      }
      case 'neg': {
        const a = this.rd(d, size);
        const r: E = a.t === 'num' ? num(-a.v, size) : { t: 'un', op: '-', a, size };
        this.setFlags('res', r, num(0, size), size);
        this.wr(d, r);
        return null;
      }
      case 'not': {
        const a = this.rd(d, size);
        this.wr(d, a.t === 'num' ? num(~a.v, size) : { t: 'un', op: '~', a, size });
        return null;
      }
      case 'shl':
      case 'sal':
      case 'shr':
      case 'sar':
      case 'rol':
      case 'ror': {
        const a = this.rd(d, size);
        const c = s ? this.rd(s, 1) : num(1, 1);
        if (mn === 'rol' || mn === 'ror') {
          this.wr(d, { t: 'intr', name: mn === 'rol' ? 'ROTL' : 'ROTR', args: [a, c], size });
          return null;
        }
        if (mn === 'shr' && a.t === 'var' && !a.v.elem) a.v.unsigned = true;
        const r = mn === 'shl' || mn === 'sal' ? bin('<<', a, c) : bin('>>', a, c, size, mn === 'shr');
        this.setFlags('res', r, num(0, size), size);
        this.wr(d, r);
        return null;
      }
      case 'imul':
      case 'mul': {
        if (i.ops.length === 1) {
          const a = this.readReg({ fam: 'rax', size, name: 'rax' }, size);
          const b = this.rd(d, size);
          const r = bin('*', a, b, size, mn === 'mul');
          this.writeReg({ fam: 'rdx', size, name: 'rdx' }, { t: 'intr', name: 'MUL_HIGH', args: [a, b], size });
          this.writeReg({ fam: 'rax', size, name: 'rax' }, r);
          return null;
        }
        const a = t ? this.rd(s, size) : this.rd(d, size);
        const b = t ? this.rd(t, size) : this.rd(s, size);
        this.wr(d, bin('*', a, b));
        this.flags = null;
        return null;
      }
      case 'div':
      case 'idiv': {
        const sz = this.opSize(d, 4);
        const hi = this.regs.get('rdx');
        const a = this.readReg({ fam: 'rax', size: sz, name: 'rax' }, sz);
        if (hi && !(hi.e.t === 'intr' && hi.e.name === 'SIGN_EXTEND_HIGH') && !(hi.e.t === 'num' && hi.e.v === 0n)) this.readReg({ fam: 'rdx', size: sz, name: 'rdx' });
        else if (hi && this.pass === 1) this.uses.set(hi.id, (this.uses.get(hi.id) ?? 0) + 1);
        const b = this.rd(d, sz);
        const uns = mn === 'div';
        this.writeReg({ fam: 'rax', size: sz, name: 'rax' }, { t: 'bin', op: '/', a, b, size: sz, uns });
        this.writeReg({ fam: 'rdx', size: sz, name: 'rdx' }, { t: 'bin', op: '%', a, b, size: sz, uns });
        this.flags = null;
        return null;
      }
      case 'cmp': {
        const a = this.rd(d, size);
        const b = this.rd(s, size);
        this.setFlags('cmp', a, b, size);
        return null;
      }
      case 'test': {
        const same = s.k === 'reg' && d.k === 'reg' && s.reg.name === d.reg.name;
        const a = this.rd(d, size);
        this.setFlags('test', a, same ? a : this.rd(s, size), size);
        return null;
      }
      case 'bt': {
        this.setFlags('bt', this.rd(d, size), this.rd(s, size), size);
        return null;
      }
      case 'xchg': {
        if (d.k === 'reg' && s.k === 'reg' && d.reg.name === s.reg.name) return null;
        const a = this.rd(d, size);
        const b = this.rd(s, size);
        this.wr(d, b);
        this.wr(s, a);
        return null;
      }
      case 'push': {
        const ps = this.psize;
        const v = this.rd(d, ps);
        this.wr({ k: 'mem', base: { fam: 'rsp', size: ps, name: 'rsp' }, scale: 1, disp: -ps, size: ps }, v);
        return null;
      }
      case 'pop': {
        const v = this.varE(this.stackVar(this.curSp, this.psize));
        this.wr(d, v);
        return null;
      }
      case 'bswap':
      case 'popcnt':
      case 'lzcnt':
      case 'tzcnt':
      case 'bsf':
      case 'bsr': {
        const a = s ? this.rd(s, size) : this.rd(d, size);
        this.wr(d, { t: 'intr', name: mn.toUpperCase(), args: [a], size });
        this.flags = null;
        return null;
      }
      case 'syscall': {
        const nr = this.readReg({ fam: 'rax', size: 8, name: 'rax' });
        const regs = ['rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9'].filter((f) => this.regs.has(f));
        const args = regs.map((f) => this.readReg({ fam: f, size: 8, name: f }));
        this.flush('mem', undefined, true);
        this.writeReg({ fam: 'rax', size: 8, name: 'rax' }, { t: 'intr', name: 'syscall', args: [nr, ...args], size: 8 }, { side: true });
        return null;
      }
      // ---- SSE scalar floating point
      case 'movss':
      case 'movsd':
      case 'movaps':
      case 'movapd':
      case 'movups':
      case 'movupd':
      case 'movdqa':
      case 'movdqu':
      case 'movd':
      case 'movq': {
        if (!xmm(d) && !xmm(s)) break;
        const fl = mn === 'movss' || mn === 'movsd';
        const sz = mn === 'movss' || mn === 'movd' ? 4 : 8;
        if (!fl && s.k === 'mem' && s.abs !== undefined && !s.index && (s.size === 16 || (mn !== 'movd' && mn !== 'movq'))) {
          const sec = sectionAt(this.img, s.abs);
          if (sec && !sec.write && !sec.exec) {
            const off = sec.offset + (s.abs - sec.addr);
            if (off + 16 <= this.img.bytes.length) {
              const dv = new DataView(this.img.bytes.buffer, this.img.bytes.byteOffset + off, 16);
              this.wr(d, { t: 'intr', name: 'VEC16', args: [0, 4, 8, 12].map((k) => num(dv.getInt32(k, true), 4)), size: 16 });
              return null;
            }
          }
        }
        if (s.k === 'reg' && d.k === 'mem' && !fl && mn !== 'movd' && mn !== 'movq') {
          const p = this.regs.get(s.reg.fam);
          if (p && p.e.t === 'intr' && p.e.name === 'VEC16') {
            const v = this.readReg(s.reg);
            if (v.t === 'intr')
              v.args.forEach((x, k) => this.wr({ ...d, disp: d.disp + 4 * k, abs: d.abs !== undefined ? d.abs + 4 * k : undefined, size: 4 }, x));
            return null;
          }
        }
        const v = this.rd(s, sz, fl);
        this.wr(d, fl && v.t !== 'var' ? ({ ...v, float: true } as E) : v, fl);
        return null;
      }
      case 'addss':
      case 'addsd':
      case 'subss':
      case 'subsd':
      case 'mulss':
      case 'mulsd':
      case 'divss':
      case 'divsd': {
        const op: BinOp = mn.startsWith('add') ? '+' : mn.startsWith('sub') ? '-' : mn.startsWith('mul') ? '*' : '/';
        const a = this.rd(d, fsz, true);
        const b = this.rd(s, fsz, true);
        this.wr(d, { t: 'bin', op, a, b, size: fsz, float: true }, true);
        return null;
      }
      case 'sqrtss':
      case 'sqrtsd':
      case 'minsd':
      case 'maxsd':
      case 'minss':
      case 'maxss': {
        const args = mn.startsWith('sqrt') ? [this.rd(s, fsz, true)] : [this.rd(d, fsz, true), this.rd(s, fsz, true)];
        this.wr(d, { t: 'intr', name: mn.slice(0, -2).toUpperCase(), args, size: fsz }, true);
        return null;
      }
      case 'cvtsi2sd':
      case 'cvtsi2ss': {
        const v = this.rd(s);
        this.wr(d, { t: 'cast', size: mn.endsWith('sd') ? 8 : 4, signed: true, float: true, a: v }, true);
        return null;
      }
      case 'cvttsd2si':
      case 'cvttss2si':
      case 'cvtsd2si':
      case 'cvtss2si': {
        const v = this.rd(s, mn.includes('sd') ? 8 : 4, true);
        this.wr(d, { t: 'cast', size, signed: true, a: v });
        return null;
      }
      case 'cvtss2sd':
      case 'cvtsd2ss': {
        const v = this.rd(s, mn === 'cvtss2sd' ? 4 : 8, true);
        this.wr(d, { t: 'cast', size: mn === 'cvtss2sd' ? 8 : 4, signed: true, float: true, a: v }, true);
        return null;
      }
      case 'pxor':
      case 'xorps':
      case 'xorpd': {
        if (s.k === 'reg' && d.k === 'reg' && s.reg.name === d.reg.name) {
          if (mn === 'pxor') this.wr(d, { t: 'intr', name: 'VEC16', args: [0, 0, 0, 0].map(() => num(0, 4)), size: 16 });
          else this.wr(d, { t: 'num', v: 0n, size: 8, float: true }, true);
          return null;
        }
        break;
      }
      case 'ucomisd':
      case 'comisd':
      case 'ucomiss':
      case 'comiss': {
        const z = mn.endsWith('sd') ? 8 : 4;
        this.setFlags('fcmp', this.rd(d, z, true), this.rd(s, z, true), z);
        return null;
      }
    }

    // string instructions with REP
    if (i.rep && /^(stos|movs)[bwdq]$/.test(mn)) {
      const unit = { b: 1, w: 2, d: 4, q: 8 }[mn[4] as 'b'] ?? 1;
      const dst = this.readReg({ fam: 'rdi', size: 8, name: 'rdi' });
      const cnt = this.readReg({ fam: 'rcx', size: 8, name: 'rcx' });
      const len = unit === 1 ? cnt : bin('*', cnt, num(unit, 8), 8);
      const args = mn.startsWith('stos') ? [dst, this.readReg({ fam: 'rax', size: unit, name: 'rax' }), len] : [dst, this.readReg({ fam: 'rsi', size: 8, name: 'rsi' }), len];
      this.flush('mem', undefined, true);
      this.emit({ t: 'expr', e: { t: 'intr', name: mn.startsWith('stos') ? 'memset' : 'memcpy', args, size: 8 }, addrs: [...this.col] });
      return null;
    }

    // conditional set / move
    if (i.cc && mn.startsWith('set')) {
      this.wr(d, this.cond(i.cc));
      return null;
    }
    if (i.cc && mn.startsWith('cmov')) {
      const c = this.cond(i.cc);
      const a = this.rd(s, size);
      const old = this.rd(d, size);
      this.wr(d, { t: 'tern', c, a, b: old, size });
      return null;
    }

    // anything else: keep the instruction as inline assembly
    this.flush('mem', undefined, true);
    this.emit({ t: 'asm', text: i.text, addrs: [i.addr] });
    if (d?.k === 'reg') this.writeReg(d.reg, { t: 'raw', text: d.reg.name, size: d.reg.size });
    this.flags = null;
    return null;
  }

  // ---------------------------------------------------------------- blocks

  liftBlock(b: Block, preds: Map<number, number[]>): LiftedBlock {
    this.b = b;
    this.regs = new Map();
    this.out = [];
    this.flags = null;
    if (this.pass === 1) {
      this.gen.set(b.start, new Set());
      this.kill.set(b.start, new Set());
    }
    const ps = preds.get(b.start) ?? [];
    if (ps.length === 1) this.flags = this.flagOut.get(ps[0]) ?? null;
    let term: Term = { k: b.term === 'jmp' ? 'jmp' : 'fall' };
    let raxKind: 'none' | 'val' | 'call' = 'none';
    let raxSize = 0;
    let xmmKind: 'none' | 'val' | 'call' = 'none';
    let xmmSize = 0;
    b.ins.forEach((i, k) => {
      this.insIdx = k;
      this.curIns = i;
      this.curSp = this.sp.get(i.addr) ?? 0;
      this.col = [i.addr];
      if (this.skip.has(i.addr)) return;
      const beforeRax = this.regs.get('rax');
      const beforeX = this.regs.get('xmm0');
      // switch: the index value
      if (b.sw && i.addr === b.sw.idxAddr) {
        const e = this.readReg({ fam: b.sw.idxFam, size: 4, name: b.sw.idxFam });
        term = { k: 'switch', e, addrs: [...this.col] };
      }
      if (b.sw && i.addr >= b.sw.idxAddr) return;
      if (i.flow === 'jcc') {
        term = { k: 'cond', c: this.cond(i.cc!), addrs: [...this.col] };
        return;
      }
      if (i.flow === 'jmp') {
        if (b.term === 'tail' && i.target !== undefined) {
          const name = this.prog.nameOf(i.target);
          const sig = this.callSig(i.target, name);
          const r = this.doCall(this.gaddr(i.target), sig, true, i.target);
          term = { k: 'tail', e: r.e, void: r.void, addrs: [...this.col] };
        }
        return;
      }
      if (i.flow === 'ijmp') {
        if (b.term === 'switch') return;
        const o = i.ops[0];
        if (o.k === 'mem' && o.abs !== undefined && this.img.imports.has(o.abs)) {
          const name = this.img.imports.get(o.abs)!;
          const r = this.doCall({ t: 'fn', name, addr: o.abs }, libSig(name), true);
          term = { k: 'tail', e: r.e, void: r.void, addrs: [...this.col] };
        } else term = { k: 'ijmp', e: this.rd(o, 8), addrs: [...this.col] };
        return;
      }
      if (i.flow === 'ret') {
        term = { k: 'ret', addrs: [...this.col] };
        const p = this.regs.get('rax');
        if (this.pass === 1 && p) this.retPending.set(b.start, p.id);
        const px = this.regs.get('xmm0');
        if (this.pass === 1 && px) this.retPendingX.set(b.start, px.id);
        if (this.pass === 2 && this.returns) {
          const e = this.readReg({ fam: this.retFloat ? 'xmm0' : 'rax', size: this.returns, name: this.retFloat ? 'xmm0' : 'rax' }, this.returns);
          term.e = this.retFloat && e.t === 'intr' && e.name === 'VEC16' ? { t: 'num', v: 0n, size: 8, float: true } : e;
        }
        term.addrs = [...this.col];
        return;
      }
      if (i.flow === 'call' || i.flow === 'icall') {
        let fn: E;
        let sig: FuncSig | undefined;
        let callTarget: number | undefined;
        const o = i.ops[0];
        // 32-bit PIC: `call __x86.get_pc_thunk.REG` just loads the next IP into REG. Model it as a
        // constant and drop the call, so the GOT-base setup does not appear as a stray call.
        if (i.flow === 'call' && i.target !== undefined) {
          const tn = this.prog.nameOf(i.target) ?? this.prog.funcs.get(i.target)?.thunkOf ?? '';
          const pc = /get_pc_thunk[._]([a-d]x|si|di|bp)/.exec(tn);
          if (pc) {
            this.writeReg({ fam: regRef(pc[1]).fam, size: this.psize, name: pc[1] }, num(i.addr + i.len, this.psize, true));
            return;
          }
        }
        if (i.flow === 'call' && i.target !== undefined) {
          const name = this.prog.nameOf(i.target);
          sig = this.callSig(i.target, name);
          fn = this.gaddr(i.target);
          callTarget = i.target;
        } else if (o?.k === 'mem' && o.abs !== undefined && this.img.imports.has(o.abs)) {
          const name = this.img.imports.get(o.abs)!;
          sig = libSig(name);
          fn = { t: 'fn', name, addr: o.abs };
        } else fn = this.rd(o, 8);
        this.doCall(fn, sig, false, callTarget);
        raxKind = this.regs.get('rax')?.id.startsWith('clob') ? 'none' : 'call';
        raxSize = sig?.ret ?? 8;
        xmmKind = sig?.retFloat ? 'call' : this.regs.get('xmm0')?.id.startsWith('clob') ? 'none' : xmmKind;
        xmmSize = sig?.retFloat ? sig.ret : xmmSize;
        return;
      }
      if (i.flow === 'halt') {
        if (i.mn !== 'hlt') this.emit({ t: 'expr', e: { t: 'intr', name: i.mn === 'ud2' ? '__builtin_trap' : 'halt_baddata', args: [], size: 0 }, addrs: [i.addr] });
        else this.emit({ t: 'expr', e: { t: 'intr', name: 'halt', args: [], size: 0 }, addrs: [i.addr] });
        return;
      }
      if (i.flow === 'int') {
        this.emit({ t: 'asm', text: i.text, addrs: [i.addr] });
        return;
      }
      this.liftIns(i);
      const after = this.regs.get('rax');
      if (after !== beforeRax && after && !after.id.startsWith('clob')) {
        raxKind = 'val';
        raxSize = after.size;
      }
      const afterX = this.regs.get('xmm0');
      if (afterX !== beforeX && afterX && !afterX.id.startsWith('clob')) {
        xmmKind = 'val';
        xmmSize = afterX.size;
      }
    });
    if (b.term === 'halt' && term.k === 'fall') term = { k: 'halt', addrs: [] };
    // block end: values live into successors become variables
    if (this.pass === 2) {
      const lo = this.liveOut.get(b.start)!;
      const list = [...this.regs.entries()].sort((a, c) => a[1].seq - c[1].seq);
      for (const [fam, p] of list) {
        if (p.mat) continue;
        if (lo.has(fam) && (this.uses.get(p.id) ?? 0) >= 0 && this.lastDef.get(`${b.start}:${fam}`) === p.id) this.materialize(fam, p);
        else if (p.side && (this.uses.get(p.id) ?? 0) === 0) {
          this.out.push({ t: 'expr', e: p.e, addrs: p.addrs });
          p.mat = true;
        }
      }
    } else {
      this.raxEnd.set(b.start, { kind: raxKind, size: raxSize });
      this.xmmEnd.set(b.start, { kind: xmmKind, size: xmmSize });
    }
    this.flagOut.set(b.start, this.flags);
    return { start: b.start, stmts: this.out, term };
  }

  rpo(): number[] {
    const out: number[] = [];
    const seen = new Set<number>();
    const visit = (a: number) => {
      if (seen.has(a)) return;
      seen.add(a);
      for (const s of this.f.blocks.get(a)?.succs ?? []) visit(s);
      out.push(a);
    };
    visit(this.f.addr);
    for (const a of this.f.order) visit(a);
    return out.reverse();
  }

  predMap(): Map<number, number[]> {
    const m = new Map<number, number[]>();
    for (const b of this.f.blocks.values())
      for (const s of b.succs) {
        if (!m.has(s)) m.set(s, []);
        m.get(s)!.push(b.start);
      }
    return m;
  }

  pass1() {
    this.pass = 1;
    const preds = this.predMap();
    for (const a of this.rpo()) this.liftBlock(this.f.blocks.get(a)!, preds);
    // return value: what is must-defined in RAX / XMM0 at each return, and what callers read
    const order = this.rpo();
    const mustDef = (ends: Map<number, { kind: string; size: number }>) => {
      const outK = new Map<number, { kind: string; size: number }>();
      for (let it = 0; it < 4; it++)
        for (const a of order) {
          const ps = preds.get(a) ?? [];
          let inK = { kind: a === this.f.addr ? 'none' : 'val', size: 0 };
          if (a !== this.f.addr) {
            if (!ps.length) inK = { kind: 'none', size: 0 };
            for (const p of ps) {
              const o = outK.get(p) ?? { kind: 'val', size: 0 };
              if (o.kind === 'none') inK = { kind: 'none', size: 0 };
              else if (o.kind === 'call' && inK.kind !== 'none') inK = o;
              else if (inK.kind === 'val') inK = { kind: 'val', size: Math.max(inK.size, o.size) };
            }
          }
          const own = ends.get(a) ?? { kind: 'none', size: 0 };
          outK.set(a, own.kind !== 'none' ? own : inK);
        }
      let ret = 0;
      let all = true;
      let anyVal = false;
      let anyCall = false;
      for (const b of this.f.blocks.values()) {
        if (b.term !== 'ret') continue;
        const k = outK.get(b.start)!;
        if (k.kind === 'val') {
          anyVal = true;
          ret = Math.max(ret, k.size || 4);
        } else if (k.kind === 'call') {
          anyCall = true;
          ret = Math.max(ret, k.size || 8);
        } else all = false;
      }
      return { ret, anyVal, anyCall, all };
    };
    const R = mustDef(this.raxEnd);
    const X = mustDef(this.xmmEnd);
    const isMain = this.f.name === 'main' || this.f.name === 'wmain' || this.f.name === 'WinMain';
    const callers = this.L.callerCount(this.f.addr);
    this.retFloat = false;
    if (isMain) this.returns = 4;
    else if (callers > 0) {
      if (X.all && (X.anyVal || X.anyCall) && this.L.returnUsed(this.f.addr, 'xmm0')) {
        this.returns = X.ret >= 16 ? 8 : X.ret || 8;
        this.retFloat = true;
      } else {
        let all = false;
        // check every call site (returnUsed stops at the first use, so scan them all for the width)
        for (let k = 0; k < 1; k++) all = (R.anyVal || R.anyCall) && this.L.returnUsed(this.f.addr, 'rax');
        const rs = this.L.retReadSize.get(this.f.addr) ?? 0;
        this.returns = all ? (rs && rs < R.ret ? rs : R.ret) : 0;
      }
    } else if (X.all && X.anyVal && !R.all) {
      this.returns = X.ret >= 16 ? 8 : X.ret || 8;
      this.retFloat = true;
    } else this.returns = R.anyVal ? R.ret : 0;
    if (this.returns) {
      for (const [, id] of this.retFloat ? this.retPendingX : this.retPending) this.uses.set(id, (this.uses.get(id) ?? 0) + 1);
    }
    // liveness
    const live = new Map<number, Set<string>>();
    const lin = new Map<number, Set<string>>();
    for (const a of order) {
      live.set(a, new Set());
      const g = new Set(this.gen.get(a));
      const b = this.f.blocks.get(a)!;
      const rr = this.retFloat ? 'xmm0' : 'rax';
      if (b.term === 'ret' && this.returns && !this.kill.get(a)!.has(rr)) g.add(rr);
      lin.set(a, g);
    }
    for (let changed = true, guard = 0; changed && guard < 200; guard++) {
      changed = false;
      for (const a of [...order].reverse()) {
        const b = this.f.blocks.get(a)!;
        const lo = live.get(a)!;
        for (const s of b.succs) for (const r of lin.get(s) ?? []) if (!lo.has(r)) {
          lo.add(r);
          changed = true;
        }
        const li = lin.get(a)!;
        for (const r of lo) if (!this.kill.get(a)!.has(r) && !li.has(r)) {
          li.add(r);
          changed = true;
        }
      }
    }
    this.liveOut = live;
    this._entryLive = lin.get(this.f.addr) ?? new Set();
    this.buildWebs(order, preds);
    // parameters = argument registers live at entry
    const regs = this.L.argRegs();
    let n = 0;
    regs.forEach((r, k) => {
      if (this._entryLive!.has(r)) n = k + 1;
    });
    this.nparams = n;
    this.params = regs.slice(0, n).map((fam, k) => ({ name: `param_${k + 1}`, kind: 'param', size: this.readSize.get(fam) ?? this.psize, fam, index: k }));
    const xp = XMM.slice(0, this.conv() === 'win64' ? 4 : 8).filter((x) => this._entryLive!.has(x));
    xp.forEach((fam, k) => this.params.push({ name: `param_${n + k + 1}`, kind: 'param', size: 8, fam, float: true, index: n + k }));

    // cdecl / stdcall (32-bit): arguments live on the stack just above the saved return address
    // (entry-relative offsets +psize, +2·psize, …). Promote those slots to named parameters.
    if (this.conv() === 'cdecl') {
      const ps = this.psize;
      for (let k = 1; k <= 64; k++) {
        const v = this.vars.get(`s:${k * ps}`);
        if (!v) break; // stop at the first argument slot that is never read
        v.kind = 'param';
        v.name = `param_${k}`;
        v.index = k - 1;
        this.params.push(v);
      }
      this.nparams = this.params.length;
    }
  }

  webParent = new Map<string, string>();
  readWeb = new Map<string, string>();
  find(x: string): string {
    let r = x;
    while (this.webParent.has(r) && this.webParent.get(r) !== r) r = this.webParent.get(r)!;
    this.webParent.set(x, r);
    return r;
  }
  union(a: string, b: string) {
    const ra = this.find(a);
    const rb = this.find(b);
    if (ra === rb) return;
    // keep the function-entry value as the representative (it names the parameter)
    if (rb.startsWith('entry:')) this.webParent.set(ra, rb);
    else this.webParent.set(rb, ra);
  }

  /** reaching definitions per register family -> webs of definitions that share a variable */
  buildWebs(order: number[], preds: Map<number, number[]>) {
    const fams = new Set<string>();
    for (const g of this.gen.values()) for (const f of g) fams.add(f);
    const rr = this.retFloat ? 'xmm0' : 'rax';
    for (const b of this.f.blocks.values()) if (b.term === 'ret' && this.returns && !this.kill.get(b.start)!.has(rr)) {
      this.gen.get(b.start)!.add(rr);
      fams.add(rr);
    }
    const inS = new Map<string, Set<string>>();
    const key = (b: number, f: string) => `${b}:${f}`;
    const out = (b: number, f: string) => {
      const d = this.lastDef.get(key(b, f));
      return d ? new Set([d]) : inS.get(key(b, f)) ?? new Set<string>();
    };
    for (const f of fams) inS.set(key(this.f.addr, f), new Set([`entry:${f}`]));
    for (let changed = true, g = 0; changed && g < 100; g++) {
      changed = false;
      for (const b of order) {
        if (b === this.f.addr) continue;
        for (const f of fams) {
          const cur = inS.get(key(b, f)) ?? new Set<string>();
          const n0 = cur.size;
          for (const p of preds.get(b) ?? []) for (const d of out(p, f)) cur.add(d);
          if (cur.size !== n0) changed = true;
          inS.set(key(b, f), cur);
        }
      }
    }
    for (const b of order)
      for (const f of this.gen.get(b) ?? []) {
        const R = [...(inS.get(key(b, f)) ?? [])];
        if (!R.length) R.push(`entry:${f}`);
        for (const d of R) if (!this.webParent.has(d)) this.webParent.set(d, d);
        for (const d of R.slice(1)) this.union(R[0], d);
        this.readWeb.set(key(b, f), R[0]);
      }
  }

  /** the variable shared by all definitions in a web */
  webVar(id: string, fam: string, size: number): Var {
    const root = this.webParent.has(id) ? this.find(id) : id;
    const k = `w:${root}`;
    let v = this.vars.get(k);
    if (!v) {
      if (root.startsWith('entry:')) {
        const pi = this.argIndex(fam);
        const xp = this.params.find((p) => p.fam === fam);
        if (pi >= 0 && pi < this.nparams) v = this.params[pi];
        else if (xp) v = xp;
        else v = { name: `in_${fam}`, kind: 'in', size, fam, float: fam.startsWith('xmm') };
      } else if (root.startsWith('clob:')) v = { name: `extraout_${fam}`, kind: 'in', size, fam };
      else {
        v = this.freshVar(fam, size);
        v.fresh = false;
      }
      this.vars.set(k, v);
    }
    if (size > v.size && v.kind !== 'param' && !fam.startsWith('xmm')) v.size = size;
    return v;
  }

  signature(): FuncSig {
    this.pass1();
    return { params: this.params.map((p) => ({ fam: p.fam!, size: p.size, float: p.float })), ret: this.returns, retFloat: this.retFloat };
  }

  run(): LiftedFunc {
    this.pass1();
    this.L.sigCache.set(this.f.addr, { params: this.params.map((p) => ({ fam: p.fam!, size: p.size, float: p.float })), ret: this.returns, retFloat: this.retFloat });
    // second pass with fresh variable table but same parameters
    const keep = [...this.vars.entries()].filter(([k]) => k.startsWith('s:') || k.startsWith('g:'));
    this.vars = new Map(keep);
    for (const p of this.params) this.vars.set(`r:${p.fam}:${p.size}`, p);
    this.pass = 2;
    this.regVarCount = 0;
    const preds = this.predMap();
    const blocks = new Map<number, LiftedBlock>();
    for (const a of this.rpo()) blocks.set(a, this.liftBlock(this.f.blocks.get(a)!, preds));
    return {
      func: this.f,
      sig: { params: this.params.map((p) => ({ fam: p.fam!, size: p.size })), ret: this.returns, retFloat: this.retFloat },
      blocks,
      vars: [...this.vars.values()],
      params: this.params,
      frameAddrs: this.frameAddrs,
      warnings: this.warnings,
      frame: this.fp !== undefined,
    };
  }
}

export { GP_FAMILIES };
