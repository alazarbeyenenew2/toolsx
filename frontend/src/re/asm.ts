/**
 * x86-64 assembler for Intel syntax, built on the iced-x86 encoder.
 * Parses one or more instructions ("mov eax, 1; ret"), finds every opcode form (Code) whose
 * operands fit, encodes each with iced and keeps the shortest. Results are verified by decoding.
 */
import type { Iced } from './analyze';

type Reg = { k: 'reg'; name: string; cls: RegClass; size: number };
type Imm = { k: 'imm'; v: bigint; sym?: string };
type Mem = { k: 'mem'; base?: string; index?: string; scale: number; disp: bigint; size: number; seg?: string; ripRel?: boolean; abs: boolean };
type Op = Reg | Imm | Mem;
type RegClass = 'gpr' | 'xmm' | 'ymm' | 'zmm' | 'mm' | 'seg' | 'st' | 'cr' | 'dr' | 'k' | 'rip';

export interface Assembled {
  bytes: Uint8Array;
  /** each encoded instruction, re-decoded for verification */
  parts: { addr: number; len: number; text: string }[];
}

export class AsmError extends Error {}

const SIZE_PTR: Record<string, number> = { byte: 1, word: 2, dword: 4, fword: 6, qword: 8, tbyte: 10, tword: 10, xmmword: 16, oword: 16, ymmword: 32, zmmword: 64 };

function regClass(n: string): { cls: RegClass; size: number } | null {
  const r = n.toLowerCase();
  if (/^(r[abcd]x|r[sd]i|r[sb]p|r(8|9|1[0-5]))$/.test(r)) return { cls: 'gpr', size: 8 };
  if (/^(e[abcd]x|e[sd]i|e[sb]p|r(8|9|1[0-5])d)$/.test(r)) return { cls: 'gpr', size: 4 };
  if (/^([abcd]x|[sd]i|[sb]p|r(8|9|1[0-5])w)$/.test(r)) return { cls: 'gpr', size: 2 };
  if (/^([abcd][lh]|[sd]il|[sb]pl|r(8|9|1[0-5])[bl])$/.test(r)) return { cls: 'gpr', size: 1 };
  if (/^xmm([12]?\d|3[01])$/.test(r)) return { cls: 'xmm', size: 16 };
  if (/^ymm([12]?\d|3[01])$/.test(r)) return { cls: 'ymm', size: 32 };
  if (/^zmm([12]?\d|3[01])$/.test(r)) return { cls: 'zmm', size: 64 };
  if (/^mm[0-7]$/.test(r)) return { cls: 'mm', size: 8 };
  if (/^[cdefgs]s$/.test(r)) return { cls: 'seg', size: 2 };
  if (/^st(\(?[0-7]\)?)?$/.test(r)) return { cls: 'st', size: 10 };
  if (/^cr\d+$/.test(r)) return { cls: 'cr', size: 8 };
  if (/^dr\d$/.test(r)) return { cls: 'dr', size: 8 };
  if (/^k[0-7]$/.test(r)) return { cls: 'k', size: 8 };
  if (r === 'rip') return { cls: 'rip', size: 8 };
  return null;
}

const icedRegName = (n: string) => {
  const r = n.toLowerCase().replace(/^st\(?(\d)\)?$/, 'st$1');
  if (r === 'st') return 'ST0';
  if (/^r(8|9|1[0-5])b$/.test(r)) return r.slice(0, -1).toUpperCase() + 'L';
  return r.toUpperCase();
};

export function parseNumber(s: string): bigint | null {
  const t = s.trim().toLowerCase().replace(/_/g, '');
  const neg = t.startsWith('-');
  const u = neg ? t.slice(1).trim() : t.startsWith('+') ? t.slice(1).trim() : t;
  let v: bigint;
  if (/^0x[0-9a-f]+$/.test(u)) v = BigInt(u);
  else if (/^[0-9][0-9a-f]*h$/.test(u)) v = BigInt('0x' + u.slice(0, -1));
  else if (/^0b[01]+$/.test(u)) v = BigInt(u);
  else if (/^[01]+b$/.test(u)) v = BigInt('0b' + u.slice(0, -1));
  else if (/^\d+$/.test(u)) v = BigInt(u);
  else if (/^'.'$/.test(u)) v = BigInt(u.charCodeAt(1));
  else return null;
  return neg ? -v : v;
}

function splitOps(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const c of s) {
    if (c === '[') depth++;
    if (c === ']') depth--;
    if (c === ',' && depth === 0) {
      out.push(cur.trim());
      cur = '';
    } else cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

export type Resolver = (name: string) => number | undefined;

function value(term: string, resolve: Resolver): bigint {
  const n = parseNumber(term);
  if (n !== null) return n;
  const a = resolve(term.trim());
  if (a === undefined) throw new AsmError(`Unknown symbol or number "${term.trim()}"`);
  return BigInt(a);
}

function parseOperand(raw: string, resolve: Resolver): Op {
  let s = raw.trim();
  let size = 0;
  const pm = /^(byte|word|dword|fword|qword|tbyte|tword|xmmword|oword|ymmword|zmmword)\s+(ptr\s+)?/i.exec(s);
  if (pm) {
    size = SIZE_PTR[pm[1].toLowerCase()];
    s = s.slice(pm[0].length).trim();
  }
  let seg: string | undefined;
  const sm = /^([cdefgs]s)\s*:\s*/i.exec(s);
  if (sm) {
    seg = sm[1].toLowerCase();
    s = s.slice(sm[0].length).trim();
    if (!s.startsWith('[')) s = `[${s}]`;
  }
  if (s.startsWith('[')) {
    if (!s.endsWith(']')) throw new AsmError(`Missing "]" in ${raw}`);
    const inner = s.slice(1, -1).replace(/\s+/g, '');
    const m: Mem = { k: 'mem', scale: 1, disp: 0n, size, seg, abs: false };
    const terms = inner.match(/[+-]?[^+-]+/g) ?? [];
    for (const t0 of terms) {
      const sign = t0.startsWith('-') ? -1n : 1n;
      const t = t0.replace(/^[+-]/, '');
      const mul = t.split('*');
      if (mul.length === 2) {
        const [a, b] = regClass(mul[0]) ? [mul[0], mul[1]] : [mul[1], mul[0]];
        const sc = Number(parseNumber(b));
        if (!regClass(a) || ![1, 2, 4, 8].includes(sc) || sign < 0n) throw new AsmError(`Bad scaled index "${t0}" (use reg*1, 2, 4 or 8)`);
        if (m.index) throw new AsmError('Only one index register is allowed');
        m.index = a.toLowerCase();
        m.scale = sc;
        continue;
      }
      const rc = regClass(t);
      if (rc && sign > 0n) {
        if (rc.cls === 'rip') m.ripRel = true;
        else if (!m.base) m.base = t.toLowerCase();
        else if (!m.index) m.index = t.toLowerCase();
        else throw new AsmError('Too many registers in memory operand');
        continue;
      }
      m.disp += sign * value(t, resolve);
    }
    if (!m.base && !m.index && !m.ripRel) m.abs = true;
    return m;
  }
  const rc = regClass(s);
  if (rc) return { k: 'reg', name: s.toLowerCase(), cls: rc.cls, size: rc.size };
  // immediate / branch target expression: sym, number, sym+number
  let v = 0n;
  const terms = s.replace(/\s+/g, '').match(/[+-]?[^+-]+/g);
  if (!terms) throw new AsmError(`Cannot parse operand "${raw}"`);
  let sym: string | undefined;
  for (const t0 of terms) {
    const sign = t0.startsWith('-') ? -1n : 1n;
    const t = t0.replace(/^[+-]/, '');
    if (parseNumber(t) === null) sym = t;
    v += sign * value(t, resolve);
  }
  return { k: 'imm', v, sym };
}

// ---------------------------------------------------------------- opcode index

interface Form {
  code: number;
  kinds: string[];
  memSize: number;
  mnemonic: string;
}

function memBytes(name: string): number {
  const m = /(\d+)$/.exec(name);
  if (/^(Unknown|Bound|Fword|SegPtr|Fxsave|Xsave|FpuEnv|FpuState|Tilecfg|Tile|Bcd)/.test(name)) return 0;
  if (/^Packed(\d+)_/.test(name)) return Number(/^Packed(\d+)/.exec(name)![1]) / 8;
  if (/^Broadcast/.test(name)) return 0;
  if (name === 'Float80') return 10;
  return m ? Number(m[1]) / 8 : 0;
}

const IMPLICIT = new Set(['es_rDI', 'seg_rSI', 'seg_rDI', 'seg_rBX_al']);
const FIXED_REG: Record<string, string> = { al: 'al', ax: 'ax', eax: 'eax', rax: 'rax', dx: 'dx' };

export class Assembler {
  private forms = new Map<string, Form[]>();
  private I: Iced;
  constructor(I: Iced) {
    this.I = I;
    const codes = Object.entries(I.Code).filter(([k]) => isNaN(+k)) as [string, number][];
    for (const [, code] of codes) {
      const ins = new I.Instruction();
      ins.code = code;
      const oc = ins.opCode;
      try {
        if (!oc.mode64 || !oc.isInstruction) continue;
        const enc = I.EncodingKind[oc.encoding] as unknown as string;
        if (enc === 'MVEX' || enc === 'D3NOW') continue;
        const kinds: string[] = [];
        for (let j = 0; j < oc.opCount; j++) kinds.push(I.OpCodeOperandKind[oc.opKind(j)] as unknown as string);
        if (kinds.some((k) => k.startsWith('br16') || k.includes('vsib') || k === 'mem_offs' || k.startsWith('k_') || k === 'kp1_reg' || k.startsWith('tmm'))) continue;
        const mn = (I.Mnemonic[oc.mnemonic] as unknown as string).toLowerCase();
        const f: Form = { code, kinds, memSize: memBytes(I.MemorySize[oc.memorySize] as unknown as string), mnemonic: mn };
        (this.forms.get(mn) ?? this.forms.set(mn, []).get(mn)!).push(f);
      } finally {
        oc.free();
        ins.free();
      }
    }
  }

  /** Assemble one or more instructions separated by ";" or newlines, starting at `addr`. */
  assemble(text: string, addr: number, resolve: Resolver = () => undefined): Assembled {
    const lines = text
      .split(/[;\n]/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (!lines.length) throw new AsmError('Nothing to assemble');
    const chunks: Uint8Array[] = [];
    const parts: Assembled['parts'] = [];
    let ip = addr;
    for (const line of lines) {
      const b = this.one(line, ip, resolve);
      chunks.push(b);
      parts.push({ addr: ip, len: b.length, text: this.disasm(b, ip) });
      ip += b.length;
    }
    const out = new Uint8Array(ip - addr);
    let o = 0;
    for (const c of chunks) {
      out.set(c, o);
      o += c.length;
    }
    return { bytes: out, parts };
  }

  disasm(bytes: Uint8Array, ip: number): string {
    const I = this.I;
    const d = new I.Decoder(64, bytes, I.DecoderOptions.None);
    d.ip = BigInt(ip);
    const f = new I.Formatter(I.FormatterSyntax.Intel);
    f.hexPrefix = '0x';
    f.hexSuffix = '';
    f.uppercaseHex = false;
    f.spaceAfterOperandSeparator = true;
    f.branchLeadingZeros = false;
    f.leadingZeros = false;
    f.smallHexNumbersInDecimal = true;
    const out: string[] = [];
    try {
      while (d.canDecode) {
        const i = d.decode();
        out.push(f.format(i));
        i.free();
      }
    } finally {
      d.free();
      f.free();
    }
    return out.join('; ');
  }

  private one(line: string, ip: number, resolve: Resolver): Uint8Array {
    let s = line.trim();
    // raw bytes: "db 90 90" or ".byte 0x90"
    const db = /^(db|\.byte)\s+(.+)$/i.exec(s);
    if (db) {
      const vals = db[2].split(/[\s,]+/).filter(Boolean).map((t) => parseNumber(/^[0-9a-f]{2}$/i.test(t) ? '0x' + t : t));
      if (vals.some((v) => v === null || v < -128n || v > 255n)) throw new AsmError('db expects byte values like 90 or 0x90');
      return Uint8Array.from(vals.map((v) => Number(BigInt.asUintN(8, v!))));
    }
    const prefixes = new Set<string>();
    for (;;) {
      const pm = /^(rep|repe|repz|repne|repnz|lock|notrack|bnd)\s+/i.exec(s);
      if (!pm) break;
      prefixes.add(pm[1].toLowerCase());
      s = s.slice(pm[0].length);
    }
    const sp = s.search(/\s/);
    let mn = (sp < 0 ? s : s.slice(0, sp)).toLowerCase();
    const rest = sp < 0 ? '' : s.slice(sp + 1);
    const ALIAS: Record<string, string> = { jz: 'je', jnz: 'jne', jc: 'jb', jnc: 'jae', jnae: 'jb', jnb: 'jae', jna: 'jbe', jnbe: 'ja', jnge: 'jl', jnl: 'jge', jng: 'jle', jnle: 'jg', jpe: 'jp', jpo: 'jnp', sal: 'shl', setz: 'sete', setnz: 'setne', cmovz: 'cmove', cmovnz: 'cmovne', retn: 'ret', movabs: 'mov', jmpq: 'jmp', callq: 'call', retq: 'ret' };
    mn = ALIAS[mn] ?? mn;
    const ops = splitOps(rest).map((o) => parseOperand(o, resolve));
    const forms = this.forms.get(mn);
    if (!forms) throw new AsmError(`Unknown instruction "${mn}"`);

    let best: Uint8Array | null = null;
    let lastErr = '';
    let sizeAmbiguous = false;
    for (const f of forms) {
      // string instructions (stosb, movsq, ...) are written without operands in Intel syntax
      const implicitOnly = ops.length === 0 && f.kinds.length > 0 && f.kinds.every((k) => IMPLICIT.has(k) || FIXED_REG[k]);
      if (f.kinds.length !== ops.length && !implicitOnly) continue;
      if (implicitOnly && !f.kinds.some((k) => IMPLICIT.has(k))) continue;
      const gprSize = ops.find((o): o is Reg => o.k === 'reg' && o.cls === 'gpr')?.size;
      let ok = true;
      for (let j = 0; j < ops.length && ok; j++) {
        const r = fits(ops[j], f.kinds[j], f, gprSize, ops);
        if (r === 'size') sizeAmbiguous = true;
        ok = r === true;
      }
      if (!ok) continue;
      try {
        const b = this.encode(f, ops, ip, prefixes);
        if (!best || b.length < best.length) best = b;
      } catch (e) {
        lastErr = (e as Error).message ?? String(e);
      }
    }
    if (!best) {
      if (sizeAmbiguous) throw new AsmError(`Operand size is ambiguous in "${line}": add BYTE/WORD/DWORD/QWORD PTR`);
      throw new AsmError(`No encoding of "${line}" fits these operands${lastErr ? ` (${lastErr})` : ''}`);
    }
    return best;
  }

  private encode(f: Form, ops: Op[], ip: number, prefixes: Set<string>): Uint8Array {
    const I = this.I;
    const ins = new I.Instruction();
    const enc = new I.Encoder(64);
    try {
      ins.code = f.code;
      f.kinds.forEach((k, j) => {
        if (!ops.length && FIXED_REG[k]) {
          ins.setOpKind(j, I.OpKind.Register);
          ins.setOpRegister(j, (I.Register as unknown as Record<string, number>)[FIXED_REG[k].toUpperCase()]);
          return;
        }
        if (IMPLICIT.has(k)) {
          const ok = k === 'es_rDI' ? 'MemoryESRDI' : k === 'seg_rSI' ? 'MemorySegRSI' : k === 'seg_rDI' ? 'MemorySegRDI' : 'MemorySegRSI';
          ins.setOpKind(j, (I.OpKind as unknown as Record<string, number>)[ok]);
          return;
        }
        const o = ops[j];
        if (o.k === 'reg') {
          ins.setOpKind(j, I.OpKind.Register);
          ins.setOpRegister(j, (I.Register as unknown as Record<string, number>)[icedRegName(o.name)]);
        } else if (o.k === 'mem') {
          ins.setOpKind(j, I.OpKind.Memory);
          const R = I.Register as unknown as Record<string, number>;
          if (o.ripRel || (o.abs && !o.seg)) {
            // [abs] in 64-bit code: RIP-relative; [rip+x] is relative to the next instruction
            ins.memoryBase = I.Register.RIP;
            ins.memoryDisplSize = 8;
            ins.memoryDisplacement = BigInt.asUintN(64, o.ripRel ? o.disp + BigInt(ip) + 0n : o.disp);
          } else {
            if (o.base) ins.memoryBase = R[icedRegName(o.base)];
            if (o.index) {
              ins.memoryIndex = R[icedRegName(o.index)];
              ins.memoryIndexScale = o.scale;
            }
            const d = o.disp;
            ins.memoryDisplSize = d === 0n && o.base ? 0 : d >= -128n && d <= 127n && o.base ? 1 : 4;
            ins.memoryDisplacement = BigInt.asUintN(64, d);
          }
          if (o.seg) ins.segmentPrefix = R[o.seg.toUpperCase()];
        } else {
          if (k.startsWith('br64') || k.startsWith('xbegin')) {
            ins.setOpKind(j, I.OpKind.NearBranch64);
            ins.nearBranch64 = BigInt.asUintN(64, o.v);
            return;
          }
          const kindName = k === 'imm8' ? 'Immediate8' : k === 'imm8sex16' ? 'Immediate8to16' : k === 'imm8sex32' ? 'Immediate8to32' : k === 'imm8sex64' ? 'Immediate8to64' : k === 'imm16' ? 'Immediate16' : k === 'imm32' ? 'Immediate32' : k === 'imm32sex64' ? 'Immediate32to64' : k === 'imm64' ? 'Immediate64' : k === 'imm8_const_1' ? 'Immediate8' : null;
          if (!kindName) throw new Error(`immediate kind ${k}`);
          if (k === 'imm8_const_1') {
            ins.setOpKind(j, I.OpKind.Immediate8);
            ins.setImmediateU64(j, 1n);
            return;
          }
          ins.setOpKind(j, (I.OpKind as unknown as Record<string, number>)[kindName]);
          const bits = k === 'imm8' ? 8 : k === 'imm16' ? 16 : k === 'imm32' ? 32 : 64;
          if (k.includes('sex') || k === 'imm64') ins.setImmediateI64(j, BigInt.asIntN(64, o.v));
          else ins.setImmediateU64(j, BigInt.asUintN(bits, o.v));
        }
      });
      if (prefixes.has('rep') || prefixes.has('repe') || prefixes.has('repz')) ins.hasRepPrefix = true;
      if (prefixes.has('repne') || prefixes.has('repnz')) ins.hasRepnePrefix = true;
      if (prefixes.has('lock')) ins.hasLockPrefix = true;
      let len = enc.encode(ins, BigInt(ip));
      let buf = enc.takeBuffer();
      // [rip+x]: the displacement is relative to the end of the instruction, now that we know its length
      if (ops.some((o) => o.k === 'mem' && o.ripRel)) {
        const m = ops.find((o): o is Mem => o.k === 'mem' && !!o.ripRel)!;
        ins.memoryDisplacement = BigInt.asUintN(64, m.disp + BigInt(ip + len));
        len = enc.encode(ins, BigInt(ip));
        buf = enc.takeBuffer();
      }
      return buf.slice(0, len);
    } finally {
      ins.free();
      enc.free();
    }
  }
}

/** does user operand `o` fit opcode operand kind `k`? 'size' = would fit if the memory size were given */
function fits(o: Op, k: string, f: Form, _gprSize: number | undefined, all: Op[]): boolean | 'size' {
  if (o.k === 'reg') {
    const fixed: Record<string, string> = { al: 'al', ax: 'ax', eax: 'eax', rax: 'rax', cl: 'cl', dx: 'dx', fs: 'fs', gs: 'gs', st0: 'st0' };
    if (fixed[k]) return o.name === fixed[k] || (k === 'st0' && /^st\(?0?\)?$/.test(o.name));
    if (o.cls === 'gpr') {
      const p = `r${o.size * 8}_`;
      return k.startsWith(p) && !k.endsWith('mem_mpx');
    }
    if (o.cls === 'xmm') return k.startsWith('xmm');
    if (o.cls === 'ymm') return k.startsWith('ymm');
    if (o.cls === 'zmm') return k.startsWith('zmm');
    if (o.cls === 'mm') return k.startsWith('mm_');
    if (o.cls === 'seg') return k === 'seg_reg';
    if (o.cls === 'st') return k === 'sti_opcode';
    if (o.cls === 'cr') return k === 'cr_reg';
    if (o.cls === 'dr') return k === 'dr_reg';
    return false;
  }
  if (o.k === 'mem') {
    if (!(k === 'mem' || k.endsWith('_rm') || k.endsWith('_or_mem') || k === 'r32_reg_mem' || k === 'r64_reg_mem' || k === 'sibmem' || k === 'mem_mib')) return false;
    if (k === 'mem' || k === 'sibmem' || k === 'mem_mib') return !o.size || !f.memSize || o.size === f.memSize;
    if (o.size) return !f.memSize || o.size === f.memSize;
    // no explicit size: take it from a general-purpose register operand, otherwise trust the form (SSE etc.)
    const otherReg = all.find((x): x is Reg => x.k === 'reg');
    if (otherReg?.cls === 'gpr' && !/^(movzx|movsx|movsxd|crc32|shl|shr|sar|rol|ror|rcl|rcr|bt|bts|btr|btc)$/.test(f.mnemonic)) return f.memSize === otherReg.size;
    if (!otherReg && f.memSize) return 'size';
    return true;
  }
  // immediate or branch target
  if (k.startsWith('br64') || k.startsWith('xbegin')) return true;
  const v = o.v;
  const dst = all[0];
  const dsz = dst && dst.k === 'reg' ? dst.size : dst && dst.k === 'mem' ? dst.size || f.memSize : 0;
  // treat e.g. 0xffffffff as -1 for a 32-bit destination
  const sv = dsz && dsz < 8 && v >= 0n && v < 1n << BigInt(dsz * 8) ? BigInt.asIntN(dsz * 8, v) : v;
  const inR = (x: bigint, lo: bigint, hi: bigint) => x >= lo && x <= hi;
  switch (k) {
    case 'imm8_const_1':
      return v === 1n;
    case 'imm8':
      return inR(v, -128n, 255n);
    case 'imm8sex16':
    case 'imm8sex32':
    case 'imm8sex64':
      return inR(sv, -128n, 127n) && (k !== 'imm8sex64' || inR(v, -128n, 127n));
    case 'imm16':
      return inR(v, -32768n, 65535n);
    case 'imm32':
      return inR(v, -(1n << 31n), (1n << 32n) - 1n);
    case 'imm32sex64':
      return inR(v, -(1n << 31n), (1n << 31n) - 1n);
    case 'imm64':
      return inR(v, -(1n << 63n), (1n << 64n) - 1n);
    default:
      return false;
  }
}

/** Recommended multi-byte NOPs (Intel SDM) for padding */
export function nopFill(n: number): Uint8Array {
  const seqs = [[], [0x90], [0x66, 0x90], [0x0f, 0x1f, 0x00], [0x0f, 0x1f, 0x40, 0x00], [0x0f, 0x1f, 0x44, 0x00, 0x00], [0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00], [0x0f, 0x1f, 0x80, 0, 0, 0, 0], [0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0], [0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0]];
  const out: number[] = [];
  while (n > 0) {
    const k = Math.min(9, n);
    out.push(...seqs[k]);
    n -= k;
  }
  return Uint8Array.from(out);
}
