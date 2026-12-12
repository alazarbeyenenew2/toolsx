/**
 * In-place binary patching: assemble replacement code at an instruction, fit it into whole
 * original instructions (padding the slack with NOPs), keep an undo stack, re-analyse the
 * affected function and export a still-valid executable.
 *
 * Patches only overwrite existing code bytes at their original file offsets, so every header,
 * section and relocation stays correct and the exported file remains runnable.
 */
import type { Func, Ins, Program } from './analyze';
import { fileOffset, isExec, sectionAt } from './binfmt';
import { Assembler, AsmError, nopFill, parseNumber } from './asm';
import type { Resolver } from './asm';

export interface Patch {
  id: number;
  addr: number;
  offset: number; // file offset
  old: Uint8Array; // bytes before the patch (for undo)
  bytes: Uint8Array; // bytes written (assembled code + NOP padding)
  codeLen: number; // assembled length (before padding)
  source: string; // what the user typed
  parts: string[]; // re-decoded replacement instructions
  covered: string[]; // original instructions that were overwritten
}

export interface Preview {
  ok: boolean;
  error?: string;
  code: Uint8Array;
  parts: { addr: number; len: number; text: string }[];
  covered: { addr: number; len: number; text: string }[];
  pad: number;
  warnings: string[];
}

/** all instructions of a function, in address order */
function funcInstrs(f: Func): Ins[] {
  const out: Ins[] = [];
  for (const b of [...f.blocks.values()].sort((a, c) => a.start - c.start)) out.push(...b.ins);
  out.sort((a, c) => a.addr - c.addr);
  return out;
}

export class Patcher {
  patches: Patch[] = [];
  private nextId = 1;
  /** a pristine copy so a fully-undone file exports byte-identical to the original */
  readonly original: Uint8Array;
  prog: Program;
  asm: Assembler;

  constructor(prog: Program, asm: Assembler) {
    this.prog = prog;
    this.asm = asm;
    this.original = prog.img.bytes.slice();
  }

  get dirty() {
    return this.patches.length > 0;
  }

  /** the function containing a virtual address */
  funcAt(addr: number): Func | undefined {
    for (const f of this.prog.funcs.values()) {
      const lo = f.addr;
      const hi = f.addr + Math.max(f.size, 1);
      if (addr >= lo && addr < hi && [...f.blocks.values()].some((b) => addr >= b.start && addr < b.end)) return f;
    }
    return undefined;
  }

  /** names usable in operands: functions, imports, labels (LAB_/FUN_/DAT_), data symbols, numbers */
  resolve: Resolver = (name) => {
    const m = /^(?:LAB|FUN|DAT|SUB|loc)_?([0-9a-f]+)$/i.exec(name);
    if (m) return parseInt(m[1], 16);
    for (const f of this.prog.funcs.values()) if (f.name === name || f.thunkOf === name) return f.addr;
    for (const [a, n] of this.prog.names) if (n === name) return a;
    for (const s of this.prog.img.symbols.values()) if (s.name === name) return s.addr;
    const n = parseNumber(name);
    return n === null ? undefined : Number(n);
  };

  /** labels/targets inside a function, so we can warn when a patch would bury a jump target in padding */
  private branchTargets(f: Func): Set<number> {
    const t = new Set<number>();
    for (const b of f.blocks.values()) {
      for (const i of b.ins) if ((i.flow === 'jmp' || i.flow === 'jcc') && i.target !== undefined) t.add(i.target);
      if (b.sw) for (const c of b.sw.cases) t.add(c.target);
      t.add(b.start);
    }
    return t;
  }

  /** Try to assemble `source` at `addr` and fit it over whole original instructions. */
  preview(addr: number, source: string): Preview {
    const empty: Preview = { ok: false, code: new Uint8Array(), parts: [], covered: [], pad: 0, warnings: [] };
    const f = this.funcAt(addr);
    if (!f) return { ...empty, error: 'This address is not inside a known function.' };
    const sec = sectionAt(this.prog.img, addr);
    if (!sec || !sec.exec) return { ...empty, error: 'Can only patch bytes in an executable section.' };

    let code: Uint8Array;
    let parts: Preview['parts'];
    try {
      const a = this.asm.assemble(source, addr, this.resolve);
      code = a.bytes;
      parts = a.parts;
    } catch (e) {
      return { ...empty, error: e instanceof AsmError ? e.message : `${(e as Error).message ?? e}` };
    }
    if (!code.length) return { ...empty, error: 'Nothing to assemble.' };

    // cover whole original instructions until we have room for the new code
    const instrs = funcInstrs(f);
    const startIdx = instrs.findIndex((i) => i.addr === addr);
    if (startIdx < 0) return { ...empty, error: 'Patches must start exactly on an instruction boundary.' };
    const covered: Preview['covered'] = [];
    let avail = 0;
    let idx = startIdx;
    while (avail < code.length && idx < instrs.length) {
      const ins = instrs[idx];
      covered.push({ addr: ins.addr, len: ins.len, text: ins.text });
      avail += ins.len;
      idx++;
    }
    if (avail < code.length) {
      const extra = code.length - avail;
      return {
        ...empty,
        code,
        parts,
        covered,
        error: `Replacement is ${code.length} bytes but only ${avail} bytes are free before the end of ${f.name}. In-place patching cannot grow a function — shorten the code by ${extra} byte(s), or use a shorter encoding.`,
      };
    }

    const pad = avail - code.length;
    const warnings: string[] = [];
    const targets = this.branchTargets(f);
    // a jump target buried inside the replacement (not at its start) would now land in NOP padding
    for (const c of covered.slice(1)) if (targets.has(c.addr)) warnings.push(`A jump targets ${hex(c.addr)}, which this patch overwrites; branches there will now land in padding.`);
    if (pad > 0) warnings.push(`${covered.length} instruction(s) replaced; ${pad} leftover byte(s) filled with NOP.`);
    const last = parts[parts.length - 1];
    void last;
    return { ok: true, code, parts, covered, pad, warnings };
  }

  /** Apply a previewed patch; returns the ids of functions that were re-analysed. */
  apply(addr: number, source: string): { patch: Patch; rebuilt: number } {
    const pv = this.preview(addr, source);
    if (!pv.ok) throw new AsmError(pv.error ?? 'Invalid patch');
    const img = this.prog.img;
    const offset = fileOffset(img, addr);
    if (offset < 0) throw new AsmError('Address is not backed by file bytes.');
    const total = pv.code.length + pv.pad;
    const old = img.bytes.slice(offset, offset + total);
    const buf = new Uint8Array(total);
    buf.set(pv.code, 0);
    buf.set(nopFill(pv.pad), pv.code.length);
    img.bytes.set(buf, offset);

    const f = this.funcAt(addr)!;
    const patch: Patch = { id: this.nextId++, addr, offset, old, bytes: buf, codeLen: pv.code.length, source, parts: pv.parts.map((p) => p.text), covered: pv.covered.map((c) => c.text) };
    this.patches.push(patch);
    const rebuilt = this.prog.rebuild(f.addr, addr, addr + total);
    return { patch, rebuilt: rebuilt.addr };
  }

  /** Undo one patch (restores the original bytes) and rebuild its function. */
  undo(id: number): number | null {
    const idx = this.patches.findIndex((p) => p.id === id);
    if (idx < 0) return null;
    const p = this.patches[idx];
    this.prog.img.bytes.set(p.old, p.offset);
    this.patches.splice(idx, 1);
    const f = this.funcAt(p.addr);
    const start = f ? f.addr : p.addr;
    this.prog.rebuild(start, p.addr, p.addr + p.bytes.length);
    return start;
  }

  undoAll(): number[] {
    const starts = new Set<number>();
    while (this.patches.length) {
      const s = this.undo(this.patches[this.patches.length - 1].id);
      if (s !== null) starts.add(s);
    }
    return [...starts];
  }

  /** The patched file bytes, ready to download. */
  export(): Uint8Array {
    return this.prog.img.bytes.slice();
  }
}

const hex = (n: number) => '0x' + n.toString(16);

export { isExec };
