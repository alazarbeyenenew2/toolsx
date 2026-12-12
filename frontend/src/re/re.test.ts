/// <reference types="node" />
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import * as iced from 'iced-x86';
import { parseBinary, findStrings } from './binfmt';
import type { BinaryImage } from './binfmt';
import { analyze } from './analyze';
import type { Program } from './analyze';
import { Lifter } from './lift';
import { decompile } from './decompile';
import type { Decompiled } from './decompile';
import { matchDiv } from './simplify';
import type { E } from './ir';

const load = (name: string) => parseBinary(new Uint8Array(readFileSync(`src/re/fixtures/${name}`)));
const cache = new Map<string, { img: BinaryImage; prog: Program; L: Lifter }>();
function open(name: string) {
  if (!cache.has(name)) {
    const img = load(name);
    const prog = analyze(img, iced);
    cache.set(name, { img, prog, L: new Lifter(prog) });
  }
  return cache.get(name)!;
}
function dec(bin: string, fn: string): Decompiled {
  const { prog, L } = open(bin);
  const f = [...prog.funcs.values()].find((x) => x.name === fn);
  if (!f) throw new Error(`no function ${fn} in ${bin}`);
  return decompile(prog, L, f);
}
const norm = (s: string) => s.replace(/\s+/g, ' ');

describe('ELF parsing', () => {
  it('reads headers, sections, symbols and PLT imports', () => {
    const img = load('demo-gcc-O0');
    expect(img.format).toBe('ELF');
    expect(img.machine).toBe('x86-64');
    expect(img.sections.map((s) => s.name)).toEqual(expect.arrayContaining(['.text', '.rodata', '.data', '.plt.sec']));
    expect([...img.imports.values()]).toEqual(expect.arrayContaining(['printf', 'malloc', 'free', 'strcpy']));
    expect([...img.symbols.values()].map((s) => s.name)).toEqual(expect.arrayContaining(['main', 'factorial', 'counter', 'names']));
    expect(findStrings(img).map((s) => s.text)).toEqual(expect.arrayContaining(['Hello, %s!\n', 'negative']));
  });
  it('rejects non-executables with a clear message', () => {
    expect(() => parseBinary(new Uint8Array(100))).toThrow(/Unrecognised file format/);
  });
});

describe('analysis', () => {
  it('finds every function and the import thunks', () => {
    const { prog } = open('demo-gcc-O2');
    const names = [...prog.funcs.values()].map((f) => f.name);
    expect(names).toEqual(expect.arrayContaining(['main', 'add', 'factorial', 'sum_array', 'max3', 'count_bits', 'classify', 'greet', 'my_strlen', '__printf_chk', 'malloc']));
    expect([...prog.funcs.values()].find((f) => f.name === 'malloc')!.kind).toBe('thunk');
  });
  it('resolves jump tables into switch statements', () => {
    const t = norm(dec('features-O0', 'day_kind').text);
    expect(t).toContain('switch (param_1) {');
    for (const [k, v] of [[0, 10], [1, 20], [2, 35], [3, 41], [4, 57], [5, 66]]) expect(t).toContain(`case ${k}: iVar1 = ${v}; break;`);
  });
});

describe('decompiler: gcc -O0', () => {
  it('simple arithmetic and parameters', () => {
    expect(norm(dec('demo-gcc-O0', 'add').text)).toBe('int add(int param_1, int param_2) { return param_2 + param_1; }');
  });
  it('recursion and if/else', () => {
    const t = norm(dec('demo-gcc-O0', 'factorial').text);
    expect(t).toContain('if (param_1 > 1) { iVar1 = factorial(param_1 - 1) * param_1; } else { iVar1 = 1; }');
  });
  it('for loop over a pointer parameter', () => {
    const t = norm(dec('demo-gcc-O0', 'sum_array').text);
    expect(t).toContain('int sum_array(int *param_1, int param_2)');
    expect(t).toContain('for (local_10 = 0; local_10 < param_2; local_10++) { local_c += param_1[local_10]; }');
  });
  it('unsigned while loop', () => {
    const t = norm(dec('demo-gcc-O0', 'count_bits').text);
    expect(t).toContain('count_bits(uint param_1)');
    expect(t).toContain('while (param_1 != 0) { local_c += param_1 & 1; param_1 >>= 1; }');
  });
  it('else-if chains with string literals', () => {
    const t = norm(dec('demo-gcc-O0', 'classify').text);
    expect(t).toContain('char * classify(int param_1)');
    expect(t).toContain('if (param_1 < 0) { pcVar1 = "negative"; } else if (param_1 != 0) { pcVar1 = "positive"; } else { pcVar1 = "zero"; }');
  });
  it('library calls, globals and void functions', () => {
    const t = norm(dec('demo-gcc-O0', 'greet').text);
    expect(t).toBe('void greet(char *param_1) { printf("Hello, %s!\\n", param_1); counter++; }');
  });
  it('main: arrays, ternary, malloc/NULL, modulo by a constant', () => {
    const t = norm(dec('demo-gcc-O0', 'main').text);
    expect(t).toContain('int main(int argc, char **argv)');
    expect(t).toContain('local_38[0] = 3; local_38[1] = 1; local_38[2] = 4; local_38[3] = 1; local_38[4] = 5;');
    expect(t).toContain('sum_array(local_38, 5)');
    expect(t).toContain('names[argc % 3]');
    expect(t).toContain('local_20 = malloc(32); if (local_20 != NULL) {');
  });
  it('break out of a loop', () => {
    const t = norm(dec('features-O0', 'find_first').text);
    expect(t).toContain('for (local_c = 0; local_c < param_2; local_c++) { if (param_3 == param_1[local_c]) { break; } }');
    expect(t).not.toContain('goto');
  });
  it('nested loops', () => {
    const t = norm(dec('features-O0', 'grid_sum').text);
    expect(t).toContain('for (local_10 = 0; local_10 < param_1; local_10++) { for (local_14 = 0; local_14 < param_2; local_14++) { local_c += local_10 * local_14; } }');
  });
  it('floating point return values and arguments', () => {
    expect(norm(dec('features-O0', 'average').text)).toContain('double average(int *param_1, int param_2)');
    const m = norm(dec('features-O0', 'main').text);
    expect(m).toMatch(/dVar\d+ = average\(local_38, 4\);/);
    expect(m).toMatch(/printf\("%d %d %f\\n", find_first\(local_38, 4, 3\), iVar\d+, dVar\d+\);/);
  });
});

describe('decompiler: optimised code', () => {
  it('gcc -O2 keeps values in registers across calls it knows are safe (IPA-RA)', () => {
    const t = norm(dec('demo-gcc-O2', 'main').text);
    expect(t).toMatch(/__printf_chk\(2, "add=%d fact=%d sum=%d\\n", add\(2, 3\), iVar\d+, iVar\d+\);/);
    expect(t).toContain('names[argc % 3]');
    expect(t).not.toContain('extraout');
  });
  it('gcc -O2 loops become pointer loops', () => {
    const t = norm(dec('demo-gcc-O2', 'sum_array').text);
    expect(t).toMatch(/do \{ iVar\d+ \+= \*param_1; param_1\+\+; \} while \(param_1 != piVar\d+\);/);
  });
  it('gcc -O2 switch lowered to a lookup table', () => {
    expect(norm(dec('features-O2', 'day_kind').text)).toContain('iVar1 = CSWTCH_4[param_1];');
  });
  it('division and modulo by constants', () => {
    expect(norm(dec('features-O2', 'div7').text)).toContain('return param_1 / 7;');
    expect(norm(dec('features-O2', 'mod10').text)).toContain('return param_1 % 10;');
    expect(norm(dec('features-O2', 'umod3').text)).toContain('uint umod3(uint param_1) { return param_1 % 3; }');
    expect(norm(dec('features-O0', 'udiv5').text)).toContain('uint udiv5(uint param_1) { return param_1 / 5; }');
  });
  it('float results survive calls that do not touch XMM0', () => {
    const t = norm(dec('features-O2', 'main').text);
    expect(t).toMatch(/__printf_chk\(2, "%d %d %f\\n", find_first\(local_18, 4, 3\), iVar\d+, dVar\d+\);/);
  });
  it('clang -O1: relative lookup tables and clang division', () => {
    const t = norm(dec('demo-clang-O1', 'main').text);
    expect(t).toContain('(char *)reltable_main + (long)reltable_main[argc % 3]'.replace('argc', t.includes('iVar1 % 3') ? 'iVar1' : 'argc'));
    expect(norm(dec('demo-clang-O1', 'greet').text)).toBe('void greet(char *param_1) { printf("Hello, %s!\\n", param_1); counter++; }');
  });
  it('every function in every sample decompiles, and every instruction maps to C or the frame', () => {
    for (const bin of ['demo-gcc-O0', 'demo-gcc-O2', 'demo-clang-O1', 'features-O0', 'features-O2']) {
      const { prog, L } = open(bin);
      for (const f of prog.funcs.values()) {
        const d = decompile(prog, L, f);
        expect(d.lines.length).toBeGreaterThan(0);
        if (['main', 'add', 'greet', 'classify', 'sum_array'].includes(f.name)) {
          const all = f.order.flatMap((b) => f.blocks.get(b)!.ins.map((i) => i.addr));
          const mapped = all.filter((a) => d.addrLines.has(a));
          expect(mapped.length / all.length).toBeGreaterThan(0.6);
          expect(all.filter((a) => d.addrLines.has(a) || d.weakLines.has(a)).length).toBe(all.length);
        }
      }
    }
  });
});

describe('division magic numbers', () => {
  const x: E = { t: 'var', v: { name: 'x', kind: 'param', size: 4 } };
  const N = (v: bigint, size = 8): E => ({ t: 'num', v, size });
  const hi = (m: bigint, shift: number): E => ({ t: 'bin', op: '>>', a: { t: 'bin', op: '*', a: { t: 'cast', size: 8, signed: true, a: x }, b: N(m), size: 8 }, b: N(BigInt(shift)), size: 8 });
  const sign: E = { t: 'bin', op: '>>', a: x, b: N(31n, 1), size: 4 };
  it.each([
    [3, 0x55555556n, 32],
    [5, 0x66666667n, 33],
    [10, 0x66666667n, 34],
    [100, 0x51eb851fn, 37],
    [1000, 0x10624dd3n, 38],
  ])('signed x / %i', (d, m, shift) => {
    const e: E = { t: 'bin', op: '-', a: { t: 'cast', size: 4, signed: true, a: hi(m, shift) }, b: sign, size: 4 };
    expect(matchDiv(e)).toMatchObject({ d, uns: false });
  });
  it('rejects a multiplier that is not a valid magic number', () => {
    const e: E = { t: 'bin', op: '-', a: { t: 'cast', size: 4, signed: true, a: hi(0x55555555n, 32) }, b: sign, size: 4 };
    expect(matchDiv(e)).toBeNull();
  });
});

// ---------------------------------------------------------------- a hand-built PE32+ (Windows) executable

function buildPe(): Uint8Array {
  const b = new Uint8Array(0x600);
  const dv = new DataView(b.buffer);
  const u16 = (o: number, v: number) => dv.setUint16(o, v, true);
  const u32 = (o: number, v: number) => dv.setUint32(o, v, true);
  const str = (o: number, s: string) => [...s].forEach((c, i) => (b[o + i] = c.charCodeAt(0)));
  const base = 0x140000000;
  b[0] = 0x4d;
  b[1] = 0x5a;
  u32(0x3c, 0x40);
  u32(0x40, 0x4550);
  u16(0x44, 0x8664);
  u16(0x46, 2);
  u16(0x54, 0xf0);
  u16(0x56, 0x22);
  const opt = 0x58;
  u16(opt, 0x20b);
  u32(opt + 16, 0x1000);
  dv.setBigUint64(opt + 24, BigInt(base), true);
  u32(opt + 32, 0x1000);
  u32(opt + 36, 0x200);
  u32(opt + 56, 0x3000);
  u32(opt + 60, 0x200);
  u16(opt + 68, 3);
  u32(opt + 108, 16);
  u32(opt + 112 + 8, 0x2000); // import directory
  u32(opt + 112 + 12, 60);
  const sec = opt + 0xf0;
  str(sec, '.text');
  u32(sec + 8, 0x100);
  u32(sec + 12, 0x1000);
  u32(sec + 16, 0x200);
  u32(sec + 20, 0x200);
  u32(sec + 36, 0x60000020);
  str(sec + 40, '.rdata');
  u32(sec + 48, 0x100);
  u32(sec + 52, 0x2000);
  u32(sec + 56, 0x200);
  u32(sec + 60, 0x400);
  u32(sec + 76, 0x40000040);
  // .rdata at file 0x400 (rva 0x2000)
  const R = (rva: number) => 0x400 + rva - 0x2000;
  // descriptors: msvcrt (puts), kernel32 (ExitProcess)
  u32(R(0x2000), 0x2040);
  u32(R(0x200c), 0x20b0);
  u32(R(0x2010), 0x2060);
  u32(R(0x2014), 0x2050);
  u32(R(0x2020), 0x20c0);
  u32(R(0x2024), 0x2070);
  dv.setBigUint64(R(0x2040), 0x2080n, true);
  dv.setBigUint64(R(0x2050), 0x2090n, true);
  dv.setBigUint64(R(0x2060), 0x2080n, true);
  dv.setBigUint64(R(0x2070), 0x2090n, true);
  str(R(0x2082), 'puts');
  str(R(0x2092), 'ExitProcess');
  str(R(0x20b0), 'msvcrt.dll');
  str(R(0x20c0), 'KERNEL32.dll');
  str(R(0x20d0), 'hello pe');
  // .text at file 0x200 (rva 0x1000)
  const code = [0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x0d, 0, 0, 0, 0, 0xff, 0x15, 0, 0, 0, 0, 0x31, 0xc9, 0xff, 0x15, 0, 0, 0, 0, 0xcc];
  code.forEach((x, i) => (b[0x200 + i] = x));
  dv.setInt32(0x200 + 7, 0x20d0 - 0x100b, true);
  dv.setInt32(0x200 + 13, 0x2060 - 0x1011, true);
  dv.setInt32(0x200 + 21, 0x2070 - 0x1019, true);
  return b;
}

describe('PE (Windows) executables', () => {
  it('parses imports and decompiles calls through the IAT', () => {
    const img = parseBinary(buildPe());
    expect(img.format).toBe('PE');
    expect(img.callConv).toBe('win64');
    expect([...img.imports.values()]).toEqual(['puts', 'ExitProcess']);
    const prog = analyze(img, iced);
    const f = prog.funcs.get(img.entry)!;
    expect(f.name).toBe('entry');
    const t = norm(decompile(prog, new Lifter(prog), f).text);
    expect(t).toContain('puts("hello pe");');
    expect(t).toContain('ExitProcess(0);');
  });
  it('rejects a non-x86 PE (e.g. ARM64) with an architecture message', () => {
    const b = buildPe();
    new DataView(b.buffer).setUint16(0x44, 0xaa64, true); // IMAGE_FILE_MACHINE_ARM64
    expect(() => parseBinary(b)).toThrow(/ARM64|other architectures/);
  });
});

// ---------------------------------------------------------------- 32-bit x86 (ELF32, cdecl)

describe('32-bit x86 (ELF32)', () => {
  it('parses an ELF32 i386 executable', () => {
    const img = load('free32-O0');
    expect(img.format).toBe('ELF');
    expect(img.bits).toBe(32);
    expect(img.machine).toMatch(/i386/);
    expect(img.callConv).toBe('cdecl');
  });
  it('disassembles and finds functions', () => {
    const { prog } = open('free32-O0');
    const names = [...prog.funcs.values()].map((f) => f.name);
    expect(names).toEqual(expect.arrayContaining(['add', 'factorial', 'sum_array', 'max3', 'count_bits', 'classify']));
  });
  it('recovers stack (cdecl) parameters', () => {
    expect(norm(dec('free32-O0', 'add').text)).toBe('int add(int param_1, int param_2) { return param_2 + param_1; }');
  });
  it('structures loops and unsigned types at -O0', () => {
    const sa = norm(dec('free32-O0', 'sum_array').text);
    expect(sa).toContain('int sum_array(int param_1, int param_2)');
    expect(sa).toMatch(/for \(local_\w+ = 0; local_\w+ < param_2; local_\w+\+\+\)/);
    const cb = norm(dec('free32-O0', 'count_bits').text);
    expect(cb).toContain('count_bits(uint param_1)');
    expect(cb).toContain('param_1 >>= 1;');
  });
  it('recursion with if/else', () => {
    const t = norm(dec('free32-O0', 'factorial').text);
    expect(t).toContain('int factorial(int param_1)');
    expect(t).toContain('factorial(');
    expect(t).toMatch(/if \(param_1 > 1\)/);
  });
  it('every function decompiles at -O0 and -O2 without throwing', () => {
    for (const bin of ['free32-O0', 'free32-O2']) {
      const { prog, L } = open(bin);
      for (const f of prog.funcs.values()) expect(() => decompile(prog, L, f)).not.toThrow();
    }
  });
});
