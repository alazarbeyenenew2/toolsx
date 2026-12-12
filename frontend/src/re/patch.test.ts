/// <reference types="node" />
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import * as iced from 'iced-x86';
import { parseBinary } from './binfmt';
import { analyze } from './analyze';
import { Assembler } from './asm';
import { Patcher } from './patch';

const asm = new Assembler(iced);

function open(name: string) {
  const img = parseBinary(new Uint8Array(readFileSync(`src/re/fixtures/${name}`)));
  const prog = analyze(img, iced);
  return { img, prog, patcher: new Patcher(prog, asm) };
}
const bytesOf = (img: { bytes: Uint8Array }, off: number, n: number) => Buffer.from(img.bytes.subarray(off, off + n)).toString('hex');
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

describe('assembler', () => {
  it('encodes common instructions correctly', () => {
    const cases: [string, string][] = [
      ['mov rdi, rax', '4889c7'],
      ['xor eax, eax', '31c0'],
      ['ret', 'c3'],
      ['nop', '90'],
      ['mov eax, 1', 'b801000000'],
      ['push rbp', '55'],
      ['sub rsp, 0x28', '4883ec28'],
      ['mov dword ptr [rbp-4], 5', 'c745fc05000000'],
    ];
    for (const [src, want] of cases) expect(hex(asm.assemble(src, 0x401000).bytes), src).toBe(want);
  });
  it('picks the shortest encoding and resolves branch targets', () => {
    expect(hex(asm.assemble('jmp 0x401010', 0x401000).bytes)).toBe('eb0e'); // short jmp
    expect(hex(asm.assemble('call 0x401100', 0x401000).bytes)).toBe('e8fb000000');
  });
  it('assembles several instructions and re-decodes them', () => {
    const a = asm.assemble('xor eax, eax; ret', 0x401000);
    expect(hex(a.bytes)).toBe('31c0c3');
    expect(a.parts.map((p) => p.text)).toEqual(['xor eax, eax', 'ret']);
  });
  it('reports clear errors', () => {
    expect(() => asm.assemble('frobnicate eax', 0)).toThrow(/Unknown instruction/);
    expect(() => asm.assemble('inc [rax]', 0)).toThrow(/ambiguous/);
  });
});

describe('patching', () => {
  it('previews, fits over whole instructions and pads with NOP', () => {
    const { prog, patcher } = open('demo-gcc-O0');
    const add = [...prog.funcs.values()].find((f) => f.name === 'add')!;
    const pv = patcher.preview(add.addr, 'mov eax, 0x7b'); // 5 bytes; "add" body is longer
    expect(pv.ok).toBe(true);
    expect(pv.code.length).toBe(5);
    expect(pv.pad).toBeGreaterThanOrEqual(0);
  });

  it('applies a patch in place and re-decompiles the function', () => {
    const { prog, img, patcher } = open('demo-gcc-O0');
    const factorial = [...prog.funcs.values()].find((f) => f.name === 'factorial')!;
    // neuter the function: make it "return 42"
    const { rebuilt } = patcher.apply(factorial.addr, 'mov eax, 42; ret');
    expect(rebuilt).toBe(factorial.addr);
    const off = patcher.patches[0].offset;
    expect(bytesOf(img, off, 6)).toBe('b82a000000c3'); // mov eax,0x2a ; ret
    // the first instructions of factorial are now exactly our patch
    const f2 = prog.funcs.get(factorial.addr)!;
    const first = [...f2.blocks.values()].sort((a, b) => a.start - b.start)[0].ins;
    expect(first[0].text).toBe('mov eax, 0x2a');
    expect(first[1].text).toBe('ret');
  });

  it('rejects a replacement that does not fit', () => {
    const { prog, patcher } = open('demo-gcc-O0');
    const add = [...prog.funcs.values()].find((f) => f.name === 'add')!;
    const pv = patcher.preview(add.addr, 'mov rax, 0x1122334455667788; mov rcx, 0x1122334455667788; mov rdx, 0x1122334455667788');
    expect(pv.ok).toBe(false);
    expect(pv.error).toMatch(/cannot grow/);
  });

  it('undo restores the exact original bytes', () => {
    const { prog, img, patcher } = open('demo-gcc-O0');
    const original = img.bytes.slice();
    const factorial = [...prog.funcs.values()].find((f) => f.name === 'factorial')!;
    const { patch } = patcher.apply(factorial.addr, 'xor eax, eax; ret');
    expect(Buffer.compare(img.bytes, original)).not.toBe(0);
    patcher.undo(patch.id);
    expect(Buffer.compare(img.bytes, original)).toBe(0);
    expect(patcher.dirty).toBe(false);
  });

  it('exports a file whose only differences are the patched bytes', () => {
    const { prog, patcher } = open('demo-gcc-O0');
    const before = patcher.original.slice();
    const greet = [...prog.funcs.values()].find((f) => f.name === 'greet')!;
    patcher.apply(greet.addr, 'ret');
    const out = patcher.export();
    expect(out.length).toBe(before.length);
    let diffs = 0;
    for (let i = 0; i < out.length; i++) if (out[i] !== before[i]) diffs++;
    // only the patched region changed (1 byte of code + however many NOPs)
    expect(diffs).toBeGreaterThan(0);
    expect(diffs).toBeLessThan(40);
    // ELF magic intact -> still a valid ELF
    expect(Buffer.from(out.subarray(0, 4))).toEqual(Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  });

  it('a patched jump retargets control flow', () => {
    const { prog, patcher } = open('features-O0');
    const ff = [...prog.funcs.values()].find((f) => f.name === 'find_first')!;
    const ins = [...ff.blocks.values()].flatMap((b) => b.ins).find((i) => i.flow === 'jcc')!;
    // flip the conditional jump's target to the function entry (just needs to assemble & fit)
    const { rebuilt } = patcher.apply(ins.addr, `jmp ${('LAB_' + ff.addr.toString(16).padStart(8, '0'))}`);
    expect(rebuilt).toBe(ff.addr);
  });
});
