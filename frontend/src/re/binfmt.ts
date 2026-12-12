/**
 * Executable file parsing (ELF64 / PE32+), pure TypeScript, no dependencies.
 * Addresses are JS numbers (user-space virtual addresses fit in 53 bits).
 */

export interface Section {
  name: string;
  addr: number;
  size: number;
  offset: number;
  fileSize: number;
  exec: boolean;
  write: boolean;
  alloc: boolean;
}

export interface Segment {
  addr: number;
  memSize: number;
  offset: number;
  fileSize: number;
  exec: boolean;
}

export interface Symbol {
  name: string;
  addr: number;
  size: number;
  kind: 'func' | 'object' | 'other';
}

export interface BinaryImage {
  format: 'ELF' | 'PE';
  bits: 32 | 64;
  machine: string;
  kind: string;
  entry: number;
  imageBase: number;
  sections: Section[];
  segments: Segment[];
  /** symbols by address (functions and objects) */
  symbols: Map<number, Symbol>;
  /** import slot address (GOT entry / IAT entry) -> imported name */
  imports: Map<number, string>;
  /** extra known function starts (PE .pdata, exports) */
  funcStarts: number[];
  callConv: 'sysv' | 'win64' | 'cdecl';
  bytes: Uint8Array;
  warnings: string[];
}

export class FormatError extends Error {}

class Reader {
  dv: DataView;
  b: Uint8Array;
  constructor(b: Uint8Array) {
    this.b = b;
    this.dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  }
  need(off: number, n: number) {
    if (off < 0 || off + n > this.b.length) throw new FormatError(`File is truncated (needed ${n} bytes at offset 0x${off.toString(16)})`);
  }
  u8(o: number) {
    this.need(o, 1);
    return this.b[o];
  }
  u16(o: number) {
    this.need(o, 2);
    return this.dv.getUint16(o, true);
  }
  u32(o: number) {
    this.need(o, 4);
    return this.dv.getUint32(o, true);
  }
  u64(o: number) {
    this.need(o, 8);
    const v = this.dv.getBigUint64(o, true);
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) return Number(v & 0xffffffffffffn); // keep low 48 bits
    return Number(v);
  }
  i64(o: number) {
    this.need(o, 8);
    return Number(this.dv.getBigInt64(o, true));
  }
  cstr(o: number, max = 512) {
    let s = '';
    for (let i = o; i < this.b.length && i < o + max; i++) {
      const c = this.b[i];
      if (c === 0) break;
      s += String.fromCharCode(c);
    }
    return s;
  }
}

export function parseBinary(bytes: Uint8Array): BinaryImage {
  if (bytes.length < 64) throw new FormatError('File is too small to be an executable.');
  if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return parseElf(bytes);
  if (bytes[0] === 0x4d && bytes[1] === 0x5a) return parsePe(bytes);
  throw new FormatError('Unrecognised file format. Supported: ELF (Linux) and PE (Windows .exe/.dll) executables.');
}

// ---------------------------------------------------------------- ELF

const ELF_MACHINES: Record<number, string> = { 3: 'x86 (i386)', 0x3e: 'x86-64', 0x28: 'ARM', 0xb7: 'AArch64', 0xf3: 'RISC-V', 8: 'MIPS', 0x14: 'PowerPC', 0x15: 'PowerPC64', 0x2b: 'SPARC' };

function parseElf(b: Uint8Array): BinaryImage {
  const r = new Reader(b);
  const cls = b[4]; // 1 = ELF32, 2 = ELF64
  if (cls !== 1 && cls !== 2) throw new FormatError('Not a valid ELF class (expected 32- or 64-bit).');
  if (b[5] !== 1) throw new FormatError('Only little-endian ELF files are supported.');
  const x64 = cls === 2;
  const bits: 32 | 64 = x64 ? 64 : 32;
  const type = r.u16(0x10);
  const machineId = r.u16(0x12);
  const machine = ELF_MACHINES[machineId] ?? `machine 0x${machineId.toString(16)}`;
  if (machineId !== 0x3e && machineId !== 3) throw new FormatError(`This ELF is for ${machine}. The decompiler only understands x86 and x86-64; other architectures can't be disassembled.`);
  const warnings: string[] = [];

  // word reader: 8 bytes on ELF64, 4 on ELF32
  const w = (o: number) => (x64 ? r.u64(o) : r.u32(o));
  const WS = x64 ? 8 : 4;
  // header field offsets differ after e_version(0x14): e_entry then phoff, shoff are word-sized
  const entry = w(0x18);
  const phoff = w(0x18 + WS);
  const shoff = w(0x18 + 2 * WS);
  const hoff = 0x18 + 3 * WS + 4; // past e_flags
  const phentsize = r.u16(hoff + 2);
  const phnum = r.u16(hoff + 4);
  const shentsize = r.u16(hoff + 6);
  const shnum = r.u16(hoff + 8);
  const shstrndx = r.u16(hoff + 10);

  const segments: Segment[] = [];
  for (let i = 0; i < phnum; i++) {
    const o = phoff + i * phentsize;
    if (r.u32(o) !== 1) continue; // PT_LOAD
    // p_flags is at +4 (ELF64) or at the end +24 (ELF32)
    const flags = x64 ? r.u32(o + 4) : r.u32(o + 24);
    const offset = x64 ? w(o + 8) : w(o + 4);
    const addr = x64 ? w(o + 16) : w(o + 8);
    const fileSize = x64 ? w(o + 32) : w(o + 16);
    const memSize = x64 ? w(o + 40) : w(o + 20);
    segments.push({ offset, addr, fileSize, memSize, exec: (flags & 1) !== 0 });
  }

  interface Sh {
    nameOff: number;
    type: number;
    flags: number;
    addr: number;
    offset: number;
    size: number;
    link: number;
    entsize: number;
  }
  const shs: Sh[] = [];
  if (shoff && shnum && shoff + shnum * shentsize <= b.length) {
    for (let i = 0; i < shnum; i++) {
      const o = shoff + i * shentsize;
      // name(0,4) type(4,4) flags(8,W) addr addr offset size link(+4) ... entsize(last word)
      const flags = x64 ? w(o + 8) : w(o + 8);
      const addr = x64 ? w(o + 16) : w(o + 12);
      const offset = x64 ? w(o + 24) : w(o + 16);
      const size = x64 ? w(o + 32) : w(o + 20);
      const link = x64 ? r.u32(o + 40) : r.u32(o + 24);
      const entsize = x64 ? w(o + 56) : w(o + 36);
      shs.push({ nameOff: r.u32(o), type: r.u32(o + 4), flags, addr, offset, size, link, entsize });
    }
  } else warnings.push('No section headers: using program segments only.');
  const strtabOff = shs[shstrndx]?.offset ?? 0;
  const sections: Section[] = shs
    .map((s) => ({
      name: strtabOff ? r.cstr(strtabOff + s.nameOff) : '',
      addr: s.addr,
      size: s.size,
      offset: s.offset,
      fileSize: s.type === 8 ? 0 : s.size, // SHT_NOBITS
      exec: (s.flags & 4) !== 0,
      write: (s.flags & 1) !== 0,
      alloc: (s.flags & 2) !== 0,
    }))
    .filter((s) => s.alloc && s.addr);
  if (!sections.length) {
    segments.forEach((sg, i) => sections.push({ name: sg.exec ? `.text${i}` : `seg${i}`, addr: sg.addr, size: sg.memSize, offset: sg.offset, fileSize: sg.fileSize, exec: sg.exec, write: !sg.exec, alloc: true }));
  }

  // symbols (.symtab = 2, .dynsym = 11); Elf32_Sym is 16 bytes, Elf64_Sym 24
  const symbols = new Map<number, Symbol>();
  const dynNames: string[] = [];
  const symSize = x64 ? 24 : 16;
  for (const s of shs) {
    if (s.type !== 2 && s.type !== 11) continue;
    const strOff = shs[s.link]?.offset ?? 0;
    const n = Math.floor(s.size / symSize);
    for (let i = 0; i < n; i++) {
      const o = s.offset + i * symSize;
      if (o + symSize > b.length) break;
      const name = r.cstr(strOff + r.u32(o));
      if (s.type === 11) dynNames[i] = name;
      // ELF64: info(4) shndx(6) value(8) size(16); ELF32: value(4) size(8) info(12) shndx(14)
      const info = x64 ? r.u8(o + 4) : r.u8(o + 12);
      const shndx = x64 ? r.u16(o + 6) : r.u16(o + 14);
      const value = x64 ? w(o + 8) : w(o + 4);
      const size = x64 ? w(o + 16) : w(o + 8);
      const t = info & 0xf;
      if (!name || !value || shndx === 0) continue;
      const kind = t === 2 ? 'func' : t === 1 ? 'object' : 'other';
      if (kind === 'other') continue;
      const prev = symbols.get(value);
      if (!prev || (prev.name.startsWith('_') && !name.startsWith('_'))) symbols.set(value, { name, addr: value, size, kind });
    }
  }

  // relocations → import slot (GOT/PLT) names. x86-64 uses RELA (type 4, 24-byte, sym=info>>32);
  // i386 uses REL (type 9, 8-byte, sym=info>>8). JMP_SLOT=7, GLOB_DAT=6 on both.
  const imports = new Map<number, string>();
  for (const s of shs) {
    const isRela = s.type === 4;
    const isRel = s.type === 9;
    if (!isRela && !isRel) continue;
    const linked = shs[s.link];
    if (linked && linked.type === 2) continue; // against .symtab = object-file style
    const esz = s.entsize || (isRela ? (x64 ? 24 : 12) : x64 ? 16 : 8);
    const n = Math.floor(s.size / esz);
    for (let i = 0; i < n; i++) {
      const o = s.offset + i * esz;
      if (o + esz > b.length) break;
      const off = w(o);
      let sym: number;
      let type: number;
      if (x64) {
        const info = r.dv.getBigUint64(o + 8, true);
        sym = Number(info >> 32n);
        type = Number(info & 0xffffffffn);
      } else {
        const info = r.u32(o + 4);
        sym = info >>> 8;
        type = info & 0xff;
      }
      if ((type === 7 || type === 6) && sym && dynNames[sym]) imports.set(off, dynNames[sym].replace(/@.*/, ''));
    }
  }

  return {
    format: 'ELF',
    bits,
    machine,
    kind: type === 2 ? 'Executable' : type === 3 ? 'Shared object / PIE' : type === 1 ? 'Relocatable object' : `type ${type}`,
    entry,
    imageBase: segments.length ? Math.min(...segments.map((s) => s.addr)) : 0,
    sections,
    segments,
    symbols,
    imports,
    funcStarts: [],
    callConv: x64 ? 'sysv' : 'cdecl',
    bytes: b,
    warnings: type === 1 ? [...warnings, 'Relocatable object files (.o) are not linked: call targets may be wrong.'] : warnings,
  };
}

// ---------------------------------------------------------------- PE

const PE_MACHINES: Record<number, string> = { 0x14c: 'x86 (i386)', 0x8664: 'x86-64', 0x1c0: 'ARM', 0x1c4: 'ARM Thumb-2', 0xaa64: 'ARM64', 0x200: 'Itanium', 0x5032: 'RISC-V 32', 0x5064: 'RISC-V 64' };

function parsePe(b: Uint8Array): BinaryImage {
  const r = new Reader(b);
  const pe = r.u32(0x3c);
  if (r.u32(pe) !== 0x4550) throw new FormatError('MZ file without a PE header (old DOS program?).');
  const machineId = r.u16(pe + 4);
  const nsec = r.u16(pe + 6);
  const optSize = r.u16(pe + 20);
  const chars = r.u16(pe + 22);
  const opt = pe + 24;
  const magic = r.u16(opt);
  if (machineId !== 0x8664 && machineId !== 0x14c) {
    const m = PE_MACHINES[machineId] ?? `machine 0x${machineId.toString(16)}`;
    throw new FormatError(`This PE is for ${m}. The decompiler only understands x86 and x86-64; other architectures can't be disassembled.`);
  }
  if (magic !== 0x10b && magic !== 0x20b) throw new FormatError(`Unrecognised PE optional-header magic 0x${magic.toString(16)}.`);
  const x64 = magic === 0x20b; // 0x20b = PE32+ (64-bit), 0x10b = PE32 (32-bit)
  const bits: 32 | 64 = x64 ? 64 : 32;
  const entryRva = r.u32(opt + 16);
  // ImageBase: PE32+ is a 64-bit field at opt+24; PE32 is 32-bit at opt+28 (after BaseOfData).
  const imageBase = x64 ? r.u64(opt + 24) : r.u32(opt + 28);
  // NumberOfRvaAndSizes sits just before the data directories: opt+108 (PE32+) or opt+92 (PE32).
  const ndirsOff = x64 ? 108 : 92;
  const ndirs = r.u32(opt + ndirsOff);
  const dirBase = opt + ndirsOff + 4;
  const dir = (i: number) => (i < ndirs ? { rva: r.u32(dirBase + i * 8), size: r.u32(dirBase + i * 8 + 4) } : { rva: 0, size: 0 });
  const warnings: string[] = [];

  const sections: Section[] = [];
  const secOff = opt + optSize;
  for (let i = 0; i < nsec; i++) {
    const o = secOff + i * 40;
    let name = '';
    for (let k = 0; k < 8; k++) {
      const c = r.u8(o + k);
      if (!c) break;
      name += String.fromCharCode(c);
    }
    const vsize = r.u32(o + 8);
    const rva = r.u32(o + 12);
    const rawSize = r.u32(o + 16);
    const rawPtr = r.u32(o + 20);
    const ch = r.u32(o + 36);
    sections.push({ name, addr: imageBase + rva, size: Math.max(vsize, rawSize), offset: rawPtr, fileSize: Math.min(rawSize, vsize || rawSize), exec: (ch & 0x20000000) !== 0, write: (ch & 0x80000000) !== 0, alloc: true });
  }
  const segments: Segment[] = sections.map((s) => ({ addr: s.addr, memSize: s.size, offset: s.offset, fileSize: s.fileSize, exec: s.exec }));
  const rvaOff = (rva: number): number => {
    const a = imageBase + rva;
    for (const s of segments) if (a >= s.addr && a < s.addr + s.fileSize) return s.offset + (a - s.addr);
    return -1;
  };

  // imports
  const imports = new Map<number, string>();
  const imp = dir(1);
  if (imp.rva) {
    let d = rvaOff(imp.rva);
    for (let guard = 0; d >= 0 && guard < 512; guard++, d += 20) {
      const ilt = r.u32(d);
      const nameRva = r.u32(d + 12);
      const iat = r.u32(d + 16);
      if (!nameRva && !iat) break;
      const dll = rvaOff(nameRva) >= 0 ? r.cstr(rvaOff(nameRva)) : '?';
      const ptr = x64 ? 8 : 4;
      const ordBit = x64 ? 1n << 63n : 1n << 31n;
      let t = rvaOff(ilt || iat);
      for (let k = 0; t >= 0 && k < 4096; k++, t += ptr) {
        const v = x64 ? r.dv.getBigUint64(t, true) : BigInt(r.u32(t));
        if (v === 0n) break;
        const slot = imageBase + iat + k * ptr;
        if (v & ordBit) imports.set(slot, `${dll.replace(/\.dll$/i, '')}_Ordinal_${Number(v & 0xffffn)}`);
        else {
          const no = rvaOff(Number(v & 0x7fffffffn));
          imports.set(slot, no >= 0 ? r.cstr(no + 2) : `${dll}_${k}`);
        }
      }
    }
  }

  // exports
  const symbols = new Map<number, Symbol>();
  const funcStarts: number[] = [];
  const exp = dir(0);
  if (exp.rva && rvaOff(exp.rva) >= 0) {
    const e = rvaOff(exp.rva);
    const nNames = r.u32(e + 24);
    const funcs = rvaOff(r.u32(e + 28));
    const names = rvaOff(r.u32(e + 32));
    const ords = rvaOff(r.u32(e + 36));
    for (let i = 0; i < nNames && i < 65536 && names >= 0 && ords >= 0 && funcs >= 0; i++) {
      const nameOff = rvaOff(r.u32(names + i * 4));
      const ord = r.u16(ords + i * 2);
      const frva = r.u32(funcs + ord * 4);
      if (frva >= exp.rva && frva < exp.rva + exp.size) continue; // forwarder
      const a = imageBase + frva;
      if (nameOff >= 0) symbols.set(a, { name: r.cstr(nameOff), addr: a, size: 0, kind: 'func' });
      funcStarts.push(a);
    }
  }

  // .pdata: RUNTIME_FUNCTION entries give exact function ranges on x64 (not present on 32-bit PE)
  const pd = x64 ? dir(3) : { rva: 0, size: 0 };
  if (pd.rva && rvaOff(pd.rva) >= 0) {
    const p = rvaOff(pd.rva);
    for (let i = 0; i < pd.size / 12 && i < 200000; i++) {
      const begin = r.u32(p + i * 12);
      const end = r.u32(p + i * 12 + 4);
      if (!begin) break;
      const a = imageBase + begin;
      funcStarts.push(a);
      if (!symbols.has(a)) symbols.set(a, { name: '', addr: a, size: end - begin, kind: 'func' });
      else symbols.get(a)!.size = end - begin;
    }
  }
  for (const [a, s] of symbols) if (!s.name) symbols.delete(a);

  return {
    format: 'PE',
    bits,
    machine: x64 ? 'x86-64' : 'x86 (i386)',
    kind: chars & 0x2000 ? 'DLL' : 'Executable (.exe)',
    entry: imageBase + entryRva,
    imageBase,
    sections,
    segments,
    symbols,
    imports,
    funcStarts: Array.from(new Set(funcStarts)),
    callConv: x64 ? 'win64' : 'cdecl',
    bytes: b,
    warnings,
  };
}

// ---------------------------------------------------------------- memory access helpers

export function fileOffset(img: BinaryImage, addr: number): number {
  for (const s of img.segments) if (addr >= s.addr && addr < s.addr + s.fileSize) return s.offset + (addr - s.addr);
  return -1;
}

export function readBytes(img: BinaryImage, addr: number, n: number): Uint8Array | null {
  const o = fileOffset(img, addr);
  if (o < 0) return null;
  return img.bytes.subarray(o, Math.min(img.bytes.length, o + n));
}

export function sectionAt(img: BinaryImage, addr: number): Section | undefined {
  return img.sections.find((s) => addr >= s.addr && addr < s.addr + s.size);
}

export function isExec(img: BinaryImage, addr: number): boolean {
  const s = sectionAt(img, addr);
  if (s) return s.exec;
  return img.segments.some((g) => g.exec && addr >= g.addr && addr < g.addr + g.memSize);
}

export function readU64(img: BinaryImage, addr: number): number | null {
  const b = readBytes(img, addr, 8);
  if (!b || b.length < 8) return null;
  return Number(new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, true) & 0xffffffffffffn);
}

/** A C string literal at `addr` (ASCII or UTF-16LE), if the bytes look like text. */
export function stringAt(img: BinaryImage, addr: number, min = 2): { text: string; wide: boolean } | null {
  const s = sectionAt(img, addr);
  if (s && s.exec) return null;
  const b = readBytes(img, addr, 1024);
  if (!b) return null;
  const ok = (c: number) => (c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13 || c === 0x1b;
  let t = '';
  let i = 0;
  for (; i < b.length && b[i] !== 0; i++) {
    if (!ok(b[i])) {
      t = '';
      break;
    }
    t += String.fromCharCode(b[i]);
  }
  if (t.length >= min && i < b.length) return { text: t, wide: false };
  // UTF-16LE
  let w = '';
  for (let k = 0; k + 1 < b.length; k += 2) {
    const c = b[k] | (b[k + 1] << 8);
    if (c === 0) return w.length >= min ? { text: w, wide: true } : null;
    if (b[k + 1] !== 0 || !ok(b[k])) return null;
    w += String.fromCharCode(c);
  }
  return null;
}

/** All printable strings (>= min chars) in non-executable sections. */
export function findStrings(img: BinaryImage, min = 4, limit = 5000): { addr: number; text: string; section: string }[] {
  const out: { addr: number; text: string; section: string }[] = [];
  for (const s of img.sections) {
    if (s.exec || !s.fileSize || /^\.(bss|tbss|debug)/.test(s.name)) continue;
    const b = img.bytes.subarray(s.offset, s.offset + s.fileSize);
    let start = -1;
    for (let i = 0; i <= b.length; i++) {
      const c = i < b.length ? b[i] : 0;
      const pr = (c >= 0x20 && c < 0x7f) || c === 9 || c === 10;
      if (pr) {
        if (start < 0) start = i;
      } else {
        if (start >= 0 && c === 0 && i - start >= min) {
          out.push({ addr: s.addr + start, text: String.fromCharCode(...b.subarray(start, Math.min(i, start + 300))), section: s.name });
          if (out.length >= limit) return out;
        }
        start = -1;
      }
    }
  }
  return out;
}
