/// <reference lib="webworker" />
/**
 * Web Worker: loads iced-x86 (WebAssembly), parses + analyses the executable and decompiles functions
 * on request, so large binaries never block the page.
 */
import icedSource from 'iced-x86/iced_x86.js?raw';
import wasmUrl from 'iced-x86/iced_x86_bg.wasm?url';
import { parseBinary, findStrings, FormatError, stringAt, sectionAt } from './binfmt';
import type { BinaryImage } from './binfmt';
import { analyze } from './analyze';
import type { Iced, Program, Ins } from './analyze';
import { Lifter } from './lift';
import { decompile } from './decompile';
import { Assembler } from './asm';
import { Patcher } from './patch';
import type { WorkerRequest, WorkerResponse, AsmLine, FuncSummary, FuncView, PatchSummary } from './protocol';

let icedP: Promise<Iced> | null = null;

/** The npm package is built for Node; evaluate it with a tiny CommonJS shim and instantiate the wasm asynchronously. */
function loadIced(): Promise<Iced> {
  if (icedP) return icedP;
  icedP = (async () => {
    const tail = icedSource.indexOf("const path = require('path')");
    const src = (tail > 0 ? icedSource.slice(0, tail) : icedSource) + '\nmodule.exports.__imports = imports;\nmodule.exports.__init = (w) => { wasm = w; module.exports.__wasm = w; };\n';
    const mod: { exports: Record<string, unknown> } = { exports: {} };
    const req = (n: string) => (n === 'util' ? { TextDecoder, TextEncoder } : {});
    new Function('module', 'exports', 'require', src)(mod, mod.exports, req);
    const bytes = await (await fetch(wasmUrl)).arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, mod.exports.__imports as WebAssembly.Imports);
    (mod.exports.__init as (w: WebAssembly.Exports) => void)(instance.exports);
    return mod.exports as unknown as Iced;
  })();
  return icedP;
}

let asm: Assembler | null = null;
let state: { img: BinaryImage; prog: Program; L: Lifter; patcher: Patcher } | null = null;

const hex = (n: number) => '0x' + n.toString(16);

/** After bytes change, analysis caches in the Lifter go stale, so start a fresh one. */
function refreshLifter() {
  if (state) state.L = new Lifter(state.prog);
}

function patchSummary(p: import('./patch').Patch): PatchSummary {
  return { id: p.id, addr: p.addr, source: p.source, parts: p.parts, covered: p.covered, bytes: Array.from(p.bytes, (b) => b.toString(16).padStart(2, '0')).join('') };
}

function buildView(prog: Program, L: Lifter, addr: number): FuncView {
  const f = prog.funcs.get(addr);
  if (!f) throw new Error(`No function at ${hex(addr)}`);
  const t0 = performance.now();
  let c: FuncView['c'];
  try {
    const d = decompile(prog, L, f);
    c = { lines: d.lines, addrLines: [...d.addrLines.entries()], weakLines: [...d.weakLines.entries()], warnings: d.warnings, text: d.text };
  } catch (e) {
    c = { lines: [{ indent: 0, toks: [{ k: 'comment', s: `/* decompiler error: ${(e as Error).message} */` }], addrs: [] }], addrLines: [], weakLines: [], warnings: [`Decompilation failed: ${(e as Error).message}`], text: '' };
  }
  return { func: summary(f), asm: asmFor(prog, f.addr), c, callers: callers(prog, f.addr), ms: Math.round(performance.now() - t0) };
}

function post(m: WorkerResponse, transfer: Transferable[] = []) {
  (self as unknown as Worker).postMessage(m, transfer);
}

function summary(f: Program['funcs'] extends Map<number, infer F> ? F : never): FuncSummary {
  return { addr: f.addr, name: f.name, kind: f.kind, size: f.size, count: f.count, thunkOf: f.thunkOf };
}

function asmFor(prog: Program, addr: number): AsmLine[] {
  const f = prog.funcs.get(addr)!;
  const targets = new Set<number>();
  for (const b of f.blocks.values()) for (const i of b.ins) if ((i.flow === 'jmp' || i.flow === 'jcc') && i.target !== undefined && f.blocks.has(i.target)) targets.add(i.target);
  for (const b of f.blocks.values()) if (b.sw) for (const c of b.sw.cases) targets.add(c.target);
  const out: AsmLine[] = [];
  for (const ba of f.order) {
    const b = f.blocks.get(ba)!;
    for (const i of b.ins) out.push(asmLine(prog, f.addr, i, ba === i.addr && (targets.has(ba) || ba === f.addr), b.sw && i === b.ins[b.ins.length - 1] ? b.sw.cases.length : undefined));
  }
  return out;
}

function asmLine(prog: Program, fstart: number, i: Ins, label: boolean, switchCases?: number): AsmLine {
  const img = prog.img;
  let text = i.text;
  let comment: string | undefined;
  let target: number | undefined;
  let targetName: string | undefined;
  const sp = text.indexOf(' ');
  let mn = sp < 0 ? text : text.slice(0, sp);
  let ops = sp < 0 ? '' : text.slice(sp + 1);
  if (/^(rep|repe|repne|lock|bnd|notrack)$/.test(mn) && ops) {
    const sp2 = ops.indexOf(' ');
    mn = mn + ' ' + (sp2 < 0 ? ops : ops.slice(0, sp2));
    ops = sp2 < 0 ? '' : ops.slice(sp2 + 1);
  }
  if (i.target !== undefined && (i.flow === 'call' || i.flow === 'jmp' || i.flow === 'jcc')) {
    target = i.target;
    const inFunc = prog.funcs.get(fstart)!.blocks.has(i.target) && i.flow !== 'call';
    targetName = inFunc ? `LAB_${i.target.toString(16).padStart(8, '0')}` : prog.nameOf(i.target) ?? prog.funcs.get(i.target)?.name ?? hex(i.target);
    ops = ops.replace(/0x[0-9a-f]+/, targetName);
  }
  const m = i.ops.find((o) => o.k === 'mem');
  if (m && m.k === 'mem' && m.abs !== undefined) {
    const imp = img.imports.get(m.abs);
    const sym = img.symbols.get(m.abs)?.name ?? prog.names.get(m.abs);
    const str = stringAt(img, m.abs);
    if (imp) comment = `→ ${imp}`;
    else if (sym) comment = sym;
    else if (str) comment = JSON.stringify(str.text.length > 60 ? str.text.slice(0, 60) + '…' : str.text);
    else {
      const sec = sectionAt(img, m.abs);
      if (sec) comment = `${sec.name}+${hex(m.abs - sec.addr)}`;
    }
    if ((imp || sym) && i.flow !== 'icall' && i.flow !== 'ijmp') {
      const named = imp ?? sym!;
      ops = ops.replace(new RegExp(`\\[${hex(m.abs)}\\]`), `[${named}]`);
    }
    if (imp && (i.flow === 'icall' || i.flow === 'ijmp')) ops = ops.replace(/\[0x[0-9a-f]+\]/, `[${imp}]`);
  }
  if (switchCases) comment = `switch table, ${switchCases} cases`;
  return {
    addr: i.addr,
    bytes: i.bytes,
    mn,
    ops,
    comment,
    target,
    targetName,
    flow: i.flow,
    label: label ? (i.addr === fstart ? prog.funcs.get(fstart)!.name : `LAB_${i.addr.toString(16).padStart(8, '0')}`) : undefined,
  };
}

function callers(prog: Program, addr: number): { addr: number; name: string; site: number }[] {
  const out: { addr: number; name: string; site: number }[] = [];
  for (const f of prog.funcs.values())
    for (const b of f.blocks.values())
      for (const i of b.ins)
        if ((i.flow === 'call' || i.flow === 'jmp') && i.target === addr && !(i.flow === 'jmp' && f.blocks.has(addr))) out.push({ addr: f.addr, name: f.name, site: i.addr });
  return out.slice(0, 200);
}

self.onmessage = async (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data;
  try {
    if (req.type === 'open') {
      post({ type: 'progress', id: req.id, text: 'Loading disassembler…' });
      const iced = await loadIced();
      post({ type: 'progress', id: req.id, text: 'Parsing headers…' });
      const img = parseBinary(new Uint8Array(req.bytes));
      post({ type: 'progress', id: req.id, text: 'Finding functions…' });
      const t0 = performance.now();
      const prog = analyze(img, iced);
      if (!asm) {
        post({ type: 'progress', id: req.id, text: 'Preparing assembler…' });
        asm = new Assembler(iced);
      }
      state = { img, prog, L: new Lifter(prog), patcher: new Patcher(prog, asm) };
      const funcs = [...prog.funcs.values()].map(summary).sort((a, b) => a.addr - b.addr);
      const main = funcs.find((f) => f.name === 'main') ?? funcs.find((f) => f.addr === img.entry) ?? funcs[0];
      post({
        type: 'opened',
        id: req.id,
        info: {
          name: req.name,
          size: req.bytes.byteLength,
          format: img.format,
          machine: img.machine,
          bits: img.bits,
          kind: img.kind,
          entry: img.entry,
          imageBase: img.imageBase,
          callConv: img.callConv,
          warnings: img.warnings,
          ms: Math.round(performance.now() - t0),
          stripped: ![...img.symbols.values()].some((s) => s.kind === 'func' && s.name !== 'main' && s.name !== '_start'),
        },
        sections: img.sections.map((s) => ({ name: s.name, addr: s.addr, size: s.size, exec: s.exec, write: s.write })),
        imports: [...img.imports.entries()].map(([slot, name]) => ({ slot, name })).sort((a, b) => a.name.localeCompare(b.name)),
        strings: findStrings(img, 4, 3000),
        funcs,
        initial: main?.addr ?? null,
      });
    } else if (req.type === 'func') {
      if (!state) throw new Error('No file loaded');
      post({ type: 'func', id: req.id, view: buildView(state.prog, state.L, req.addr) });
    } else if (req.type === 'preview') {
      if (!state) throw new Error('No file loaded');
      const pv = state.patcher.preview(req.addr, req.source);
      post({ type: 'preview', id: req.id, result: { ok: pv.ok, error: pv.error, parts: pv.parts, covered: pv.covered, pad: pv.pad, warnings: pv.warnings } });
    } else if (req.type === 'apply') {
      if (!state) throw new Error('No file loaded');
      const { rebuilt } = state.patcher.apply(req.addr, req.source);
      refreshLifter();
      post({ type: 'patched', id: req.id, view: buildView(state.prog, state.L, rebuilt), patches: state.patcher.patches.map(patchSummary), funcs: [...state.prog.funcs.values()].map(summary).sort((a, b) => a.addr - b.addr) });
    } else if (req.type === 'undo' || req.type === 'undoAll') {
      if (!state) throw new Error('No file loaded');
      const start = req.type === 'undo' ? state.patcher.undo(req.patchId) : state.patcher.undoAll()[0] ?? null;
      refreshLifter();
      const viewAddr = start ?? state.prog.funcs.keys().next().value!;
      post({ type: 'patched', id: req.id, view: buildView(state.prog, state.L, viewAddr), patches: state.patcher.patches.map(patchSummary), funcs: [...state.prog.funcs.values()].map(summary).sort((a, b) => a.addr - b.addr) });
    } else if (req.type === 'export') {
      if (!state) throw new Error('No file loaded');
      const bytes = state.patcher.export();
      const buf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
      post({ type: 'exported', id: req.id, bytes: buf, name: '' }, [buf]);
    }
  } catch (e) {
    post({ type: 'error', id: req.id, message: e instanceof FormatError ? e.message : `${(e as Error).message ?? e}` });
  }
};
