import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { FileSearch, Upload, Search, Copy, Check, ArrowLeft, ArrowRight, Loader2, AlertTriangle, FileCode2, Cpu, ShieldCheck, Binary, ListTree, Quote, Layers, Import, Pencil, Download, Undo2, X, Wrench, CheckCircle2 } from 'lucide-react';
import type { WorkerRequest, WorkerResponse, FuncView, FuncSummary, AsmLine, PatchSummary, PreviewResult } from '../re/protocol';
import type { CLine, TokKind } from '../re/print';

type Opened = Extract<WorkerResponse, { type: 'opened' }>;
type Req = WorkerRequest extends infer R ? (R extends unknown ? Omit<R, 'id'> : never) : never;
type Sel = { from: 'asm'; addr: number } | { from: 'c'; line: number } | null;

const SAMPLES = [
  { file: 'demo-gcc-O0', label: 'gcc -O0 (unoptimised)' },
  { file: 'demo-gcc-O2', label: 'gcc -O2 (optimised)' },
  { file: 'demo-clang-O1', label: 'clang -O1' },
  { file: 'free32-O0', label: '32-bit x86 (gcc -m32)' },
];
const MAX_SIZE = 96 * 1024 * 1024;
const hex = (n: number) => '0x' + n.toString(16);
const hex8 = (n: number) => n.toString(16).padStart(8, '0');

const TOK: Record<TokKind, string> = {
  kw: 'text-fuchsia-300',
  type: 'text-sky-300',
  fn: 'text-amber-200',
  var: 'text-slate-100',
  param: 'text-orange-200',
  global: 'text-emerald-300',
  num: 'text-lime-300',
  str: 'text-amber-300',
  op: 'text-slate-400',
  punc: 'text-slate-500',
  comment: 'text-slate-500 italic',
  label: 'text-rose-300',
  plain: 'text-slate-300',
};

const FLOW_CLS: Record<string, string> = {
  call: 'text-amber-300',
  icall: 'text-amber-300',
  jmp: 'text-violet-300',
  ijmp: 'text-violet-300',
  jcc: 'text-violet-300',
  ret: 'text-rose-300',
  halt: 'text-rose-400',
  int: 'text-rose-300',
  next: 'text-sky-300',
};

/** worker wrapper with request ids */
function useWorker() {
  const ref = useRef<Worker | null>(null);
  const pending = useRef(new Map<number, { resolve: (m: WorkerResponse) => void; progress?: (t: string) => void }>());
  const nextId = useRef(1);
  useEffect(() => {
    const w = new Worker(new URL('../re/worker.ts', import.meta.url), { type: 'module' });
    w.onmessage = (ev: MessageEvent<WorkerResponse>) => {
      const m = ev.data;
      const p = pending.current.get(m.id);
      if (!p) return;
      if (m.type === 'progress') return p.progress?.(m.text);
      pending.current.delete(m.id);
      p.resolve(m);
    };
    ref.current = w;
    return () => w.terminate();
  }, []);
  return useCallback((req: Req, progress?: (t: string) => void, transfer: Transferable[] = []) => {
    const id = nextId.current++;
    return new Promise<WorkerResponse>((resolve) => {
      pending.current.set(id, { resolve, progress });
      ref.current!.postMessage({ ...req, id }, transfer);
    });
  }, []);
}

export function BinaryPage() {
  const call = useWorker();
  const [opened, setOpened] = useState<Opened | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<FuncView | null>(null);
  const [funcBusy, setFuncBusy] = useState(false);
  const [sel, setSel] = useState<Sel>(null);
  const [hover, setHover] = useState<Sel>(null);
  const [tab, setTab] = useState<'funcs' | 'imports' | 'strings' | 'sections' | 'patches'>('funcs');
  const [filter, setFilter] = useState('');
  const [showBytes, setShowBytes] = useState(false);
  const [hideThunks, setHideThunks] = useState(true);
  const [pane, setPane] = useState<'list' | 'asm' | 'c'>('asm');
  const [rightTab, setRightTab] = useState<'c' | 'src'>('c');
  const [sampleSrc, setSampleSrc] = useState<string | null>(null);
  const [hist, setHist] = useState<{ stack: number[]; pos: number }>({ stack: [], pos: -1 });
  const [drag, setDrag] = useState(false);
  const [copied, setCopied] = useState(false);
  const [patches, setPatches] = useState<PatchSummary[]>([]);
  const [edit, setEdit] = useState<{ addr: number; src: string } | null>(null);
  const [preview, setPreview] = useState<PreviewResult | null>(null);
  const [applying, setApplying] = useState(false);
  const [exporting, setExporting] = useState(false);
  const editInput = useRef<HTMLTextAreaElement>(null);
  const asmBox = useRef<HTMLDivElement>(null);
  const cBox = useRef<HTMLDivElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const funcByName = useMemo(() => new Map(opened?.funcs.map((f) => [f.name, f]) ?? []), [opened]);
  const funcByAddr = useMemo(() => new Map(opened?.funcs.map((f) => [f.addr, f]) ?? []), [opened]);
  const funcForAddr = useCallback((addr: number): FuncSummary | undefined => opened?.funcs.filter((f) => f.addr <= addr && addr < f.addr + Math.max(f.size, 1)).sort((a, b) => b.addr - a.addr)[0], [opened]);

  const showFunc = useCallback(
    async (addr: number, push = true) => {
      setFuncBusy(true);
      setSel(null);
      setHover(null);
      const r = await call({ type: 'func', addr });
      setFuncBusy(false);
      if (r.type === 'error') return setError(r.message);
      if (r.type !== 'func') return;
      setView(r.view);
      setRightTab('c');
      if (push)
        setHist((h) => {
          const stack = [...h.stack.slice(0, h.pos + 1), addr].slice(-100);
          return { stack, pos: stack.length - 1 };
        });
      asmBox.current?.scrollTo({ top: 0 });
      cBox.current?.scrollTo({ top: 0 });
    },
    [call],
  );

  // ---- editing / patching
  const openEditor = useCallback(
    (addr: number) => {
      const l = view?.asm.find((a) => a.addr === addr);
      if (!l) return;
      setEdit({ addr, src: `${l.mn}${l.ops ? ' ' + l.ops : ''}` });
      setPreview(null);
      setSel({ from: 'asm', addr });
      setTimeout(() => editInput.current?.focus(), 0);
    },
    [view],
  );

  // live preview of the current edit (debounced)
  useEffect(() => {
    if (!edit) return;
    const t = setTimeout(async () => {
      const r = await call({ type: 'preview', addr: edit.addr, source: edit.src });
      if (r.type === 'preview') setPreview(r.result);
    }, 180);
    return () => clearTimeout(t);
  }, [edit, call]);

  const applyPatch = useCallback(async () => {
    if (!edit) return;
    setApplying(true);
    const r = await call({ type: 'apply', addr: edit.addr, source: edit.src });
    setApplying(false);
    if (r.type === 'error') return setError(r.message);
    if (r.type !== 'patched') return;
    setView(r.view);
    setPatches(r.patches);
    setOpened((o) => (o ? { ...o, funcs: r.funcs } : o));
    setEdit(null);
    setPreview(null);
    setSel(null);
  }, [edit, call]);

  const undoPatch = useCallback(
    async (patchId: number) => {
      const r = await call({ type: 'undo', patchId });
      if (r.type !== 'patched') return;
      setView(r.view);
      setPatches(r.patches);
      setOpened((o) => (o ? { ...o, funcs: r.funcs } : o));
    },
    [call],
  );

  const revertAll = useCallback(async () => {
    const r = await call({ type: 'undoAll' });
    if (r.type !== 'patched') return;
    setView(r.view);
    setPatches(r.patches);
    setOpened((o) => (o ? { ...o, funcs: r.funcs } : o));
  }, [call]);

  const exportFile = useCallback(async () => {
    if (!opened) return;
    setExporting(true);
    const r = await call({ type: 'export' });
    setExporting(false);
    if (r.type !== 'exported') return;
    const base = opened.info.name.replace(/\.[^./]*$/, '');
    const ext = /\.[^./]+$/.exec(opened.info.name)?.[0] ?? (opened.info.format === 'PE' ? '.exe' : '');
    const name = `${base}.patched${ext}`;
    const blob = new Blob([r.bytes], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }, [opened, call]);

  const openBytes = useCallback(
    async (bytes: ArrayBuffer, name: string, source: string | null = null) => {
      setError(null);
      if (bytes.byteLength > MAX_SIZE) return setError(`File is ${(bytes.byteLength / 1048576).toFixed(1)} MB; the limit is ${MAX_SIZE / 1048576} MB.`);
      setBusy('Starting…');
      const r = await call({ type: 'open', bytes, name }, (t) => setBusy(t), [bytes]);
      setBusy(null);
      if (r.type === 'error') {
        setError(r.message);
        return;
      }
      if (r.type !== 'opened') return;
      setOpened(r);
      setSampleSrc(source);
      setView(null);
      setHist({ stack: [], pos: -1 });
      setFilter('');
      setTab('funcs');
      setPatches([]);
      setEdit(null);
      setPreview(null);
      if (r.initial !== null) showFunc(r.initial);
    },
    [call, showFunc],
  );

  const openFile = async (f: File) => {
    try {
      openBytes(await f.arrayBuffer(), f.name);
    } catch {
      setError('Could not read the file.');
    }
  };

  const openSample = async (file: string) => {
    setError(null);
    setBusy('Downloading sample…');
    try {
      const [bin, src] = await Promise.all([fetch(`/samples/${file}`).then((r) => (r.ok ? r.arrayBuffer() : Promise.reject(new Error(r.statusText)))), fetch('/samples/demo.c').then((r) => (r.ok ? r.text() : null))]);
      await openBytes(bin, file, src);
    } catch (e) {
      setBusy(null);
      setError(`Could not load the sample: ${(e as Error).message}`);
    }
  };

  // keyboard: Esc exits, Alt+arrows navigate history
  const keyRef = useRef<(e: KeyboardEvent) => void>(undefined);
  keyRef.current = (e) => {
    const tag = (e.target as HTMLElement)?.tagName;
    const inField = tag === 'INPUT' || tag === 'TEXTAREA';
    if (e.key === 'Escape') {
      if (edit) {
        setEdit(null);
        setPreview(null);
      }
      return;
    }
    if (inField) return;
    if ((e.key === 'e' || e.key === 'E') && sel?.from === 'asm') {
      e.preventDefault();
      openEditor(sel.addr);
    }
    if (e.altKey && e.key === 'ArrowLeft') goHist(-1);
    if (e.altKey && e.key === 'ArrowRight') goHist(1);
  };
  useEffect(() => {
    const h = (e: KeyboardEvent) => keyRef.current?.(e);
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, []);
  const goHist = (d: number) => {
    const p = hist.pos + d;
    if (p < 0 || p >= hist.stack.length) return;
    setHist({ ...hist, pos: p });
    showFunc(hist.stack[p], false);
  };

  // ---- asm <-> C mapping
  const addrLines = useMemo(() => new Map(view?.c.addrLines ?? []), [view]);
  const weakLines = useMemo(() => new Map(view?.c.weakLines ?? []), [view]);
  const linesFor = (addr: number): { lines: number[]; weak: boolean } => {
    const l = addrLines.get(addr);
    if (l) return { lines: l, weak: false };
    const w = weakLines.get(addr);
    return { lines: w !== undefined ? [w] : [], weak: true };
  };
  const active = hover ?? sel;
  const hiAddrs = new Set<number>();
  const hiLines = new Set<number>();
  if (active && view) {
    if (active.from === 'asm') {
      hiAddrs.add(active.addr);
      for (const l of linesFor(active.addr).lines) hiLines.add(l);
    } else {
      hiLines.add(active.line);
      for (const a of view.c.lines[active.line]?.addrs ?? []) hiAddrs.add(a);
      if (!hiAddrs.size) for (const [a, l] of weakLines) if (l === active.line) hiAddrs.add(a);
    }
  }
  const selAddrs = new Set<number>();
  const selLines = new Set<number>();
  if (sel && view) {
    if (sel.from === 'asm') {
      selAddrs.add(sel.addr);
      for (const l of linesFor(sel.addr).lines) selLines.add(l);
    } else {
      selLines.add(sel.line);
      for (const a of view.c.lines[sel.line]?.addrs ?? []) selAddrs.add(a);
    }
  }

  // scroll the other pane to the selection
  useEffect(() => {
    if (!sel || !view) return;
    if (sel.from === 'asm') {
      const l = linesFor(sel.addr).lines[0];
      if (l !== undefined) cBox.current?.querySelector(`[data-line="${l}"]`)?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    } else {
      const a = view.c.lines[sel.line]?.addrs.slice().sort((x, y) => x - y)[0];
      if (a !== undefined) asmBox.current?.querySelector(`[data-addr="${a}"]`)?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sel, view]);

  const jumpLocal = (addr: number) => {
    asmBox.current?.querySelector(`[data-addr="${addr}"]`)?.scrollIntoView({ block: 'center', behavior: 'smooth' });
    setSel({ from: 'asm', addr });
  };

  const copyC = async () => {
    if (!view) return;
    try {
      await navigator.clipboard.writeText(view.c.text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    } catch {
      /* clipboard blocked */
    }
  };

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!opened) return { funcs: [], imports: [], strings: [], sections: [] };
    const m = (s: string) => !q || s.toLowerCase().includes(q);
    return {
      funcs: opened.funcs.filter((f) => (!hideThunks || f.kind !== 'thunk') && (m(f.name) || m(hex(f.addr)))),
      imports: opened.imports.filter((i) => m(i.name)),
      strings: opened.strings.filter((s) => m(s.text)).slice(0, 1500),
      sections: opened.sections.filter((s) => m(s.name)),
    };
  }, [opened, filter, hideThunks]);

  const onDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDrag(false);
    const f = e.dataTransfer.files?.[0];
    if (f) openFile(f);
  };

  return (
    <div
      className="relative flex h-full flex-col bg-ink-950"
      onDragOver={(e) => {
        e.preventDefault();
        setDrag(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDrag(false);
      }}
      onDrop={onDrop}
    >
      {/* Top bar */}
      <header className="flex flex-wrap items-center gap-2 border-b border-ink-600/60 px-3 py-2">
        <div className="mr-1 flex items-center gap-2">
          <FileSearch className="h-5 w-5 text-cyan-300" />
          <span className="text-sm font-bold text-white">Binary Explorer</span>
        </div>
        <button className="btn btn-sm btn-primary" onClick={() => fileInput.current?.click()} disabled={!!busy}>
          <Upload className="h-3.5 w-3.5" /> Open executable
        </button>
        <input
          ref={fileInput}
          type="file"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) openFile(f);
            e.target.value = '';
          }}
        />
        <select className="input w-auto py-1 text-xs" value="" onChange={(e) => e.target.value && openSample(e.target.value)} aria-label="Open a sample program" disabled={!!busy}>
          <option value="">Sample program…</option>
          {SAMPLES.map((s) => (
            <option key={s.file} value={s.file}>
              {s.label}
            </option>
          ))}
        </select>
        <div className="flex items-center gap-1">
          <button className="btn btn-sm" onClick={() => goHist(-1)} disabled={hist.pos <= 0} title="Back (Alt+←)" aria-label="Back">
            <ArrowLeft className="h-3.5 w-3.5" />
          </button>
          <button className="btn btn-sm" onClick={() => goHist(1)} disabled={hist.pos >= hist.stack.length - 1} title="Forward (Alt+→)" aria-label="Forward">
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
        {opened && (
          <div className="hidden min-w-0 items-center gap-1.5 truncate font-mono text-[11px] text-slate-400 md:flex">
            <span className="truncate text-slate-200">{opened.info.name}</span>
            <span className="chip border-cyan-700/60 text-cyan-300">{opened.info.format}</span>
            <span className="chip border-ink-500 text-slate-300">{opened.info.machine}</span>
            <span className="chip border-ink-500 text-slate-300">{opened.info.kind}</span>
            <span>{(opened.info.size / 1024).toFixed(1)} KB</span>
            <span>· {opened.funcs.length} functions</span>
            <span>· entry {hex(opened.info.entry)}</span>
            {opened.info.stripped && <span className="chip border-amber-600/60 text-amber-300">stripped</span>}
            {patches.length > 0 && <span className="chip border-amber-500/60 text-amber-300">{patches.length} patch{patches.length > 1 ? 'es' : ''}</span>}
          </div>
        )}
        {opened && (
          <button className={`btn btn-sm ${patches.length ? 'btn-primary ml-auto' : 'ml-auto'}`} onClick={exportFile} disabled={exporting || !patches.length} title={patches.length ? 'Download the patched executable' : 'Apply a patch first'}>
            {exporting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />} Export
          </button>
        )}
      </header>

      {error && (
        <div className="flex items-center gap-2 border-b border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-200" role="alert">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" /> {error}
          <button className="ml-auto text-rose-300 hover:text-white" onClick={() => setError(null)} aria-label="Dismiss">
            ×
          </button>
        </div>
      )}

      {!opened ? (
        <Welcome busy={busy} onOpen={() => fileInput.current?.click()} onSample={openSample} />
      ) : (
        <>
          {/* mobile pane switcher */}
          <div className="flex border-b border-ink-700 lg:hidden">
            {(['list', 'asm', 'c'] as const).map((p) => (
              <button key={p} onClick={() => setPane(p)} className={`flex-1 py-1.5 text-xs ${pane === p ? 'border-b-2 border-cyan-400 text-cyan-200' : 'text-slate-400'}`}>
                {p === 'list' ? 'Functions' : p === 'asm' ? 'Assembly' : 'C code'}
              </button>
            ))}
          </div>
          <div className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-[250px_minmax(0,1fr)_minmax(0,1fr)]">
            {/* sidebar */}
            <aside className={`min-h-0 flex-col border-r border-ink-700 ${pane === 'list' ? 'flex' : 'hidden'} lg:flex`}>
              <div className="grid grid-cols-5 border-b border-ink-700 text-[11px]">
                {(
                  [
                    ['funcs', 'Funcs', ListTree],
                    ['imports', 'Imports', Import],
                    ['strings', 'Strings', Quote],
                    ['sections', 'Sects', Layers],
                    ['patches', 'Patches', Wrench],
                  ] as const
                ).map(([k, l, I]) => (
                  <button key={k} onClick={() => setTab(k)} className={`relative flex flex-col items-center gap-0.5 py-1.5 ${tab === k ? 'bg-ink-800 text-cyan-200' : 'text-slate-500 hover:text-slate-200'}`}>
                    <I className="h-3.5 w-3.5" />
                    {l}
                    {k === 'patches' && patches.length > 0 && <span className="absolute right-1 top-0.5 rounded-full bg-amber-500 px-1 text-[9px] font-bold text-ink-950">{patches.length}</span>}
                  </button>
                ))}
              </div>
              {tab !== 'patches' && (
                <div className="flex items-center gap-1.5 border-b border-ink-700 p-2">
                  <Search className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                  <input className="input min-w-0 flex-1 py-1 text-xs" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter…" aria-label="Filter list" />
                </div>
              )}
              {tab === 'funcs' && (
                <label className="flex items-center gap-1.5 border-b border-ink-700 px-2 py-1 text-[11px] text-slate-400">
                  <input type="checkbox" className="accent-cyan-400" checked={hideThunks} onChange={(e) => setHideThunks(e.target.checked)} /> hide import stubs
                </label>
              )}
              <div className="scroll-thin min-h-0 flex-1 overflow-y-auto font-mono text-xs">
                {tab === 'funcs' &&
                  filtered.funcs.map((f) => (
                    <button
                      key={f.addr}
                      onClick={() => {
                        showFunc(f.addr);
                        setPane('c');
                      }}
                      className={`flex w-full items-center gap-2 px-2 py-1 text-left hover:bg-ink-800 ${view?.func.addr === f.addr ? 'bg-cyan-500/15 text-cyan-100' : 'text-slate-300'}`}
                      title={`${f.name} @ ${hex(f.addr)} · ${f.size} bytes · ${f.count} instructions`}
                    >
                      <span className={`w-3 shrink-0 text-[10px] ${f.kind === 'thunk' ? 'text-slate-500' : f.name === 'main' ? 'text-amber-300' : 'text-cyan-400'}`}>{f.kind === 'thunk' ? '→' : 'ƒ'}</span>
                      <span className="min-w-0 flex-1 truncate">{f.name}</span>
                      <span className="shrink-0 text-[10px] text-slate-600">{f.count}</span>
                    </button>
                  ))}
                {tab === 'imports' &&
                  filtered.imports.map((i) => {
                    const thunk = opened.funcs.find((f) => f.thunkOf === i.name);
                    return (
                      <button key={i.slot} disabled={!thunk} onClick={() => thunk && showFunc(thunk.addr)} className="flex w-full items-center gap-2 px-2 py-1 text-left text-slate-300 hover:bg-ink-800 disabled:cursor-default">
                        <span className="min-w-0 flex-1 truncate text-emerald-300">{i.name}</span>
                        <span className="shrink-0 text-[10px] text-slate-600">{hex(i.slot)}</span>
                      </button>
                    );
                  })}
                {tab === 'strings' &&
                  filtered.strings.map((s) => (
                    <div key={s.addr} className="border-b border-ink-800 px-2 py-1" title={`${s.section} @ ${hex(s.addr)}`}>
                      <div className="break-all text-amber-200">{JSON.stringify(s.text)}</div>
                      <div className="text-[10px] text-slate-600">
                        {s.section} {hex(s.addr)}
                      </div>
                    </div>
                  ))}
                {tab === 'sections' && (
                  <table className="w-full text-[11px]">
                    <tbody>
                      {filtered.sections.map((s) => (
                        <tr key={s.name + s.addr} className="border-b border-ink-800">
                          <td className="px-2 py-1 text-slate-200">{s.name || '(none)'}</td>
                          <td className="px-1 text-slate-500">{hex(s.addr)}</td>
                          <td className="px-1 text-right text-slate-500">{s.size}</td>
                          <td className="px-2 text-right">
                            <span className="text-slate-400">r</span>
                            <span className={s.write ? 'text-amber-300' : 'text-slate-700'}>w</span>
                            <span className={s.exec ? 'text-rose-300' : 'text-slate-700'}>x</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
                {tab === 'patches' && (
                  <div className="p-2">
                    {patches.length === 0 ? (
                      <p className="px-1 text-slate-500">
                        No edits yet. Select an instruction in the disassembly and press <kbd className="rounded bg-ink-700 px-1">E</kbd> (or the pencil) to rewrite it, then <span className="text-amber-300">Export</span> the patched file.
                      </p>
                    ) : (
                      <>
                        <div className="mb-2 flex items-center justify-between gap-2">
                          <span className="text-slate-400">
                            {patches.length} patch{patches.length > 1 ? 'es' : ''}
                          </span>
                          <button className="btn btn-sm" onClick={revertAll}>
                            <Undo2 className="h-3 w-3" /> Revert all
                          </button>
                        </div>
                        <div className="space-y-1.5">
                          {patches.map((p) => (
                            <div key={p.id} className="rounded border border-amber-600/40 bg-amber-500/5 p-1.5">
                              <div className="flex items-center justify-between gap-2">
                                <button className="text-cyan-300 hover:underline" onClick={() => showFunc(funcForAddr(p.addr)?.addr ?? p.addr).then(() => jumpLocal(p.addr))}>
                                  {hex(p.addr)}
                                </button>
                                <button className="text-slate-500 hover:text-rose-300" onClick={() => undoPatch(p.id)} title="Undo this patch" aria-label="Undo patch">
                                  <X className="h-3.5 w-3.5" />
                                </button>
                              </div>
                              <div className="mt-0.5 truncate text-slate-200" title={p.parts.join('; ')}>
                                {p.parts.join('; ')}
                              </div>
                              <div className="truncate text-[10px] text-slate-600 line-through" title={p.covered.join('; ')}>
                                {p.covered.join('; ')}
                              </div>
                            </div>
                          ))}
                        </div>
                        <button className="btn btn-sm btn-primary mt-2 w-full justify-center" onClick={exportFile} disabled={exporting}>
                          {exporting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />} Export patched file
                        </button>
                      </>
                    )}
                  </div>
                )}
                {tab === 'funcs' && !filtered.funcs.length && <div className="p-3 text-slate-500">No functions match.</div>}
              </div>
            </aside>

            {/* disassembly */}
            <section className={`min-h-0 flex-col border-r border-ink-700 ${pane === 'asm' ? 'flex' : 'hidden'} lg:flex`}>
              <PaneHeader icon={<Binary className="h-3.5 w-3.5 text-cyan-300" />} title="Disassembly" sub={view ? `${view.func.name} · ${hex(view.func.addr)} · ${view.func.size} bytes · ${view.func.count} instructions` : ''}>
                <button className="btn btn-sm" disabled={sel?.from !== 'asm'} onClick={() => sel?.from === 'asm' && openEditor(sel.addr)} title="Rewrite the selected instruction (E)">
                  <Pencil className="h-3.5 w-3.5" /> Edit
                </button>
                <label className="flex items-center gap-1 text-[11px] text-slate-400">
                  <input type="checkbox" className="accent-cyan-400" checked={showBytes} onChange={(e) => setShowBytes(e.target.checked)} /> bytes
                </label>
              </PaneHeader>
              {view && view.callers.length > 0 && (
                <div className="scroll-thin flex gap-1 overflow-x-auto border-b border-ink-700 px-2 py-1 text-[11px]">
                  <span className="shrink-0 text-slate-500">called from:</span>
                  {Array.from(new Map(view.callers.map((c) => [c.addr, c])).values()).map((c) => (
                    <button key={c.addr} className="shrink-0 font-mono text-amber-200 hover:underline" onClick={() => showFunc(c.addr)}>
                      {c.name}
                    </button>
                  ))}
                </div>
              )}
              <div ref={asmBox} className="scroll-thin relative min-h-0 flex-1 overflow-auto font-mono text-[12px] leading-[19px]" onMouseLeave={() => setHover(null)}>
                {funcBusy && <Busy />}
                {view?.asm.map((l) => (
                  <AsmRow
                    key={l.addr}
                    l={l}
                    showBytes={showBytes}
                    hi={hiAddrs.has(l.addr)}
                    sel={selAddrs.has(l.addr)}
                    weak={!addrLines.has(l.addr)}
                    onHover={() => setHover({ from: 'asm', addr: l.addr })}
                    onClick={() => setSel({ from: 'asm', addr: l.addr })}
                    onEdit={() => openEditor(l.addr)}
                    editing={edit?.addr === l.addr}
                    onTarget={() => {
                      if (l.target === undefined) return;
                      if (funcByAddr.has(l.target) && (l.flow === 'call' || !view.asm.some((x) => x.addr === l.target))) showFunc(l.target);
                      else jumpLocal(l.target);
                    }}
                  />
                ))}
              </div>
              {edit && (
                <EditorPanel
                  src={edit.src}
                  addr={edit.addr}
                  preview={preview}
                  applying={applying}
                  inputRef={editInput}
                  onChange={(src) => setEdit((e) => (e ? { ...e, src } : e))}
                  onApply={applyPatch}
                  onCancel={() => {
                    setEdit(null);
                    setPreview(null);
                  }}
                />
              )}
            </section>

            {/* decompiled C */}
            <section className={`min-h-0 flex-col ${pane === 'c' ? 'flex' : 'hidden'} lg:flex`}>
              <PaneHeader icon={<FileCode2 className="h-3.5 w-3.5 text-amber-300" />} title="Decompiled C" sub={view ? `${view.ms} ms` : ''}>
                {sampleSrc && (
                  <div className="flex overflow-hidden rounded border border-ink-600 text-[11px]">
                    <button className={`px-2 py-0.5 ${rightTab === 'c' ? 'bg-cyan-500/20 text-cyan-100' : 'text-slate-400'}`} onClick={() => setRightTab('c')}>
                      Decompiled
                    </button>
                    <button className={`px-2 py-0.5 ${rightTab === 'src' ? 'bg-cyan-500/20 text-cyan-100' : 'text-slate-400'}`} onClick={() => setRightTab('src')} title="The real source code of the sample, for comparison">
                      Original source
                    </button>
                  </div>
                )}
                <button className="btn btn-sm" onClick={copyC} disabled={!view} title="Copy the decompiled C">
                  {copied ? <Check className="h-3.5 w-3.5 text-emerald-300" /> : <Copy className="h-3.5 w-3.5" />}
                </button>
              </PaneHeader>
              {view && view.c.warnings.length > 0 && rightTab === 'c' && (
                <div className="border-b border-amber-500/30 bg-amber-500/5 px-3 py-1 text-[11px] text-amber-200">
                  {view.c.warnings.map((w, i) => (
                    <div key={i}>⚠ {w}</div>
                  ))}
                </div>
              )}
              <div ref={cBox} className="scroll-thin relative min-h-0 flex-1 overflow-auto py-1 font-mono text-[12.5px] leading-[20px]" onMouseLeave={() => setHover(null)}>
                {funcBusy && <Busy />}
                {rightTab === 'src' && sampleSrc ? (
                  <pre className="whitespace-pre px-3 text-slate-300">{sampleSrc}</pre>
                ) : (
                  view?.c.lines.map((l, i) => (
                    <CRow
                      key={i}
                      i={i}
                      l={l}
                      hi={hiLines.has(i)}
                      sel={selLines.has(i)}
                      onHover={() => setHover({ from: 'c', line: i })}
                      onClick={() => setSel({ from: 'c', line: i })}
                      onFn={(name) => {
                        const f = funcByName.get(name);
                        if (f) showFunc(f.addr);
                      }}
                      isFn={(name) => funcByName.has(name)}
                    />
                  ))
                )}
              </div>
            </section>
          </div>
          <footer className="flex flex-wrap items-center gap-x-4 gap-y-0.5 border-t border-ink-700 px-3 py-1 text-[10.5px] text-slate-500">
            <span className="flex items-center gap-1">
              <ShieldCheck className="h-3 w-3 text-emerald-400" /> Runs entirely in your browser — the file is never uploaded.
            </span>
            <span>Click an instruction or a line of C to see its counterpart · click names to follow calls · Alt+← / Alt+→ to go back/forward.</span>
            <span className="ml-auto">Analysed in {opened.info.ms} ms · {opened.info.callConv === 'win64' ? 'Windows x64' : opened.info.callConv === 'cdecl' ? '32-bit cdecl/stdcall' : 'System V'} calling convention · {opened.info.bits}-bit</span>
          </footer>
        </>
      )}

      {drag && (
        <div className="pointer-events-none absolute inset-0 z-50 grid place-items-center bg-cyan-500/10 backdrop-blur-sm">
          <div className="rounded-2xl border-2 border-dashed border-cyan-400 bg-ink-900/90 px-10 py-8 text-center">
            <Upload className="mx-auto h-8 w-8 text-cyan-300" />
            <div className="mt-2 text-sm font-semibold text-white">Drop the executable to analyse it</div>
          </div>
        </div>
      )}
    </div>
  );
}

function Busy() {
  return (
    <div className="absolute inset-x-0 top-2 z-10 flex justify-center">
      <span className="flex items-center gap-1.5 rounded-full bg-ink-800 px-3 py-1 text-xs text-slate-300 shadow">
        <Loader2 className="h-3.5 w-3.5 animate-spin" /> Decompiling…
      </span>
    </div>
  );
}

function PaneHeader({ icon, title, sub, children }: { icon: React.ReactNode; title: string; sub?: string; children?: React.ReactNode }) {
  return (
    <div className="flex min-h-[34px] items-center gap-2 border-b border-ink-700 bg-ink-900/60 px-3 py-1">
      {icon}
      <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">{title}</span>
      <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-slate-500">{sub}</span>
      {children}
    </div>
  );
}

function AsmRow({ l, showBytes, hi, sel, weak, editing, onHover, onClick, onEdit, onTarget }: { l: AsmLine; showBytes: boolean; hi: boolean; sel: boolean; weak: boolean; editing?: boolean; onHover: () => void; onClick: () => void; onEdit: () => void; onTarget: () => void }) {
  const opsParts = l.targetName ? l.ops.split(l.targetName) : [l.ops];
  return (
    <>
      {l.label && (
        <div className="mt-1 px-3 pt-1 text-[11px] font-semibold text-rose-300" data-label={l.addr}>
          {l.label}:
        </div>
      )}
      <div
        data-addr={l.addr}
        onMouseEnter={onHover}
        onClick={onClick}
        onDoubleClick={onEdit}
        title="Double-click to edit this instruction"
        className={`group flex cursor-pointer gap-3 whitespace-nowrap px-3 ${editing ? 'bg-amber-500/20 ring-1 ring-inset ring-amber-500/60' : sel ? 'bg-cyan-500/25' : hi ? 'bg-cyan-500/10' : 'hover:bg-ink-800/70'}`}
      >
        <span className={`w-[72px] shrink-0 ${sel || hi ? 'text-cyan-300' : 'text-slate-600'}`}>{hex8(l.addr)}</span>
        {showBytes && <span className="w-[150px] shrink-0 truncate text-slate-600">{l.bytes}</span>}
        <span className={`w-[62px] shrink-0 ${FLOW_CLS[l.flow] ?? 'text-sky-300'} ${weak ? 'opacity-70' : ''}`}>{l.mn}</span>
        <span className="text-slate-200">
          {opsParts.map((p, i) => (
            <span key={i}>
              <OpsText s={p} />
              {i < opsParts.length - 1 && (
                <button
                  className="text-amber-200 underline decoration-amber-200/30 underline-offset-2 hover:decoration-amber-200"
                  onClick={(e) => {
                    e.stopPropagation();
                    onTarget();
                  }}
                >
                  {l.targetName}
                </button>
              )}
            </span>
          ))}
        </span>
        {l.comment && <span className="truncate text-slate-500">; {l.comment}</span>}
      </div>
    </>
  );
}

const REG = /\b(r(?:[a-d]x|[sd]i|[sb]p|ip|\d{1,2}[dwb]?)|e(?:[a-d]x|[sd]i|[sb]p)|[a-d][xlh]|[sd]il|[sb]pl|[sd]i|[sb]p|[xyz]mm\d{1,2}|[cdefgs]s)\b/g;
function OpsText({ s }: { s: string }) {
  const out: React.ReactNode[] = [];
  let last = 0;
  const re = new RegExp(`${REG.source}|\\b(0x[0-9a-f]+|\\d+)\\b|(qword|dword|word|byte|xmmword|ymmword|tbyte) ptr`, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(s))) {
    if (m.index > last) out.push(s.slice(last, m.index));
    if (m[1]) out.push(<span key={m.index} className="text-cyan-200">{m[0]}</span>);
    else if (m[2]) out.push(<span key={m.index} className="text-lime-300">{m[0]}</span>);
    else out.push(<span key={m.index} className="text-slate-500">{m[0]}</span>);
    last = m.index + m[0].length;
  }
  if (last < s.length) out.push(s.slice(last));
  return <>{out}</>;
}

function CRow({ i, l, hi, sel, onHover, onClick, onFn, isFn }: { i: number; l: CLine; hi: boolean; sel: boolean; onHover: () => void; onClick: () => void; onFn: (n: string) => void; isFn: (n: string) => boolean }) {
  const mapped = l.addrs.length > 0;
  return (
    <div data-line={i} onMouseEnter={onHover} onClick={onClick} className={`flex cursor-pointer whitespace-pre ${sel ? 'bg-amber-500/20' : hi ? 'bg-amber-500/10' : 'hover:bg-ink-800/60'}`}>
      <span className={`w-10 shrink-0 select-none pr-3 text-right text-[11px] ${mapped ? 'text-slate-600' : 'text-slate-700'}`}>{i + 1}</span>
      <span>
        {'  '.repeat(l.indent)}
        {l.toks.map((t, k) =>
          t.k === 'fn' && isFn(t.s) ? (
            <button
              key={k}
              className={`${TOK.fn} underline decoration-amber-200/20 underline-offset-2 hover:decoration-amber-200`}
              onClick={(e) => {
                e.stopPropagation();
                onFn(t.s);
              }}
            >
              {t.s}
            </button>
          ) : (
            <span key={k} className={TOK[t.k]}>
              {t.s}
            </span>
          ),
        )}
      </span>
    </div>
  );
}

function EditorPanel({ src, addr, preview, applying, inputRef, onChange, onApply, onCancel }: { src: string; addr: number; preview: PreviewResult | null; applying: boolean; inputRef: React.RefObject<HTMLTextAreaElement | null>; onChange: (s: string) => void; onApply: () => void; onCancel: () => void }) {
  const ok = preview?.ok;
  return (
    <div className="border-t border-amber-600/50 bg-ink-900/90 p-2.5">
      <div className="mb-1.5 flex items-center justify-between">
        <span className="flex items-center gap-1.5 text-xs font-semibold text-amber-200">
          <Pencil className="h-3.5 w-3.5" /> Edit instruction at {hex8(addr)}
        </span>
        <button className="text-slate-500 hover:text-white" onClick={onCancel} aria-label="Cancel edit">
          <X className="h-4 w-4" />
        </button>
      </div>
      <textarea
        ref={inputRef}
        value={src}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && ok) {
            e.preventDefault();
            onApply();
          }
        }}
        spellCheck={false}
        rows={Math.min(5, src.split('\n').length + 1)}
        className="input w-full resize-none py-1 font-mono text-[12px] leading-5"
        placeholder="e.g. mov eax, 1 ; ret — separate several instructions with ; or newlines"
        aria-label="Replacement assembly"
      />
      <div className="mt-1.5 min-h-[34px] rounded border border-ink-600/60 bg-ink-950/70 p-1.5 font-mono text-[11px]">
        {!preview ? (
          <span className="text-slate-500">Type x86-64 assembly (Intel syntax). Labels like LAB_00001234 and function names resolve to addresses.</span>
        ) : preview.ok ? (
          <div className="space-y-1">
            <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-emerald-300">
              <span className="text-slate-500">assembles to:</span>
              {preview.parts.map((p, i) => (
                <span key={i} className="text-emerald-200">
                  {p.text}
                  <span className="text-slate-600"> ({p.len}B)</span>
                </span>
              ))}
            </div>
            <div className="text-slate-500">
              overwrites {preview.covered.length} instruction{preview.covered.length === 1 ? '' : 's'}
              {preview.pad > 0 && ` · ${preview.pad} byte${preview.pad === 1 ? '' : 's'} NOP padding`}
            </div>
            {preview.warnings.map((w, i) => (
              <div key={i} className="flex items-start gap-1 text-amber-300">
                <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" /> {w}
              </div>
            ))}
          </div>
        ) : (
          <div className="flex items-start gap-1 text-rose-300">
            <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" /> {preview.error}
          </div>
        )}
      </div>
      <div className="mt-1.5 flex items-center gap-2">
        <button className="btn btn-sm btn-primary" onClick={onApply} disabled={!ok || applying}>
          {applying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CheckCircle2 className="h-3.5 w-3.5" />} Apply patch
        </button>
        <button className="btn btn-sm" onClick={onCancel}>
          Cancel
        </button>
        <span className="ml-auto text-[10px] text-slate-500">Ctrl/⌘+Enter to apply · Esc to cancel</span>
      </div>
    </div>
  );
}

function Welcome({ busy, onOpen, onSample }: { busy: string | null; onOpen: () => void; onSample: (f: string) => void }) {
  return (
    <div className="scroll-thin flex-1 overflow-y-auto">
      <div className="mx-auto max-w-3xl px-4 py-10">
        <div className="rounded-2xl border-2 border-dashed border-ink-500 bg-ink-900/50 p-8 text-center">
          {busy ? (
            <div className="flex flex-col items-center gap-3 text-slate-300">
              <Loader2 className="h-8 w-8 animate-spin text-cyan-300" />
              <div className="text-sm">{busy}</div>
            </div>
          ) : (
            <>
              <Upload className="mx-auto h-10 w-10 text-cyan-300" />
              <h1 className="mt-3 text-xl font-bold text-white">Open an executable to see its machine code as C</h1>
              <p className="mx-auto mt-2 max-w-xl text-sm text-slate-400">Drag a Linux ELF or Windows .exe/.dll (x86, 32- or 64-bit) here, or pick one. Each function is disassembled and decompiled; click an instruction to find the C it became, or a line of C to see its instructions.</p>
              <div className="mt-5 flex flex-wrap justify-center gap-2">
                <button className="btn btn-primary" onClick={onOpen}>
                  <Upload className="h-4 w-4" /> Choose a file
                </button>
                {SAMPLES.map((s) => (
                  <button key={s.file} className="btn" onClick={() => onSample(s.file)}>
                    <Cpu className="h-4 w-4" /> Sample: {s.label}
                  </button>
                ))}
              </div>
            </>
          )}
        </div>
        <div className="mt-6 grid gap-3 text-xs text-slate-400 sm:grid-cols-3">
          <div className="panel p-3">
            <div className="mb-1 font-semibold text-slate-200">What it reads</div>
            ELF32/ELF64 and PE32/PE32+ for x86 and x86-64: sections, symbols, imports (PLT / IAT), strings, jump tables and exception tables.
          </div>
          <div className="panel p-3">
            <div className="mb-1 font-semibold text-slate-200">How accurate</div>
            Disassembly is exact (iced-x86). The C is a reconstruction: names, types and some structure are inferred, and anything it cannot translate is shown as <span className="font-mono">__asm</span>.
          </div>
          <div className="panel p-3">
            <div className="mb-1 font-semibold text-slate-200">Private</div>
            Everything runs locally in a Web Worker in your browser. Nothing is uploaded anywhere.
          </div>
        </div>
      </div>
    </div>
  );
}
