/** Messages between the Binary Explorer page and its worker. */
import type { CLine } from './print';
import type { Flow } from './analyze';

export interface FuncSummary {
  addr: number;
  name: string;
  kind: 'func' | 'thunk';
  size: number;
  count: number;
  thunkOf?: string;
}

export interface AsmLine {
  addr: number;
  bytes: string;
  mn: string;
  ops: string;
  comment?: string;
  target?: number;
  targetName?: string;
  flow: Flow;
  label?: string;
}

export interface FileInfo {
  name: string;
  size: number;
  format: 'ELF' | 'PE';
  machine: string;
  bits: 32 | 64;
  kind: string;
  entry: number;
  imageBase: number;
  callConv: 'sysv' | 'win64' | 'cdecl';
  warnings: string[];
  ms: number;
  stripped: boolean;
}

export interface FuncView {
  func: FuncSummary;
  asm: AsmLine[];
  c: { lines: CLine[]; addrLines: [number, number[]][]; weakLines: [number, number][]; warnings: string[]; text: string };
  callers: { addr: number; name: string; site: number }[];
  ms: number;
}

export interface PatchSummary {
  id: number;
  addr: number;
  source: string;
  parts: string[];
  covered: string[];
  bytes: string; // hex of the written bytes
}

export interface PreviewResult {
  ok: boolean;
  error?: string;
  parts: { addr: number; len: number; text: string }[];
  covered: { addr: number; len: number; text: string }[];
  pad: number;
  warnings: string[];
}

export type WorkerRequest =
  | { type: 'open'; id: number; bytes: ArrayBuffer; name: string }
  | { type: 'func'; id: number; addr: number }
  | { type: 'preview'; id: number; addr: number; source: string }
  | { type: 'apply'; id: number; addr: number; source: string }
  | { type: 'undo'; id: number; patchId: number }
  | { type: 'undoAll'; id: number }
  | { type: 'export'; id: number };

export type WorkerResponse =
  | { type: 'progress'; id: number; text: string }
  | {
      type: 'opened';
      id: number;
      info: FileInfo;
      sections: { name: string; addr: number; size: number; exec: boolean; write: boolean }[];
      imports: { slot: number; name: string }[];
      strings: { addr: number; text: string; section: string }[];
      funcs: FuncSummary[];
      initial: number | null;
    }
  | { type: 'func'; id: number; view: FuncView }
  | { type: 'preview'; id: number; result: PreviewResult }
  | { type: 'patched'; id: number; view: FuncView; patches: PatchSummary[]; funcs: FuncSummary[] }
  | { type: 'exported'; id: number; bytes: ArrayBuffer; name: string }
  | { type: 'error'; id: number; message: string };
