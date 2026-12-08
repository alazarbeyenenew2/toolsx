import { Component, lazy, Suspense, useEffect, useRef, useState, type ReactNode } from 'react'
import { Binary, ClipboardCopy, ClipboardPaste, Copy, Scissors, TextSelect } from 'lucide-react'
import type { EditorInstance } from './MonacoViewer'
import { Button, Spinner } from '@/components/ui'
import { useContextMenu, type MenuAction } from '@/components/ui/ContextMenu'
import { OPS, type Op } from '@/lib/decoder'
import { handleSendShortcut } from '@/lib/sendTo'

// Transforms offered in the "Convert selection" submenu, in order; separators
// start the Encode, Misc and Hash groups.
const CONVERT_IDS = ['b64d', 'b64urld', 'urld', 'htmld', 'hexd', 'b64e', 'b64urle', 'urle', 'urleall', 'htmle', 'hexe', 'rot13', 'smart', 'md5', 'sha1', 'sha256']
const convertLabel = (op: Op) =>
  op.group === 'Decode' ? `${op.label} decode` : op.group === 'Encode' ? `${op.label} encode` : op.group === 'Hash' ? `Hash · ${op.label}` : op.label

// Monaco is large; load it only when a request/response body is shown.
const Monaco = lazy(() => import('./MonacoViewer'))
const MonacoDiff = lazy(() => import('./MonacoDiff'))

/** Keeps a failed editor load (e.g. network change) from blanking the app. */
class EditorBoundary extends Component<{ children: ReactNode; fallback: string }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() {
    return { failed: true }
  }
  render() {
    if (!this.state.failed) return this.props.children
    return (
      <div className="flex h-full flex-col gap-2 p-3 text-[12px] text-muted">
        <p>The editor failed to load. Showing plain text instead.</p>
        <Button size="xs" variant="secondary" className="self-start" onClick={() => location.reload()}>Reload page</Button>
        <pre className="min-h-0 flex-1 overflow-auto whitespace-pre-wrap rounded bg-panel-2 p-2 font-mono text-[11px] text-fg">{this.props.fallback}</pre>
      </div>
    )
  }
}

/** Text to highlight in a CodeView (e.g. the History search). */
export interface TextHighlight {
  text: string
  regex?: boolean
  matchCase?: boolean
}

/**
 * Code editor/viewer. Right-click opens the app's menu: the given `actions`
 * (e.g. Send to Repeater/Comparer) followed by clipboard items.
 */
export function CodeView({ value, language, height = '100%', onChange, actions, onEditor, highlight }: { value: string; language: string; height?: string; onChange?: (v: string) => void; actions?: MenuAction[]; onEditor?: (ed: EditorInstance | null) => void; highlight?: TextHighlight | null }) {
  const menu = useContextMenu()
  const editor = useRef<EditorInstance | null>(null)
  const [ready, setReady] = useState(0)
  const decos = useRef<ReturnType<EditorInstance['createDecorationsCollection']> | null>(null)

  // Highlight every match and scroll to the first one.
  const hlText = highlight?.text ?? ''
  const hlRegex = !!highlight?.regex
  const hlCase = !!highlight?.matchCase
  useEffect(() => {
    const ed = editor.current
    const model = ed?.getModel()
    if (!ed || !model) return
    let ranges: { range: import('monaco-editor').IRange }[] = []
    if (hlText) {
      try { ranges = model.findMatches(hlText, false, hlRegex, hlCase, null, false, 2000) } catch { ranges = [] }
    }
    const next = ranges.map((m) => ({ range: m.range, options: { inlineClassName: 'wsw-search-hit', overviewRuler: { color: '#e5a13a', position: 4 } } }))
    if (!decos.current) decos.current = ed.createDecorationsCollection(next)
    else decos.current.set(next)
    if (ranges[0]) ed.revealRangeInCenterIfOutsideViewport(ranges[0].range)
  }, [hlText, hlRegex, hlCase, value, ready])
  const readOnly = !onChange

  const clipboard = (): MenuAction[] => {
    const ed = editor.current
    const model = ed?.getModel()
    const sel = ed?.getSelection()
    const selected = model && sel && !sel.isEmpty() ? model.getValueInRange(sel) : ''
    const copy = (text: string) => navigator.clipboard?.writeText(text).catch(() => {})
    const items: MenuAction[] = [
      { id: 'wsw.copy', label: 'Copy', icon: <Copy />, disabled: !selected, run: () => copy(selected), separator: !!actions?.length },
      { id: 'wsw.copy.all', label: 'Copy all', icon: <ClipboardCopy />, run: () => copy(ed ? ed.getValue() : value) },
    ]
    if (ed && !readOnly) {
      items.splice(0, 0,
        { id: 'wsw.cut', label: 'Cut', icon: <Scissors />, disabled: !selected, separator: !!actions?.length,
          run: () => { copy(selected); ed.executeEdits('wsw', [{ range: sel!, text: '' }]); ed.focus() } },
      )
      items[1] = { ...items[1], separator: false }
      items.push({
        id: 'wsw.paste', label: 'Paste', icon: <ClipboardPaste />,
        run: () => {
          navigator.clipboard?.readText().then((text) => {
            const range = ed.getSelection()
            if (range) ed.executeEdits('wsw', [{ range, text, forceMoveMarkers: true }])
            ed.focus()
          }).catch(() => {})
        },
      })
    }
    if (ed) {
      items.push({ id: 'wsw.selectall', label: 'Select all', icon: <TextSelect />, run: () => { const m = ed.getModel(); if (m) ed.setSelection(m.getFullModelRange()); ed.focus() } })
    }
    return items
  }

  // "Convert selection" submenu: encode/decode/hash the selected text in place.
  // Only when editable, since it rewrites the selection.
  const convert = (): MenuAction[] => {
    const ed = editor.current
    if (!ed || readOnly) return []
    const model = ed.getModel()
    const sel = ed.getSelection()
    const selected = model && sel && !sel.isEmpty() ? model.getValueInRange(sel) : ''
    const apply = async (op: Op) => {
      const s = ed.getSelection()
      if (!s || s.isEmpty()) return
      const text = ed.getModel()?.getValueInRange(s) ?? ''
      try {
        const out = await op.run(text)
        ed.executeEdits('wsw.convert', [{ range: s, text: out, forceMoveMarkers: true }])
        ed.focus()
      } catch { /* leave the selection unchanged on error */ }
    }
    const children: MenuAction[] = []
    for (const id of CONVERT_IDS) {
      const op = OPS.find((o) => o.id === id)
      if (!op) continue
      const sep = (op.id === 'b64e' || op.id === 'rot13' || op.id === 'md5') && children.length > 0
      children.push({ id: 'wsw.conv.' + op.id, label: convertLabel(op), disabled: !selected, run: () => void apply(op), separator: sep })
    }
    return [{ id: 'wsw.convert', label: 'Convert selection', icon: <Binary />, disabled: !selected, separator: true, children }]
  }

  return (
    <div className="h-full" onKeyDownCapture={(e) => handleSendShortcut(e, actions)} onContextMenu={(e) => menu.open(e, [...(actions ?? []), ...convert(), ...clipboard()])}>
      <EditorBoundary fallback={value}>
        <Suspense fallback={<div className="flex h-full items-center justify-center"><Spinner /></div>}>
          <Monaco value={value} language={language} height={height} onChange={onChange} onEditor={(ed) => { editor.current = ed; decos.current = null; setReady((n) => n + 1); onEditor?.(ed) }} />
        </Suspense>
      </EditorBoundary>
      {menu.element}
    </div>
  )
}

/** Side-by-side (or inline) diff of two texts. */
export function DiffView({ original, modified, language, sideBySide = true }: { original: string; modified: string; language: string; sideBySide?: boolean }) {
  return (
    <EditorBoundary fallback={`--- A\n${original}\n\n+++ B\n${modified}`}>
      <Suspense fallback={<div className="flex h-full items-center justify-center"><Spinner /></div>}>
        <MonacoDiff original={original} modified={modified} language={language} sideBySide={sideBySide} />
      </Suspense>
    </EditorBoundary>
  )
}
