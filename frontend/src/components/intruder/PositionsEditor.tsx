import { useCallback, useEffect, useRef } from 'react'
import { Eraser, SquareDashedMousePointer, Wand2 } from 'lucide-react'
import { CodeView } from '@/components/endpoints/CodeView'
import type { EditorInstance } from '@/components/endpoints/MonacoViewer'
import { Button, Select } from '@/components/ui'
import { ATTACK_LABELS, autoMark, clearMarkers, countMarkers, wrapMarker } from '@/lib/intruder'
import type { AttackType } from '@/lib/intruderTypes'

interface Props {
  raw: string
  onRaw: (v: string) => void
  attack: AttackType
  onAttack: (a: AttackType) => void
  positions: number
  disabled?: boolean
}

/** Raw request editor with §payload position§ markers and attack-type picker. */
export function PositionsEditor({ raw, onRaw, attack, onAttack, positions, disabled }: Props) {
  const edRef = useRef<EditorInstance | null>(null)
  const decoRef = useRef<ReturnType<EditorInstance['createDecorationsCollection']> | null>(null)

  // Highlight the text between each marker pair.
  const refreshDecorations = useCallback(() => {
    const ed = edRef.current
    const model = ed?.getModel()
    if (!ed || !model) return
    const text = model.getValue()
    const decos: Parameters<EditorInstance['createDecorationsCollection']>[0] = []
    let from = -1
    for (let i = 0; i < text.length; i++) {
      if (text[i] !== '§') continue
      if (from < 0) { from = i } else {
        const a = model.getPositionAt(from)
        const b = model.getPositionAt(i + 1)
        decos.push({
          range: { startLineNumber: a.lineNumber, startColumn: a.column, endLineNumber: b.lineNumber, endColumn: b.column },
          options: { inlineClassName: 'wsw-marker' },
        })
        from = -1
      }
    }
    if (!decoRef.current) decoRef.current = ed.createDecorationsCollection(decos)
    else decoRef.current.set(decos)
  }, [])

  useEffect(() => { refreshDecorations() }, [raw, refreshDecorations])

  const addMarker = () => {
    const ed = edRef.current
    const model = ed?.getModel()
    const sel = ed?.getSelection()
    if (!ed || !model) return
    const text = model.getValue()
    const start = sel ? model.getOffsetAt({ lineNumber: sel.startLineNumber, column: sel.startColumn }) : text.length
    const end = sel ? model.getOffsetAt({ lineNumber: sel.endLineNumber, column: sel.endColumn }) : text.length
    onRaw(wrapMarker(text, start, end).text)
    ed.focus()
  }

  const editorActions = [
    { id: 'wsw.intruder.mark', label: 'Add payload position §…§', run: addMarker },
    { id: 'wsw.intruder.clear', label: 'Clear payload positions', run: () => onRaw(clearMarkers(raw)), disabled: countMarkers(raw) === 0 },
  ]

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-panel px-3 py-1.5">
        <Button size="xs" variant="secondary" onClick={addMarker} disabled={disabled} title="Wrap the selection (or insert at the cursor) in § markers">
          <SquareDashedMousePointer /> Add §
        </Button>
        <Button size="xs" variant="ghost" onClick={() => onRaw(autoMark(raw))} disabled={disabled} title="Mark query, body and JSON values automatically">
          <Wand2 /> Auto
        </Button>
        <Button size="xs" variant="ghost" onClick={() => onRaw(clearMarkers(raw))} disabled={disabled || countMarkers(raw) === 0} title="Remove all markers">
          <Eraser /> Clear
        </Button>
        <span className="ml-1 text-[11px] text-muted">{positions} position{positions === 1 ? '' : 's'}</span>
        <div className="ml-auto flex items-center gap-2">
          <span className="text-[10.5px] uppercase tracking-wider text-faint">Attack</span>
          <Select className="h-7 w-40 text-[11.5px]" value={attack} onChange={(e) => onAttack(e.target.value as AttackType)} disabled={disabled} aria-label="Attack type">
            {Object.entries(ATTACK_LABELS).map(([v, { label }]) => <option key={v} value={v}>{label}</option>)}
          </Select>
        </div>
      </div>
      <p className="border-b border-line bg-panel-2 px-3 py-1 text-[11px] text-faint">{ATTACK_LABELS[attack].hint}</p>
      <div className="min-h-0 flex-1">
        <CodeView value={raw} language="plaintext" onChange={disabled ? undefined : onRaw} onEditor={(ed) => { edRef.current = ed }} actions={editorActions} />
      </div>
    </div>
  )
}
