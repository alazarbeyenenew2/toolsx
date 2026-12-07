import { useEffect, useRef } from 'react'
import Editor, { loader } from '@monaco-editor/react'
import * as monaco from 'monaco-editor'
import EditorWorker from 'monaco-editor/editor/editor.worker?worker'
import JsonWorker from 'monaco-editor/language/json/json.worker?worker'
import CssWorker from 'monaco-editor/language/css/css.worker?worker'
import HtmlWorker from 'monaco-editor/language/html/html.worker?worker'
import TsWorker from 'monaco-editor/language/typescript/ts.worker?worker'

// Bundle Monaco locally instead of loading it from a CDN: the workbench
// must work offline and must not leak which pages are being inspected.
// Language features (folding, symbols) need their own workers.
self.MonacoEnvironment = {
  getWorker: (_id: string, label: string) => {
    switch (label) {
      case 'json': return new JsonWorker()
      case 'css': case 'scss': case 'less': return new CssWorker()
      case 'html': case 'handlebars': case 'razor': return new HtmlWorker()
      case 'typescript': case 'javascript': return new TsWorker()
      default: return new EditorWorker()
    }
  },
}
loader.config({ monaco })

monaco.editor.defineTheme('wsw-dark', {
  base: 'vs-dark',
  inherit: true,
  rules: [],
  colors: {
    'editor.background': '#0b0e12',
    'editor.lineHighlightBackground': '#141820',
    'editorLineNumber.foreground': '#3a4250',
    'editorGutter.background': '#0b0e12',
  },
})

export type EditorInstance = monaco.editor.IStandaloneCodeEditor

/**
 * Monaco's own context menu is disabled: right-click opens the app's menu
 * (Send to Repeater/Comparer + clipboard), handled by CodeView.
 */
export default function MonacoViewer({ value, language, height, onChange, onEditor }: { value: string; language: string; height: string; onChange?: (v: string) => void; onEditor?: (ed: EditorInstance | null) => void }) {
  const readOnly = !onChange
  const cb = useRef(onEditor)
  cb.current = onEditor
  useEffect(() => () => cb.current?.(null), [])

  return (
    <Editor
      onMount={(ed) => cb.current?.(ed)}
      height={height}
      value={value}
      language={language}
      theme="wsw-dark"
      onChange={(v) => onChange?.(v ?? '')}
      options={{
        readOnly,
        domReadOnly: readOnly,
        contextmenu: false,
        minimap: { enabled: false },
        fontSize: 12,
        fontFamily: 'JetBrains Mono, ui-monospace, Menlo, monospace',
        scrollBeyondLastLine: false,
        wordWrap: 'on',
        renderLineHighlight: 'none',
        automaticLayout: true,
        links: false, // never make crawled content clickable
      }}
    />
  )
}
