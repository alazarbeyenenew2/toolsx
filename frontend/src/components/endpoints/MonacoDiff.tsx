import { DiffEditor } from '@monaco-editor/react'
// Shares Monaco setup (local bundle, workers, theme) with the viewer.
import './MonacoViewer'

export default function MonacoDiff({ original, modified, language, sideBySide }: {
  original: string
  modified: string
  language: string
  sideBySide: boolean
}) {
  return (
    <DiffEditor
      height="100%"
      original={original}
      modified={modified}
      language={language}
      theme="wsw-dark"
      options={{
        readOnly: true,
        originalEditable: false,
        renderSideBySide: sideBySide,
        minimap: { enabled: false },
        fontSize: 12,
        fontFamily: 'JetBrains Mono, ui-monospace, Menlo, monospace',
        scrollBeyondLastLine: false,
        wordWrap: 'on',
        diffWordWrap: 'on',
        automaticLayout: true,
        links: false,
        ignoreTrimWhitespace: false,
        renderOverviewRuler: true,
      }}
    />
  )
}
