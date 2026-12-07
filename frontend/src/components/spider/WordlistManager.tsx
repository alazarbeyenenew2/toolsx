import { useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { FileUp, Trash2 } from 'lucide-react'
import { api } from '@/lib/api'
import { Button, Dialog, Field, Input, Textarea } from '@/components/ui'
import { formatBytes, formatNumber } from '@/lib/utils'
import type { Wordlist, WordlistImport } from '@/lib/types'

/** Import (file or paste) and delete wordlists. */
export function WordlistDialog({ open, onOpenChange, wordlists, onImported }: {
  open: boolean
  onOpenChange: (o: boolean) => void
  wordlists: Wordlist[]
  onImported: (w: Wordlist) => void
}) {
  const qc = useQueryClient()
  const fileRef = useRef<HTMLInputElement>(null)
  const [name, setName] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [text, setText] = useState('')
  const [result, setResult] = useState<WordlistImport | null>(null)

  const imp = useMutation({
    mutationFn: () => (file ? api.importWordlistFile(name.trim(), file) : api.importWordlistText(name.trim(), text)),
    onSuccess: (r) => {
      setResult(r)
      setFile(null)
      setText('')
      setName('')
      if (fileRef.current) fileRef.current.value = ''
      qc.invalidateQueries({ queryKey: ['wordlists'] })
      onImported(r.wordlist)
    },
  })
  const del = useMutation({
    mutationFn: api.deleteWordlist,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['wordlists'] }),
  })

  const canSubmit = (file || text.trim()) && (name.trim() || file)

  return (
    <Dialog open={open} onOpenChange={(o) => { onOpenChange(o); if (!o) setResult(null) }} title="Wordlists"
      description="Import a list of paths (one per line, # comments allowed). Entries are requested relative to the scan target; absolute URLs and ../ are rejected.">
      <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); imp.mutate() }}>
        <Field label="Name" hint={file ? 'Defaults to the file name' : undefined}>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="common-paths" maxLength={200} />
        </Field>
        <Field label="File (.txt, max 10 MB, 200k entries)">
          <input ref={fileRef} type="file" accept=".txt,.lst,.list,text/plain" aria-label="Wordlist file"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="text-[12px] text-muted file:mr-3 file:h-7 file:rounded-md file:border file:border-line-strong file:bg-elevated file:px-2.5 file:text-[12px] file:text-fg" />
        </Field>
        {!file && (
          <Field label="…or paste entries">
            <Textarea rows={5} value={text} onChange={(e) => setText(e.target.value)} placeholder={'admin/\nbackup\n.git/HEAD\napi/v1/'} />
          </Field>
        )}
        {imp.error && <p className="text-[12px] text-bad" role="alert">{imp.error.message}</p>}
        {result && (
          <p className="rounded-md border border-ok/30 bg-ok/10 px-2.5 py-1.5 text-[12px] text-ok">
            Imported “{result.wordlist.name}”: {formatNumber(result.wordlist.entry_count)} entries
            {result.import.duplicates ? `, ${formatNumber(result.import.duplicates)} duplicates removed` : ''}
            {result.import.skipped ? `, ${formatNumber(result.import.skipped)} invalid lines skipped` : ''}
            {result.import.truncated ? ' (truncated at the entry limit)' : ''}.
          </p>
        )}
        <div className="flex justify-end">
          <Button type="submit" disabled={!canSubmit} loading={imp.isPending}><FileUp /> Import</Button>
        </div>
      </form>

      {wordlists.length > 0 && (
        <div className="mt-3 border-t border-line pt-3">
          <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted">Stored wordlists</h4>
          <ul className="max-h-48 overflow-auto">
            {wordlists.map((w) => (
              <li key={w.id} className="flex items-center gap-2 border-b border-line/60 py-1 text-[12px]">
                <span className="truncate">{w.name}</span>
                <span className="ml-auto shrink-0 font-mono text-[11px] text-faint">{formatNumber(w.entry_count)} · {formatBytes(w.size_bytes)}</span>
                <Button variant="ghost" size="icon" className="h-6 w-6 text-bad" aria-label={`Delete ${w.name}`}
                  disabled={del.isPending} onClick={() => del.mutate(w.id)}>
                  <Trash2 />
                </Button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Dialog>
  )
}
