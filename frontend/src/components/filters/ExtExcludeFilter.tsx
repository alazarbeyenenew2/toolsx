import { useEffect, useRef, useState } from 'react'
import { ChevronDown, FileX } from 'lucide-react'
import { Button, Input } from '@/components/ui'
import { cn } from '@/lib/utils'

/** Preset groups of file extensions to hide. Extensions are stored without the
 *  leading dot, matching the backend's ext_exclude parameter. */
export const EXT_GROUPS: { label: string; exts: string[] }[] = [
  { label: 'Images', exts: ['png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'ico', 'bmp', 'avif'] },
  { label: 'CSS', exts: ['css'] },
  { label: 'JavaScript', exts: ['js', 'mjs', 'jsx'] },
  { label: 'Fonts', exts: ['woff', 'woff2', 'ttf', 'otf', 'eot'] },
  { label: 'Source maps', exts: ['map'] },
  { label: 'Media', exts: ['mp4', 'webm', 'mp3', 'wav', 'ogg', 'avi', 'mov', 'm4a'] },
  { label: 'Documents', exts: ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx'] },
  { label: 'Archives', exts: ['zip', 'gz', 'tar', 'rar', '7z'] },
]
const ALL_GROUP_EXTS = new Set(EXT_GROUPS.flatMap((g) => g.exts))

const parse = (v: string): string[] => {
  const seen = new Set<string>()
  for (const p of v.split(',')) {
    const e = p.trim().replace(/^\./, '').toLowerCase()
    if (e) seen.add(e)
  }
  return [...seen]
}
const serialize = (exts: string[]) => exts.join(', ')

/** Exclude-by-extension picker: preset checkboxes plus a custom field. `value`
 *  and `onChange` carry the combined comma-separated extension list. */
export function ExtExcludeFilter({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [open, setOpen] = useState(false)
  const [customText, setCustomText] = useState('')
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const onDoc = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', onDoc)
    return () => document.removeEventListener('mousedown', onDoc)
  }, [open])

  const set = new Set(parse(value))
  const groupOn = (g: typeof EXT_GROUPS[number]) => g.exts.every((e) => set.has(e))
  const other = [...set].filter((e) => !ALL_GROUP_EXTS.has(e))
  const activeGroups = EXT_GROUPS.filter(groupOn).length

  const toggleGroup = (g: typeof EXT_GROUPS[number]) => {
    const next = new Set(set)
    if (groupOn(g)) g.exts.forEach((e) => next.delete(e))
    else g.exts.forEach((e) => next.add(e))
    onChange(serialize([...next]))
  }
  const setOther = (text: string) => {
    setCustomText(text)
    const kept = EXT_GROUPS.filter(groupOn).flatMap((g) => g.exts)
    onChange(serialize([...new Set([...kept, ...parse(text)])]))
  }

  const openPanel = () => { setCustomText(other.join(', ')); setOpen((o) => !o) }
  const count = activeGroups + other.length
  return (
    <div className="relative" ref={ref}>
      <button type="button" onClick={openPanel} aria-expanded={open}
        className={cn('flex h-7 items-center gap-1 rounded border px-2 text-[11.5px]',
          count ? 'border-accent/50 bg-accent/15 text-accent' : 'border-line-strong text-muted hover:text-fg')}>
        <FileX className="size-3.5" /> Exclude types{count ? ` (${count})` : ''} <ChevronDown className={cn('size-3 transition-transform', open && 'rotate-180')} />
      </button>
      {open && (
        <div className="absolute left-0 top-8 z-30 w-60 rounded-md border border-line-strong bg-panel p-2 shadow-xl">
          <div className="grid grid-cols-2 gap-1">
            {EXT_GROUPS.map((g) => (
              <label key={g.label} className="flex cursor-pointer items-center gap-1.5 rounded px-1 py-0.5 text-[11.5px] text-muted hover:bg-panel-2" title={g.exts.join(', ')}>
                <input type="checkbox" className="accent-accent" checked={groupOn(g)} onChange={() => toggleGroup(g)} />
                {g.label}
              </label>
            ))}
          </div>
          <div className="mt-2 flex flex-col gap-1 border-t border-line pt-2">
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-faint">Other extensions</span>
            <Input className="h-7 font-mono text-[11.5px]" placeholder="e.g. php, aspx" value={customText}
              onChange={(e) => setOther(e.target.value)} aria-label="Other extensions to exclude" />
          </div>
          {count > 0 && <Button size="xs" variant="ghost" className="mt-1 w-full" onClick={() => { setCustomText(''); onChange('') }}>Clear excluded types</Button>}
        </div>
      )}
    </div>
  )
}
