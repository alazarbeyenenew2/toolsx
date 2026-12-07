import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { cn } from '@/lib/utils'

export interface MenuAction {
  id: string
  label: string
  icon?: ReactNode
  /** Action to run on click. Omit when the item only opens a submenu. */
  run?: () => void
  disabled?: boolean
  /** Draw a separator above this item. */
  separator?: boolean
  /** Nested items; when present the item opens a submenu on hover/click. */
  children?: MenuAction[]
  /** Keyboard shortcut hint shown on the right, e.g. "Ctrl+R". */
  shortcut?: string
}

interface OpenMenu { x: number; y: number; items: MenuAction[] }

/**
 * Right-click menu. `open` ignores events another handler already took
 * (Monaco shows its own menu, with these actions added to it).
 */
export function useContextMenu() {
  const [menu, setMenu] = useState<OpenMenu | null>(null)
  const open = useCallback((e: React.MouseEvent, items: MenuAction[]) => {
    if (e.defaultPrevented || !items.length) return
    e.preventDefault()
    e.stopPropagation()
    setMenu({ x: e.clientX, y: e.clientY, items })
  }, [])
  const close = useCallback(() => setMenu(null), [])
  const element = menu ? <MenuPopup menu={menu} onClose={close} /> : null
  return { open, close, element }
}

/** Wraps children (without affecting layout) and opens `items` on right-click. */
export function ContextMenuArea({ items, children, className = 'contents' }: { items: MenuAction[]; children: ReactNode; className?: string }) {
  const { open, element } = useContextMenu()
  return (
    <div className={className} onContextMenu={(e) => open(e, items)}>
      {children}
      {element}
    </div>
  )
}

function MenuPopup({ menu, onClose }: { menu: OpenMenu; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState({ x: menu.x, y: menu.y })

  // Keep the menu inside the viewport.
  useLayoutEffect(() => {
    const r = ref.current?.getBoundingClientRect()
    if (!r) return
    setPos({
      x: Math.max(4, Math.min(menu.x, window.innerWidth - r.width - 4)),
      y: Math.max(4, Math.min(menu.y, window.innerHeight - r.height - 4)),
    })
    ref.current?.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus()
  }, [menu])

  useEffect(() => {
    const down = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) onClose() }
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('mousedown', down, true)
    window.addEventListener('keydown', key)
    window.addEventListener('blur', onClose)
    window.addEventListener('resize', onClose)
    window.addEventListener('scroll', onClose, true)
    return () => {
      window.removeEventListener('mousedown', down, true)
      window.removeEventListener('keydown', key)
      window.removeEventListener('blur', onClose)
      window.removeEventListener('resize', onClose)
      window.removeEventListener('scroll', onClose, true)
    }
  }, [onClose])

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
    e.preventDefault()
    const btns = Array.from(ref.current?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)') ?? [])
    const i = btns.indexOf(document.activeElement as HTMLButtonElement)
    btns[(i + (e.key === 'ArrowDown' ? 1 : -1) + btns.length) % btns.length]?.focus()
  }

  const flipLeft = menu.x > window.innerWidth / 2
  return createPortal(
    <div ref={ref} role="menu" onKeyDown={onKeyDown} onContextMenu={(e) => e.preventDefault()}
      className="fixed z-[100] min-w-48 rounded-md border border-line-strong bg-elevated py-1 text-[12px] shadow-xl shadow-black/50"
      style={{ left: pos.x, top: pos.y }}>
      {menu.items.map((it) => (
        <div key={it.id}>
          {it.separator && <div className="my-1 h-px bg-line-strong" />}
          <MenuItem item={it} onClose={onClose} flipLeft={flipLeft} />
        </div>
      ))}
    </div>,
    document.body,
  )
}

const itemCls = cn('flex h-7 w-full items-center gap-2 px-2.5 text-left text-fg outline-none',
  'hover:bg-accent/15 focus:bg-accent/15 disabled:cursor-default disabled:text-faint disabled:hover:bg-transparent',
  '[&_svg]:size-3.5 [&_svg]:text-muted')

function MenuItem({ item, onClose, flipLeft }: { item: MenuAction; onClose: () => void; flipLeft: boolean }) {
  const [subOpen, setSubOpen] = useState(false)
  if (item.children?.length) {
    return (
      <div className="relative" onMouseEnter={() => setSubOpen(true)} onMouseLeave={() => setSubOpen(false)}>
        <button role="menuitem" aria-haspopup="menu" aria-expanded={subOpen} disabled={item.disabled}
          onClick={() => setSubOpen((o) => !o)} className={itemCls}>
          {item.icon}
          <span className="flex-1">{item.label}</span>
          <span className="text-faint">{flipLeft ? '‹' : '›'}</span>
        </button>
        {subOpen && (
          <div role="menu" className={cn('absolute top-0 z-[101] min-w-44 rounded-md border border-line-strong bg-elevated py-1 shadow-xl shadow-black/50',
            flipLeft ? 'right-full mr-0.5' : 'left-full ml-0.5')}>
            {item.children.map((c) => (
              <div key={c.id}>
                {c.separator && <div className="my-1 h-px bg-line-strong" />}
                <button role="menuitem" disabled={c.disabled} onClick={() => { onClose(); c.run?.() }} className={itemCls}>
                  {c.icon}{c.label}
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    )
  }
  return (
    <button role="menuitem" disabled={item.disabled} onClick={() => { onClose(); item.run?.() }} className={itemCls}>
      {item.icon}
      <span className="flex-1">{item.label}</span>
      {item.shortcut && <kbd className="pl-4 font-sans text-[11px] text-faint">{item.shortcut}</kbd>}
    </button>
  )
}
