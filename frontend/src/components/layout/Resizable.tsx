import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { cn } from '@/lib/utils'

const KEY = 'wsw.size.'
const clamp = (v: number, min: number, max: number) => Math.min(max, Math.max(min, v))

/** A size (px or %) that survives reloads, stored per section id. */
export function usePersistentSize(id: string, initial: number, min: number, max: number) {
  const [size, setSize] = useState(() => {
    try {
      const v = Number(localStorage.getItem(KEY + id))
      return v > 0 ? clamp(v, min, max) : initial
    } catch {
      return initial
    }
  })
  // Write once the drag settles, not on every pointer move.
  useEffect(() => {
    const t = setTimeout(() => {
      try {
        if (size === initial) localStorage.removeItem(KEY + id)
        else localStorage.setItem(KEY + id, String(Math.round(size * 10) / 10))
      } catch { /* storage unavailable */ }
    }, 250)
    return () => clearTimeout(t)
  }, [id, size, initial])
  const set = useCallback((v: number) => setSize(clamp(v, min, max)), [min, max])
  const reset = useCallback(() => setSize(initial), [initial])
  return [size, set, reset] as const
}

export function useMediaQuery(query: string) {
  const [match, setMatch] = useState(() => typeof window !== 'undefined' && !!window.matchMedia?.(query).matches)
  useEffect(() => {
    const m = window.matchMedia?.(query)
    if (!m) return
    const h = () => setMatch(m.matches)
    h()
    m.addEventListener('change', h)
    return () => m.removeEventListener('change', h)
  }, [query])
  return match
}

export type Direction = 'horizontal' | 'vertical'

interface HandleProps {
  /** horizontal = panes side by side (drag left/right). */
  direction: Direction
  size: number
  onSize: (v: number) => void
  onReset?: () => void
  min: number
  max: number
  /** Pixels per size unit (1 for px; container/100 for %). */
  pxPerUnit?: () => number
  /** Dragging towards the start grows the pane (pane sits after the handle). */
  invert?: boolean
  label?: string
  className?: string
}

/**
 * A 1px divider with a wider invisible grab area. Drag to resize,
 * double-click to reset, arrow keys when focused.
 */
export function ResizeHandle({ direction, size, onSize, onReset, min, max, pxPerUnit = () => 1, invert, label = 'Resize', className }: HandleProps) {
  const start = useRef<{ pos: number; size: number; ppu: number } | null>(null)
  const [dragging, setDragging] = useState(false)
  const horizontal = direction === 'horizontal'

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return
    e.preventDefault()
    e.currentTarget.setPointerCapture(e.pointerId)
    start.current = { pos: horizontal ? e.clientX : e.clientY, size, ppu: pxPerUnit() || 1 }
    setDragging(true)
  }
  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const s = start.current
    if (!s) return
    const delta = ((horizontal ? e.clientX : e.clientY) - s.pos) / s.ppu
    onSize(s.size + (invert ? -delta : delta))
  }
  const end = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!start.current) return
    start.current = null
    setDragging(false)
    if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId)
  }

  // While dragging, keep the resize cursor and stop text selection everywhere.
  useEffect(() => {
    if (!dragging) return
    const b = document.body.style
    const prev = [b.cursor, b.userSelect]
    b.cursor = horizontal ? 'col-resize' : 'row-resize'
    b.userSelect = 'none'
    return () => { [b.cursor, b.userSelect] = prev }
  }, [dragging, horizontal])

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const step = (e.shiftKey ? 5 : 1) * (max - min > 200 ? 16 : 2)
    const dec = horizontal ? 'ArrowLeft' : 'ArrowUp'
    const inc = horizontal ? 'ArrowRight' : 'ArrowDown'
    if (e.key === dec || e.key === inc) {
      e.preventDefault()
      const d = (e.key === inc ? step : -step) * (invert ? -1 : 1)
      onSize(size + d)
    } else if (e.key === 'Home') { e.preventDefault(); onSize(min) }
    else if (e.key === 'End') { e.preventDefault(); onSize(max) }
    else if (e.key === 'Enter' && onReset) { e.preventDefault(); onReset() }
  }

  return (
    <div
      role="separator"
      aria-orientation={horizontal ? 'vertical' : 'horizontal'}
      aria-label={label}
      aria-valuenow={Math.round(size)}
      aria-valuemin={min}
      aria-valuemax={max}
      tabIndex={0}
      title="Drag to resize · double-click to reset"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={end}
      onPointerCancel={end}
      onDoubleClick={onReset}
      onKeyDown={onKeyDown}
      className={cn(
        'group relative z-20 shrink-0 bg-line transition-colors focus-visible:outline-none',
        horizontal ? 'w-px cursor-col-resize' : 'h-px cursor-row-resize',
        dragging ? 'bg-accent' : 'hover:bg-accent/70 focus-visible:bg-accent',
        className,
      )}
    >
      {/* wider invisible grab area */}
      <span className={cn('absolute', horizontal ? 'inset-y-0 -left-[3px] -right-[3px]' : 'inset-x-0 -top-[3px] -bottom-[3px]')} />
    </div>
  )
}

interface SplitPaneProps {
  /** Storage key for the size. */
  id: string
  direction?: Direction
  /** Size of the sized pane, in `unit`. */
  initial?: number
  min?: number
  max?: number
  unit?: '%' | 'px'
  /** Which pane has the explicit size; the other fills the rest. */
  sized?: 'first' | 'second'
  className?: string
  firstClassName?: string
  secondClassName?: string
  /** The second pane may be absent (e.g. no row selected). */
  children: [ReactNode, ReactNode]
}

/** Two panes with a draggable divider between them. */
export function SplitPane({
  id, direction = 'horizontal', initial = 50, min = 15, max = 85, unit = '%', sized = 'first',
  className, firstClassName, secondClassName, children,
}: SplitPaneProps) {
  const ref = useRef<HTMLDivElement>(null)
  const [size, setSize, reset] = usePersistentSize(id, initial, min, max)
  const horizontal = direction === 'horizontal'
  const [a, b] = children
  const showB = b !== null && b !== undefined && b !== false

  const pane = 'flex min-h-0 min-w-0 flex-col overflow-hidden'
  const sizedStyle = { flex: `0 0 ${size}${unit}` }
  const pxPerUnit = () => {
    if (unit === 'px') return 1
    const r = ref.current?.getBoundingClientRect()
    return ((horizontal ? r?.width : r?.height) ?? 100) / 100
  }

  return (
    <div ref={ref} className={cn('flex min-h-0 min-w-0', horizontal ? 'flex-row' : 'flex-col', className)}>
      <div className={cn(pane, firstClassName, !showB || sized === 'second' ? 'flex-1' : '')}
        style={showB && sized === 'first' ? sizedStyle : undefined}>
        {a}
      </div>
      {showB && (
        <>
          <ResizeHandle direction={direction} size={size} onSize={setSize} onReset={reset} min={min} max={max}
            pxPerUnit={pxPerUnit} invert={sized === 'second'} />
          <div className={cn(pane, secondClassName, sized === 'first' ? 'flex-1' : '')} style={sized === 'second' ? sizedStyle : undefined}>
            {b}
          </div>
        </>
      )}
    </div>
  )
}
