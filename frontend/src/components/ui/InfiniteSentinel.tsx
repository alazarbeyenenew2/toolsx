import { useEffect, useRef } from 'react'
import { Spinner } from '@/components/ui'

/** A bottom sentinel that calls onLoadMore when scrolled into view, so a
 *  list grows with infinite scroll instead of pagination. Pass the scroll
 *  container as `root` so it works inside overflow panes. */
export function InfiniteSentinel({
  hasMore,
  loading,
  onLoadMore,
  root,
}: {
  hasMore: boolean
  loading: boolean
  onLoadMore: () => void
  root?: HTMLElement | null
}) {
  const ref = useRef<HTMLDivElement>(null)
  const cb = useRef(onLoadMore)
  cb.current = onLoadMore

  useEffect(() => {
    const el = ref.current
    if (!el || !hasMore) return
    const io = new IntersectionObserver(
      (entries) => { if (entries[0]?.isIntersecting) cb.current() },
      { root: root ?? null, rootMargin: '400px 0px' },
    )
    io.observe(el)
    return () => io.disconnect()
  }, [hasMore, loading, root])

  if (!hasMore && !loading) return null
  return (
    <div ref={ref} className="flex h-10 items-center justify-center text-[11px] text-faint">
      {loading ? <Spinner /> : hasMore ? 'Scroll for more…' : null}
    </div>
  )
}
