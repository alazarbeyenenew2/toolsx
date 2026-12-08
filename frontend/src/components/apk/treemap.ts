import type { ApkPkgNode } from '@/lib/types'

export interface TreeRect {
  node: ApkPkgNode
  x: number
  y: number
  w: number
  h: number
}

// Squarified treemap (Bruls, Huizing & van Wijk). Lays children of one node
// into the given rectangle, giving each an area proportional to its class
// count while keeping rectangles close to square for readability.
export function squarify(children: ApkPkgNode[], x: number, y: number, w: number, h: number): TreeRect[] {
  const items = children.filter((c) => c.total > 0)
  if (!items.length || w <= 0 || h <= 0) return []
  const totalValue = items.reduce((s, c) => s + c.total, 0)
  const totalArea = w * h
  const scaled = items.map((node) => ({ node, area: (node.total / totalValue) * totalArea }))

  const out: TreeRect[] = []
  let rect = { x, y, w, h }
  let row: typeof scaled = []

  const worst = (r: typeof scaled, side: number) => {
    const areas = r.map((it) => it.area)
    const sum = areas.reduce((a, b) => a + b, 0)
    const max = Math.max(...areas)
    const min = Math.min(...areas)
    const s2 = side * side
    return Math.max((s2 * max) / (sum * sum), (sum * sum) / (s2 * min))
  }

  const layoutRow = (r: typeof scaled) => {
    const side = Math.min(rect.w, rect.h)
    const sum = r.reduce((a, b) => a + b.area, 0)
    const thick = sum / side
    let pos = 0
    for (const it of r) {
      const len = it.area / thick
      if (rect.w >= rect.h) {
        out.push({ node: it.node, x: rect.x, y: rect.y + pos, w: thick, h: len })
      } else {
        out.push({ node: it.node, x: rect.x + pos, y: rect.y, w: len, h: thick })
      }
      pos += len
    }
    if (rect.w >= rect.h) {
      rect = { x: rect.x + thick, y: rect.y, w: rect.w - thick, h: rect.h }
    } else {
      rect = { x: rect.x, y: rect.y + thick, w: rect.w, h: rect.h - thick }
    }
  }

  for (const item of scaled) {
    const side = Math.min(rect.w, rect.h)
    const next = [...row, item]
    if (row.length === 0 || worst(next, side) <= worst(row, side)) {
      row = next
    } else {
      layoutRow(row)
      row = [item]
    }
  }
  if (row.length) layoutRow(row)
  return out
}
