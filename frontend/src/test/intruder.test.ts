import { describe, expect, it } from 'vitest'
import { autoMark, clearMarkers, countMarkers, estimateTotal, markersBalanced, setSize, wrapMarker } from '@/lib/intruder'

describe('intruder markers', () => {
  it('counts and balances markers', () => {
    expect(countMarkers('a=§1§&b=§2§')).toBe(2)
    expect(markersBalanced('a=§1§')).toBe(true)
    expect(markersBalanced('a=§1')).toBe(false)
  })

  it('wraps a selection', () => {
    const { text, caret } = wrapMarker('id=5', 3, 4)
    expect(text).toBe('id=§5§')
    expect(caret).toBe(6)
  })

  it('clears markers', () => {
    expect(clearMarkers('a=§1§&b=§2§')).toBe('a=1&b=2')
  })

  it('auto-marks query values', () => {
    const out = autoMark('GET /search?q=hello&p=1 HTTP/1.1\n\n')
    expect(countMarkers(out)).toBe(2)
    expect(out).toContain('q=§hello§')
    expect(markersBalanced(out)).toBe(true)
  })
})

describe('intruder estimates', () => {
  it('sizes number and charset sets', () => {
    expect(setSize({ kind: 'numbers', from: '1', to: '10', step: '1' })).toBe(10)
    expect(setSize({ kind: 'charset', charset: 'ab', min_len: 1, max_len: 2 })).toBe(6)
    expect(setSize({ kind: 'list', items: ['a', 'b', 'c'] })).toBe(3)
    expect(setSize({ kind: 'wordlist' })).toBeNull()
  })

  it('estimates totals per attack type', () => {
    const num = { kind: 'numbers' as const, from: '1', to: '10', step: '1' }
    const list = { kind: 'list' as const, items: ['a', 'b'] }
    expect(estimateTotal('sniper', 2, [num])).toBe(20)
    expect(estimateTotal('battering_ram', 3, [num])).toBe(10)
    expect(estimateTotal('cluster_bomb', 2, [num, list])).toBe(20)
    expect(estimateTotal('pitchfork', 2, [num, list])).toBe(2)
  })
})
