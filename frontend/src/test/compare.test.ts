import { describe, expect, it } from 'vitest'
import { compareText, lineDiffStats } from '@/lib/compare'
import type { RepeaterRun } from '@/lib/types'

function run(p: Partial<RepeaterRun>): RepeaterRun {
  return {
    id: 'r', tab_id: 't', raw_request: 'GET http://x/ HTTP/1.1\r\nA: 1\r\n\r\n', final_url: '', redirects: 0, status: 200,
    response_headers: {}, response_size: 0, duration_ms: 0, error: '', endpoint_id: null, created_at: '', ...p,
  }
}

describe('lineDiffStats', () => {
  it('detects identical inputs', () => {
    expect(lineDiffStats('a\nb', 'a\nb')).toMatchObject({ identical: true, added: 0, removed: 0, unchanged: 2 })
    expect(lineDiffStats('', '')).toMatchObject({ identical: true, unchanged: 0 })
  })

  it('counts minimal line edits', () => {
    expect(lineDiffStats('a\nb\nc', 'a\nX\nc')).toMatchObject({ added: 1, removed: 1, unchanged: 2, identical: false, approximate: false })
    expect(lineDiffStats('a\nb', 'a\nb\nc\nd')).toMatchObject({ added: 2, removed: 0, unchanged: 2 })
    expect(lineDiffStats('x\na\ny\nb', 'a\nb')).toMatchObject({ added: 0, removed: 2, unchanged: 2 })
    // Reordering: LCS keeps the longest common subsequence.
    expect(lineDiffStats('1\n2\n3\n4', '4\n1\n2\n3')).toMatchObject({ added: 1, removed: 1, unchanged: 3 })
  })

  it('falls back to an approximation for huge inputs', () => {
    const a = Array.from({ length: 15000 }, (_, i) => `line ${i}`).join('\n')
    const b = Array.from({ length: 15000 }, (_, i) => (i % 2 ? `line ${i}` : `changed ${i}`)).join('\n')
    const s = lineDiffStats(a, b)
    expect(s.approximate).toBe(true)
    expect(s.added).toBe(7500)
    expect(s.removed).toBe(7500)
  })
})

describe('compareText', () => {
  const a = run({
    status: 200,
    response_headers: { 'Content-Type': ['application/json'], Date: ['Mon'], 'X-Request-Id': ['abc'], 'X-Role': ['user'] },
    response_body: { encoding: 'text', data: '{"b":1,"a":[1,2]}', truncated: false },
  })

  it('builds a full response with sorted headers and pretty JSON', () => {
    const t = compareText(a, { part: 'response', ignoreVolatile: false, prettyJson: true })
    expect(t.split('\n').slice(0, 5)).toEqual(['HTTP 200', 'Content-Type: application/json', 'Date: Mon', 'X-Request-Id: abc', 'X-Role: user'])
    expect(t).toContain('"a": [\n    1,')
  })

  it('drops volatile headers when asked', () => {
    const t = compareText(a, { part: 'headers', ignoreVolatile: true, prettyJson: true })
    expect(t).toBe('Content-Type: application/json\nX-Role: user')
  })

  it('keeps raw JSON when pretty printing is off, and handles requests and errors', () => {
    expect(compareText(a, { part: 'body', ignoreVolatile: true, prettyJson: false })).toBe('{"b":1,"a":[1,2]}')
    expect(compareText(a, { part: 'request', ignoreVolatile: true, prettyJson: true })).toBe('GET http://x/ HTTP/1.1\nA: 1\n\n')
    const failed = run({ status: null, error: 'timeout' })
    expect(compareText(failed, { part: 'response', ignoreVolatile: true, prettyJson: true }).startsWith('No response: timeout')).toBe(true)
  })

  it('makes volatile-only differences disappear', () => {
    const b = run({ ...a, response_headers: { ...a.response_headers, Date: ['Tue'], 'X-Request-Id': ['xyz'] } })
    const o = { part: 'response' as const, ignoreVolatile: true, prettyJson: true }
    expect(lineDiffStats(compareText(a, o), compareText(b, o)).identical).toBe(true)
    expect(lineDiffStats(compareText(a, { ...o, ignoreVolatile: false }), compareText(b, { ...o, ignoreVolatile: false })).identical).toBe(false)
  })
})
