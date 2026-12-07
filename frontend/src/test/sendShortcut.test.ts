import { describe, expect, it, vi } from 'vitest'
import type React from 'react'
import { handleSendShortcut } from '@/lib/sendTo'
import type { MenuAction } from '@/components/ui/ContextMenu'

const key = (k: string, mods: Partial<React.KeyboardEvent> = {}) => {
  const ev = { key: k, ctrlKey: true, shiftKey: false, altKey: false, metaKey: false, repeat: false, preventDefault: vi.fn(), stopPropagation: vi.fn(), ...mods }
  return ev as unknown as React.KeyboardEvent & { preventDefault: ReturnType<typeof vi.fn> }
}

const actions = () => {
  const rep = vi.fn()
  const intr = vi.fn()
  const list: MenuAction[] = [
    { id: 'wsw.send.repeater', label: 'Send to Repeater', run: rep },
    { id: 'wsw.send.intruder', label: 'Send to Intruder', run: intr },
  ]
  return { list, rep, intr }
}

describe('handleSendShortcut', () => {
  it('Ctrl+R sends to Repeater and blocks the browser reload', () => {
    const { list, rep, intr } = actions()
    const ev = key('r')
    expect(handleSendShortcut(ev, list)).toBe(true)
    expect(rep).toHaveBeenCalledOnce()
    expect(intr).not.toHaveBeenCalled()
    expect(ev.preventDefault).toHaveBeenCalled()
  })

  it('Ctrl+I sends to Intruder (also with caps lock)', () => {
    const { list, intr } = actions()
    expect(handleSendShortcut(key('I'), () => list)).toBe(true)
    expect(intr).toHaveBeenCalledOnce()
  })

  it('ignores other keys, modifiers, repeats and missing or disabled actions', () => {
    const { list, rep } = actions()
    expect(handleSendShortcut(key('r', { ctrlKey: false }), list)).toBe(false)
    expect(handleSendShortcut(key('r', { shiftKey: true }), list)).toBe(false)
    expect(handleSendShortcut(key('r', { repeat: true }), list)).toBe(false)
    expect(handleSendShortcut(key('x'), list)).toBe(false)
    expect(handleSendShortcut(key('r'), undefined)).toBe(false)
    expect(handleSendShortcut(key('i'), [list[0]])).toBe(false)
    expect(handleSendShortcut(key('r'), [{ ...list[0], disabled: true }])).toBe(false)
    expect(rep).not.toHaveBeenCalled()
  })
})
