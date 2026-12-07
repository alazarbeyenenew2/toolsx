import { useCallback } from 'react'
import { Crosshair, Diff, FlaskConical, Repeat } from 'lucide-react'
import { useAppStore, type CompareSide } from '@/store/app'
import { useSendToIntruder, useSendToRepeater } from '@/lib/queries'
import type { MenuAction } from '@/components/ui/ContextMenu'
import type { ComparePart } from '@/lib/compare'
import type { RepeaterCreate } from '@/lib/types'
import type { IntruderCreate } from '@/lib/intruderTypes'

type Lazy<T> = T | (() => T | Promise<T>)
const resolve = async <T,>(v: Lazy<T>): Promise<T> => (typeof v === 'function' ? (v as () => T | Promise<T>)() : v)

export interface SendSource {
  /** How to create the Repeater tab; omit to hide the item. */
  repeater?: Lazy<RepeaterCreate>
  /** What to put on a Comparer side; omit to hide the items. */
  compare?: Lazy<CompareSide>
  /** How to create an Intruder attack; omit to hide the item. */
  intruder?: Lazy<IntruderCreate>
  /** Part Comparer should show (e.g. 'request' for a bare request). */
  part?: ComparePart
}

const SHORTCUTS: Record<string, string> = { r: 'wsw.send.repeater', i: 'wsw.send.intruder' }

/**
 * Ctrl+R sends to Repeater and Ctrl+I to Intruder, using the same actions the
 * right-click menu offers. Returns true when the key was handled; the event is
 * then stopped so the browser does not reload and Monaco does not see it.
 */
export function handleSendShortcut(e: React.KeyboardEvent, actions: MenuAction[] | (() => MenuAction[]) | undefined): boolean {
  if (!e.ctrlKey || e.shiftKey || e.altKey || e.metaKey || e.repeat) return false
  const id = SHORTCUTS[e.key.toLowerCase()]
  if (!id || !actions) return false
  const action = (typeof actions === 'function' ? actions() : actions).find((a) => a.id === id)
  if (!action?.run || action.disabled) return false
  e.preventDefault()
  e.stopPropagation()
  action.run()
  return true
}

/** Builds the "Send to Repeater / Comparer" right-click actions. */
export function useSendActions() {
  const projectId = useAppStore((s) => s.projectId)
  const setComparer = useAppStore((s) => s.setComparer)
  const notify = useAppStore((s) => s.notify)
  const openTestDraft = useAppStore((s) => s.openTestDraft)
  const toRepeater = useSendToRepeater()
  const toIntruder = useSendToIntruder()

  const sendToComparer = useCallback(async (target: 'a' | 'b', src: SendSource) => {
    try {
      const side = await resolve(src.compare!)
      const cur = useAppStore.getState().comparer[projectId]
      // A bare request has no response to diff: switch to the request view.
      const part = src.part ?? (cur?.part === 'request' && side.item?.run.status ? 'response' : undefined)
      setComparer(projectId, { [target]: side, ...(part ? { part } : {}) })
      notify({ text: `Sent to Comparer as ${target.toUpperCase()}`, tone: 'ok', action: { label: 'Open Comparer', to: '/comparer' } })
    } catch (e) {
      notify({ text: `Send to Comparer failed: ${(e as Error).message}`, tone: 'bad' })
    }
  }, [projectId, setComparer, notify])

  const sendToRepeater = useCallback(async (src: SendSource) => {
    try {
      await toRepeater.mutateAsync(await resolve(src.repeater!))
    } catch (e) {
      notify({ text: `Send to Repeater failed: ${(e as Error).message}`, tone: 'bad' })
    }
  }, [toRepeater, notify])

  const sendToIntruder = useCallback(async (src: SendSource) => {
    try {
      await toIntruder.mutateAsync(await resolve(src.intruder!))
    } catch (e) {
      notify({ text: `Send to Intruder failed: ${(e as Error).message}`, tone: 'bad' })
    }
  }, [toIntruder, notify])

  const sendToTestbench = useCallback(async (src: SendSource) => {
    try {
      const c = await resolve(src.intruder!)
      const label = c.name || (c.raw ? c.raw.split('\n')[0] : 'Selected request')
      openTestDraft({
        label,
        base: { raw: c.raw, from_history: c.from_history, from_endpoint: c.from_endpoint, from_intercept: c.from_intercept, from_repeater_run: c.from_repeater_run },
      })
    } catch (e) {
      notify({ text: `Send to Testbench failed: ${(e as Error).message}`, tone: 'bad' })
    }
  }, [openTestDraft, notify])

  return useCallback((src: SendSource): MenuAction[] => {
    const items: MenuAction[] = []
    if (src.repeater) items.push({ id: 'wsw.send.repeater', label: 'Send to Repeater', icon: <Repeat />, shortcut: 'Ctrl+R', run: () => void sendToRepeater(src) })
    if (src.intruder) items.push({ id: 'wsw.send.intruder', label: 'Send to Intruder', icon: <Crosshair />, shortcut: 'Ctrl+I', run: () => void sendToIntruder(src) })
    if (src.intruder) items.push({ id: 'wsw.send.testbench', label: 'Send to Testbench…', icon: <FlaskConical />, run: () => void sendToTestbench(src) })
    if (src.compare) {
      items.push(
        { id: 'wsw.send.compare.a', label: 'Send to Comparer (A)', icon: <Diff />, run: () => void sendToComparer('a', src), separator: items.length > 0 },
        { id: 'wsw.send.compare.b', label: 'Send to Comparer (B)', icon: <Diff />, run: () => void sendToComparer('b', src) },
      )
    }
    return items
  }, [sendToRepeater, sendToIntruder, sendToTestbench, sendToComparer])
}
