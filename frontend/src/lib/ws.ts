import { useEffect, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useAppStore } from '@/store/app'
import type { WsEvent } from './types'

/**
 * Subscribes to the project's real-time event stream. Events update the
 * zustand store directly; inventory queries are invalidated at most every
 * 1.5 s so the endpoint table stays live without hammering the API.
 */
export function useProjectEvents(projectId: string) {
  const token = useAppStore((s) => s.token)
  const ingest = useAppStore((s) => s.ingest)
  const setWsState = useAppStore((s) => s.setWsState)
  const qc = useQueryClient()
  const dirty = useRef({ endpoints: false, scans: false, history: false, intruder: '' as string, netmap: new Set<string>(), subdomain: new Set<string>() })

  useEffect(() => {
    if (!projectId || !token) return
    let ws: WebSocket | null = null
    let closed = false
    let retry = 0
    let timer: ReturnType<typeof setTimeout> | undefined

    const connect = () => {
      setWsState('connecting')
      const proto = location.protocol === 'https:' ? 'wss' : 'ws'
      ws = new WebSocket(`${proto}://${location.host}/api/v1/ws?project_id=${encodeURIComponent(projectId)}`, ['wsw.v1', `bearer.${token}`])
      ws.onopen = () => {
        retry = 0
        setWsState('open')
      }
      ws.onmessage = (msg) => {
        let e: WsEvent
        try {
          e = JSON.parse(msg.data as string)
        } catch {
          return
        }
        ingest(e)
        if (e.event.startsWith('endpoint.')) dirty.current.endpoints = true
        if (e.event.startsWith('scan.') && e.event !== 'scan.progress') dirty.current.scans = true
        if (e.event === 'proxy.history.new') dirty.current.history = true
        if (e.event.startsWith('proxy.intercept')) {
          // Interception must feel immediate: refresh right away.
          qc.invalidateQueries({ queryKey: ['intercepts'] })
          qc.invalidateQueries({ queryKey: ['proxy-status'] })
        }
        if (e.event.startsWith('netmap.')) {
          dirty.current.netmap.add(e.scan_id ?? '')
          if (e.event === 'netmap.status') qc.invalidateQueries({ queryKey: ['netmap', projectId] })
        }
        if (e.event.startsWith('subdomain.')) {
          dirty.current.subdomain.add(e.scan_id ?? '')
          if (e.event === 'subdomain.status') qc.invalidateQueries({ queryKey: ['subdomains', projectId] })
        }
        if (e.event === 'proxy.status') qc.invalidateQueries({ queryKey: ['proxy-status'] })
        if (e.event.startsWith('intruder.')) {
          const d = (e.data ?? {}) as Record<string, unknown>
          const attackId = String(d.attack_id ?? '')
          if (attackId) {
            useAppStore.getState().setIntruderLive(attackId, {
              status: String(d.status ?? useAppStore.getState().intruderLive[attackId]?.status ?? 'running'),
              total: Number(d.total ?? 0), sent: Number(d.sent ?? 0), errors: Number(d.errors ?? 0),
            })
            dirty.current.intruder = attackId
            if (e.event === 'intruder.status') {
              // State changes (finished, paused…) refresh the attack list now.
              qc.invalidateQueries({ queryKey: ['intruder', projectId] })
            }
          }
        }
      }
      ws.onclose = () => {
        setWsState('closed')
        if (closed) return
        retry = Math.min(retry + 1, 6)
        timer = setTimeout(connect, 500 * 2 ** retry)
      }
    }
    connect()

    const flush = setInterval(() => {
      if (dirty.current.endpoints) {
        dirty.current.endpoints = false
        qc.invalidateQueries({ queryKey: ['endpoints', projectId] })
        qc.invalidateQueries({ queryKey: ['facets', projectId] })
      }
      if (dirty.current.history) {
        dirty.current.history = false
        qc.invalidateQueries({ queryKey: ['history', projectId] })
        qc.invalidateQueries({ queryKey: ['proxy-status'] })
      }
      if (dirty.current.scans) {
        dirty.current.scans = false
        qc.invalidateQueries({ queryKey: ['scans', projectId] })
        qc.invalidateQueries({ queryKey: ['targets', projectId] })
        qc.invalidateQueries({ queryKey: ['scan'] })
        qc.invalidateQueries({ queryKey: ['projects'] })
      }
      if (dirty.current.netmap.size) {
        for (const id of dirty.current.netmap) if (id) qc.invalidateQueries({ queryKey: ['netmap-scan', id] })
        dirty.current.netmap.clear()
        qc.invalidateQueries({ queryKey: ['netmap', projectId] })
      }
      if (dirty.current.subdomain.size) {
        for (const id of dirty.current.subdomain) if (id) qc.invalidateQueries({ queryKey: ['subdomain-scan', id] })
        dirty.current.subdomain.clear()
        qc.invalidateQueries({ queryKey: ['subdomains', projectId] })
      }
      if (dirty.current.intruder) {
        const attackId = dirty.current.intruder
        dirty.current.intruder = ''
        qc.invalidateQueries({ queryKey: ['intruder-results', attackId] })
        qc.invalidateQueries({ queryKey: ['intruder-attack', attackId] })
      }
    }, 1000)

    return () => {
      closed = true
      clearInterval(flush)
      if (timer) clearTimeout(timer)
      ws?.close()
      setWsState('idle')
    }
  }, [projectId, token, ingest, setWsState, qc])
}
