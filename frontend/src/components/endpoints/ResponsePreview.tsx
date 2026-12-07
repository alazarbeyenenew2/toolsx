import { useMemo, useState } from 'react'
import { Eye, ShieldAlert } from 'lucide-react'
import { EmptyState, Select } from '@/components/ui'

/** Content types we can usefully render as a page. */
export function isPreviewable(contentType: string | null | undefined): boolean {
  const ct = (contentType ?? '').toLowerCase()
  return ct.includes('html') || ct.includes('xml') || ct.includes('svg')
}

type Mode = 'safe' | 'resources' | 'scripts'

const CSP: Record<Mode, string> = {
  // No scripts, no network at all — renders inline markup/styles only.
  safe: "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; form-action 'none'; base-uri *",
  // Load styles/images/fonts from the live site, still no scripts.
  resources: "default-src 'none'; script-src 'none'; connect-src 'none'; style-src 'unsafe-inline' https: http:; img-src data: https: http:; font-src data: https: http:; media-src data: https: http:; form-action 'none'; base-uri *",
  // Run the captured page (needed for SPAs). Scripts run in an opaque sandbox
  // origin and cannot reach this tool; resources load from the live site.
  scripts: "default-src https: http: data: blob: 'unsafe-inline' 'unsafe-eval'; img-src https: http: data: blob:; style-src https: http: 'unsafe-inline'; font-src https: http: data:; connect-src https: http:; base-uri *",
}

/** Injects a CSP (and, when resources load, a <base> so relative URLs resolve
 *  to the original page) without executing anything in the host app. */
function buildDoc(body: string, mode: Mode, url: string | null | undefined): string {
  const head: string[] = [`<meta http-equiv="Content-Security-Policy" content="${CSP[mode]}">`]
  if (mode !== 'safe' && url) head.unshift(`<base href="${url.replace(/"/g, '%22')}">`)
  const inject = head.join('')
  if (/<head[^>]*>/i.test(body)) return body.replace(/<head[^>]*>/i, (m) => `${m}${inject}`)
  return `<!doctype html><head>${inject}</head>${body}`
}

/** Renders a stored HTML response in a locked-down sandboxed iframe. By default
 *  no scripts run and no requests leave; stronger modes are opt-in. */
export function ResponsePreview({ body, contentType, url }: { body: string | null | undefined; contentType: string | null | undefined; url?: string | null }) {
  const [mode, setMode] = useState<Mode>('safe')
  const srcDoc = useMemo(() => (body ? buildDoc(body, mode, url) : ''), [body, mode, url])
  // allow-same-origin is deliberately omitted so scripts get an opaque origin.
  const sandbox = mode === 'scripts' ? 'allow-scripts allow-forms allow-popups' : ''

  if (!isPreviewable(contentType)) return <EmptyState icon={<Eye />} title="Not previewable">Only HTML, XML and SVG responses can be rendered. Use the Response tab to read the raw body.</EmptyState>
  if (!body) return <EmptyState icon={<Eye />} title="No body stored">Nothing to render — the response body was not kept.</EmptyState>

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center gap-3 border-b border-line bg-panel-2 px-3 py-1.5 text-[11px] text-muted">
        <span className="flex items-center gap-1.5 text-faint">
          <ShieldAlert className="size-3.5" />
          {mode === 'scripts' ? 'Runs the captured page · sandboxed (no access to this app)' : 'Scripts disabled · sandboxed'}
        </span>
        <label className="ml-auto flex items-center gap-1.5">
          <span>Render</span>
          <Select className="h-7 w-48 text-[11px]" value={mode} onChange={(e) => setMode(e.target.value as Mode)} aria-label="Preview render mode">
            <option value="safe">Safe — no scripts or network</option>
            <option value="resources">Load images &amp; styles</option>
            <option value="scripts">Run scripts (for SPAs)</option>
          </Select>
        </label>
      </div>
      {mode === 'scripts' && (
        <p className="border-b border-line bg-warn/10 px-3 py-1 text-[11px] text-warn">
          This executes the captured page’s JavaScript and loads resources from the live site.
        </p>
      )}
      <div className="min-h-0 flex-1 overflow-hidden bg-white">
        <iframe
          key={mode}
          title="Response preview"
          sandbox={sandbox}
          referrerPolicy="no-referrer"
          srcDoc={srcDoc}
          className="h-full w-full border-0"
        />
      </div>
    </div>
  )
}
