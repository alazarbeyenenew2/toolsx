import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle, Boxes, CheckCircle2, ChevronRight, CircleDashed, Copy, Download, FileArchive, FileDigit, Fingerprint,
  KeyRound, Layers, Link2, Lock, Radar, Radio, RefreshCw, Search, ShieldAlert, Smartphone, Terminal, Trash2, Upload,
} from 'lucide-react'
import { PageHeader, NoProject } from '@/pages/common'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorState, Spinner, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui'
import { CodeView } from '@/components/endpoints/CodeView'
import { useContextMenu } from '@/components/ui/ContextMenu'
import { useSendActions } from '@/lib/sendTo'
import { useApkAnalysis, useApkCorrelation, useApkList, useDeleteApk, useUploadApk } from '@/lib/queries'
import { useAppStore } from '@/store/app'
import { api } from '@/lib/api'
import { cn, formatBytes } from '@/lib/utils'
import { squarify, type TreeRect } from '@/components/apk/treemap'
import type { ApkComponent, ApkCorrelation, ApkPkgNode, ApkResult } from '@/lib/types'
import { scriptsFor } from '@/components/apk/frida'

export function ApkPage() {
  const projectId = useAppStore((s) => s.projectId)
  const list = useApkList(projectId)
  const upload = useUploadApk(projectId)
  const del = useDeleteApk(projectId)
  const [selected, setSelected] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)

  if (!projectId) return <NoProject />

  const analyses = list.data?.items ?? []
  const jadx = list.data?.jadx ?? false
  const activeId = selected || analyses[0]?.id || ''

  const pick = (f: File | undefined) => {
    if (!f) return
    upload.mutate(f, { onSuccess: (a) => setSelected(a.id) })
    if (fileRef.current) fileRef.current.value = ''
  }

  return (
    <div className="flex h-full flex-col">
      <PageHeader
        title="APK Analyzer"
        subtitle="Static reverse engineering of Android packages — manifest, components, certificate, DEX map, endpoints and secrets."
        actions={
          <>
            <input ref={fileRef} type="file" accept=".apk,application/vnd.android.package-archive" className="hidden"
              onChange={(e) => pick(e.target.files?.[0])} />
            <Button onClick={() => fileRef.current?.click()} disabled={upload.isPending}>
              {upload.isPending ? <Spinner className="size-3.5" /> : <Upload />} Analyze APK
            </Button>
          </>
        }
      />

      {analyses.length > 1 && (
        <div className="flex items-center gap-1.5 overflow-x-auto border-b border-line bg-panel px-3 py-1.5">
          {analyses.map((a) => (
            <button key={a.id} onClick={() => setSelected(a.id)}
              className={cn('flex shrink-0 items-center gap-1.5 rounded px-2 py-1 text-[11.5px]',
                a.id === activeId ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-elevated')}>
              <FileArchive className="size-3.5" /> {a.file_name}
            </button>
          ))}
        </div>
      )}

      <div className="min-h-0 flex-1 overflow-hidden">
        {list.isLoading ? (
          <div className="p-6"><Spinner /></div>
        ) : list.error ? (
          <div className="p-6"><ErrorState error={list.error} /></div>
        ) : !activeId ? (
          <div className="grid h-full place-items-center p-6">
            <Dropzone busy={upload.isPending} onFile={pick} jadx={jadx} />
          </div>
        ) : (
          <AnalysisView id={activeId} jadx={jadx} onDelete={() => { del.mutate(activeId); setSelected('') }} />
        )}
      </div>
    </div>
  )
}

function Dropzone({ onFile, busy, jadx }: { onFile: (f: File | undefined) => void; busy: boolean; jadx: boolean }) {
  const [over, setOver] = useState(false)
  return (
    <label
      onDragOver={(e) => { e.preventDefault(); setOver(true) }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => { e.preventDefault(); setOver(false); onFile(e.dataTransfer.files?.[0]) }}
      className={cn('flex w-[min(560px,90vw)] cursor-pointer flex-col items-center gap-3 rounded-xl border-2 border-dashed p-10 text-center transition-colors',
        over ? 'border-accent bg-accent/5' : 'border-line-strong hover:border-accent/50')}>
      <input type="file" accept=".apk" className="hidden" onChange={(e) => onFile(e.target.files?.[0])} />
      <div className="grid size-12 place-items-center rounded-full bg-accent/10 text-accent">
        {busy ? <Spinner /> : <Smartphone className="size-6" />}
      </div>
      <div>
        <p className="text-[13px] font-medium text-fg">Drop an .apk here, or click to choose</p>
        <p className="mt-1 text-[12px] text-muted">
          Parsed locally: manifest, permissions, exported components, deep links, signing certificate,
          DEX package map, embedded URLs and likely secrets. {jadx ? 'Java source view is enabled.' : 'Install jadx on the server for Java source.'}
        </p>
      </div>
    </label>
  )
}

function AnalysisView({ id, jadx, onDelete }: { id: string; jadx: boolean; onDelete: () => void }) {
  const q = useApkAnalysis(id)
  if (q.isLoading) return <div className="p-6"><Spinner /></div>
  if (q.error) return <div className="p-6"><ErrorState error={q.error} /></div>
  const analysis = q.data?.analysis
  const res = analysis?.result
  if (!analysis || !res) return <div className="p-6"><EmptyState title="No result" /></div>

  return (
    <Tabs defaultValue="overview" className="flex h-full flex-col">
      <div className="flex items-center gap-3 border-b border-line bg-panel px-3">
        <TabsList className="border-0 bg-transparent">
          <TabsTrigger value="overview"><ShieldAlert className="mr-1 size-3.5" /> Attack surface</TabsTrigger>
          <TabsTrigger value="packages"><Boxes className="mr-1 size-3.5" /> Package map</TabsTrigger>
          <TabsTrigger value="endpoints"><Link2 className="mr-1 size-3.5" /> Endpoints &amp; secrets</TabsTrigger>
          <TabsTrigger value="strings"><Search className="mr-1 size-3.5" /> Strings</TabsTrigger>
          <TabsTrigger value="components"><Radio className="mr-1 size-3.5" /> Components</TabsTrigger>
          <TabsTrigger value="dynamic"><Radar className="mr-1 size-3.5" /> Dynamic</TabsTrigger>
        </TabsList>
        <div className="ml-auto flex items-center gap-2 text-[11px] text-faint">
          <span className="font-mono">{formatBytes(analysis.size_bytes)}</span>
          <span title={analysis.sha256} className="font-mono">sha256:{analysis.sha256.slice(0, 10)}…</span>
          <Button variant="ghost" size="icon" title="Delete analysis" onClick={onDelete}><Trash2 /></Button>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        <TabsContent value="overview" className="m-0 h-full"><Overview res={res} /></TabsContent>
        <TabsContent value="packages" className="m-0 h-full"><Packages res={res} analysisId={id} jadx={jadx} /></TabsContent>
        <TabsContent value="endpoints" className="m-0 h-full"><EndpointsSecrets res={res} /></TabsContent>
        <TabsContent value="strings" className="m-0 h-full"><Strings res={res} /></TabsContent>
        <TabsContent value="components" className="m-0 h-full"><Components res={res} /></TabsContent>
        <TabsContent value="dynamic" className="m-0 h-full"><Dynamic res={res} analysisId={id} /></TabsContent>
      </div>
    </Tabs>
  )
}

// --- Attack surface --------------------------------------------------------

function Flag({ on, label, bad }: { on: boolean; label: string; bad: boolean }) {
  return <Badge tone={on === bad ? 'bad' : 'ok'}>{label}: {on ? 'yes' : 'no'}</Badge>
}

function Overview({ res }: { res: ApkResult }) {
  const perms = res.permissions ?? []
  const dangerous = perms.filter((p) => p.dangerous)
  const exported = (res.components ?? []).filter((c) => c.exported)
  const cleartext = res.cleartext === null ? (res.target_sdk < 28) : res.cleartext
  return (
    <div className="grid gap-3 p-3 lg:grid-cols-2">
      <Card className="p-3">
        <CardHeader title="Application" icon={<Smartphone />} />
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[12px]">
          <Row k="Package"><span className="font-mono text-fg">{res.package || '—'}</span></Row>
          <Row k="Version">{res.version_name || '—'} <span className="text-faint">({res.version_code || '?'})</span></Row>
          <Row k="Min SDK">{res.min_sdk || '—'}{res.min_sdk ? <span className="text-faint"> (Android {sdkName(res.min_sdk)})</span> : null}</Row>
          <Row k="Target SDK">{res.target_sdk || '—'}{res.target_sdk ? <span className="text-faint"> (Android {sdkName(res.target_sdk)})</span> : null}</Row>
          <Row k="Classes"><span className="font-mono">{res.total_classes.toLocaleString()}</span> across {res.dex_files} dex file{res.dex_files === 1 ? '' : 's'}</Row>
        </dl>
        <div className="mt-3 flex flex-wrap gap-1.5">
          <Flag on={res.debuggable} label="Debuggable" bad />
          <Flag on={res.allow_backup} label="Backup allowed" bad />
          <Flag on={cleartext} label="Cleartext HTTP" bad />
        </div>
      </Card>

      <Card className="p-3">
        <CardHeader title="Signing certificate" icon={<Fingerprint />} />
        {(res.certs ?? []).length === 0 ? (
          <p className="text-[12px] text-muted">No v1 (JAR) signature found. v2/v3-only signing blocks are not parsed.</p>
        ) : (res.certs ?? []).map((c) => (
          <dl key={c.sha256} className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[12px]">
            <Row k="Subject"><span className="break-all">{c.subject}</span></Row>
            <Row k="Self-signed">{c.self_signed ? <Badge tone="warn">yes</Badge> : <Badge tone="ok">no</Badge>}</Row>
            <Row k="Algorithm">{c.sig_algorithm}{/SHA1|MD5/i.test(c.sig_algorithm) && <Badge tone="bad" className="ml-1">weak</Badge>}</Row>
            <Row k="Valid"><span className="font-mono text-[11px]">{c.not_before.slice(0, 10)} → {c.not_after.slice(0, 10)}</span></Row>
            <Row k="SHA-256"><span className="break-all font-mono text-[10.5px] text-muted">{c.sha256}</span></Row>
          </dl>
        ))}
      </Card>

      <Card className="p-3">
        <CardHeader title={`Permissions (${perms.length})`} icon={<KeyRound />}
          actions={dangerous.length ? <Badge tone="bad">{dangerous.length} sensitive</Badge> : undefined} />
        {perms.length === 0 ? <p className="text-[12px] text-muted">No permissions requested.</p> : (
          <div className="flex flex-wrap gap-1.5">
            {perms.map((p) => (
              <Badge key={p.name} tone={p.dangerous ? 'bad' : 'neutral'} title={p.name}>
                {p.dangerous && <AlertTriangle className="size-3" />}{p.short}
              </Badge>
            ))}
          </div>
        )}
      </Card>

      <Card className="p-3">
        <CardHeader title={`Exported components (${exported.length})`} icon={<Radio />} />
        {exported.length === 0 ? <p className="text-[12px] text-muted">No exported components — small external attack surface.</p> : (
          <ul className="space-y-1 text-[12px]">
            {exported.slice(0, 12).map((c) => (
              <li key={c.type + c.name} className="flex items-center gap-2">
                <Badge tone="info">{c.type}</Badge>
                <span className="truncate font-mono text-[11px]" title={c.name}>{shortName(c.name)}</span>
                {!c.permission && !c.exported_set && <Badge tone="warn" title="Exported by default via intent-filter, no permission">implicit</Badge>}
                {!c.permission && c.exported_set && <Badge tone="warn" title="Explicitly exported with no permission guard">unguarded</Badge>}
              </li>
            ))}
            {exported.length > 12 && <li className="text-faint">+{exported.length - 12} more in the Components tab</li>}
          </ul>
        )}
      </Card>

      {(res.warnings ?? []).length > 0 && (
        <Card className="p-3 lg:col-span-2">
          <CardHeader title="Analysis notes" icon={<AlertTriangle />} />
          <ul className="list-inside list-disc text-[12px] text-muted">
            {(res.warnings ?? []).map((w, i) => <li key={i}>{w}</li>)}
          </ul>
        </Card>
      )}
    </div>
  )
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return <><dt className="text-faint">{k}</dt><dd className="min-w-0">{children}</dd></>
}

// --- Package map -----------------------------------------------------------

function Packages({ res, analysisId, jadx }: { res: ApkResult; analysisId: string; jadx: boolean }) {
  const [path, setPath] = useState<ApkPkgNode[]>([res.packages])
  const node = path[path.length - 1]
  const [pkg, setPkg] = useState('')
  const rects = useMemo(() => squarify(node.children ?? [], 0, 0, 1000, 620), [node])

  const open = (n: ApkPkgNode) => {
    if (n.children?.length) setPath((p) => [...p, n])
    else setPkg(n.full)
  }

  return (
    <div className="grid h-full grid-cols-1 lg:grid-cols-[1fr_minmax(320px,440px)]">
      <div className="flex min-h-0 flex-col border-r border-line p-3">
        <div className="mb-2 flex flex-wrap items-center gap-1 text-[12px]">
          {path.map((n, i) => (
            <span key={n.full || 'root'} className="flex items-center gap-1">
              {i > 0 && <ChevronRight className="size-3 text-faint" />}
              <button onClick={() => setPath(path.slice(0, i + 1))}
                className={cn('rounded px-1', i === path.length - 1 ? 'text-fg' : 'text-accent hover:underline')}>
                {n.full || 'all packages'}
              </button>
            </span>
          ))}
          <span className="ml-auto flex items-center gap-2 text-[11px] text-faint">
            <span className="flex items-center gap-1"><i className="size-2.5 rounded-sm bg-accent" /> app</span>
            <span className="flex items-center gap-1"><i className="size-2.5 rounded-sm bg-info" /> library</span>
          </span>
        </div>
        {rects.length === 0 ? (
          <EmptyState icon={<Layers />} title="No sub-packages">This package holds {node.classes} class{node.classes === 1 ? '' : 'es'} directly.</EmptyState>
        ) : (
          <div className="min-h-0 flex-1">
            <svg viewBox="0 0 1000 620" preserveAspectRatio="none" className="h-full w-full">
              {rects.map((r) => <TreeCell key={r.node.full} r={r} onOpen={open} selected={r.node.full === pkg} />)}
            </svg>
          </div>
        )}
      </div>
      <ClassBrowser res={res} pkg={pkg} analysisId={analysisId} jadx={jadx} />
    </div>
  )
}

function TreeCell({ r, onOpen, selected }: { r: TreeRect; onOpen: (n: ApkPkgNode) => void; selected: boolean }) {
  const pad = 1
  const fill = r.node.library ? 'var(--color-info)' : 'var(--color-accent)'
  const showLabel = r.w > 60 && r.h > 20
  return (
    <g onClick={() => onOpen(r.node)} className="cursor-pointer">
      <rect x={r.x + pad} y={r.y + pad} width={Math.max(0, r.w - pad * 2)} height={Math.max(0, r.h - pad * 2)}
        fill={fill} fillOpacity={selected ? 0.5 : 0.18} stroke={fill} strokeOpacity={selected ? 0.9 : 0.4} rx={3}
        className="transition-opacity hover:fill-opacity-40" />
      {showLabel && (
        <text x={r.x + 7} y={r.y + 16} fill="var(--color-fg)" fontSize={11} className="pointer-events-none select-none font-mono">
          {r.node.name}
          <tspan x={r.x + 7} y={r.y + 30} fill="var(--color-faint)" fontSize={10}>{r.node.total} cls{r.node.children?.length ? ' ›' : ''}</tspan>
        </text>
      )}
    </g>
  )
}

function ClassBrowser({ res, pkg, analysisId, jadx }: { res: ApkResult; pkg: string; analysisId: string; jadx: boolean }) {
  const [cls, setCls] = useState('')
  const [q, setQ] = useState('')
  const classes = useMemo(() => {
    const all = res.classes ?? []
    const base = pkg ? all.filter((c) => c === pkg || c.startsWith(pkg + '.')) : all
    const needle = q.trim().toLowerCase()
    return (needle ? base.filter((c) => c.toLowerCase().includes(needle)) : base).slice(0, 500)
  }, [res.classes, pkg, q])

  return (
    <div className="flex min-h-0 flex-col">
      <div className="border-b border-line p-2">
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={pkg ? `Search in ${pkg}` : 'Search all classes'}
          className="h-7 w-full rounded border border-line-strong bg-elevated px-2 text-[12px] outline-none focus:border-accent/60" />
      </div>
      <div className="grid min-h-0 flex-1 grid-rows-2">
        <ul className="min-h-0 overflow-auto border-b border-line">
          {classes.length === 0 ? <li className="p-3 text-[12px] text-faint">No classes.</li> : classes.map((c) => (
            <li key={c}>
              <button onClick={() => setCls(c)}
                className={cn('flex w-full items-center gap-1.5 px-2.5 py-1 text-left font-mono text-[11px]',
                  c === cls ? 'bg-accent/10 text-accent' : 'text-muted hover:bg-elevated')}>
                <FileDigit className="size-3 shrink-0 text-faint" /> <span className="truncate">{c}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="min-h-0 overflow-hidden">
          {cls ? <SourceView analysisId={analysisId} cls={cls} jadx={jadx} /> : (
            <div className="grid h-full place-items-center p-4 text-center text-[12px] text-faint">Select a class to view it.</div>
          )}
        </div>
      </div>
    </div>
  )
}

// Tracks which analyses have finished a (whole-APK) decompile this session, so
// the first class shows a "this can take a minute" notice and later ones don't.
const decompiled = new Set<string>()

function SourceView({ analysisId, cls, jadx }: { analysisId: string; cls: string; jadx: boolean }) {
  const [src, setSrc] = useState<string | null>(null)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(false)
  const [nonce, setNonce] = useState(0)
  useEffect(() => {
    if (!jadx) return
    let live = true
    setLoading(true); setErr(''); setSrc(null)
    api.apkSource(analysisId, cls)
      .then((r) => { if (live) { setSrc(r.source); decompiled.add(analysisId) } })
      .catch((e) => { if (live) setErr((e as Error).message) })
      .finally(() => { if (live) setLoading(false) })
    return () => { live = false }
  }, [analysisId, cls, jadx, nonce])

  const Header = () => (
    <div className="flex items-center gap-2 border-b border-line px-2.5 py-1 font-mono text-[11px] text-muted">
      <FileDigit className="size-3 text-faint" /> <span className="truncate">{cls}</span>
    </div>
  )

  if (!jadx) {
    return (
      <div className="flex h-full flex-col gap-2 p-4 text-[12px] text-muted">
        <p className="font-mono text-[11px] text-fg">{cls}</p>
        <p>Java source needs jadx on the server (set <code className="text-accent">WSW_APK_JADX_PATH</code>, or use the Docker image, which bundles it). The manifest, package map, endpoints and secrets do not need it.</p>
      </div>
    )
  }
  if (loading) {
    return (
      <div className="flex h-full flex-col">
        <Header />
        <div className="grid flex-1 place-items-center p-4 text-center">
          <div className="flex flex-col items-center gap-2 text-[12px] text-muted">
            <Spinner />
            <p>Decompiling…</p>
            {!decompiled.has(analysisId) && <p className="max-w-[260px] text-[11px] text-faint">The first class decompiles the whole APK and caches it — this can take up to a minute. Later classes open instantly.</p>}
          </div>
        </div>
      </div>
    )
  }
  if (err) {
    return (
      <div className="flex h-full flex-col">
        <Header />
        <div className="flex flex-1 flex-col items-start gap-2 p-4 text-[12px]">
          <p className="text-bad">Decompile failed: {err}</p>
          <Button size="xs" variant="secondary" onClick={() => setNonce((n) => n + 1)}>Retry</Button>
        </div>
      </div>
    )
  }
  return (
    <div className="flex h-full flex-col">
      <Header />
      <div className="min-h-0 flex-1"><CodeView value={src ?? ''} language="java" /></div>
    </div>
  )
}

// --- Endpoints & secrets ---------------------------------------------------

function rawForUrl(url: string): string {
  try {
    const u = new URL(url)
    const pathq = (u.pathname || '/') + u.search
    return `GET ${pathq} HTTP/1.1\r\nHost: ${u.host}\r\nUser-Agent: toolsx-apk\r\nAccept: */*\r\n\r\n`
  } catch {
    return `GET / HTTP/1.1\r\nHost: ${url}\r\n\r\n`
  }
}

function EndpointsSecrets({ res }: { res: ApkResult }) {
  const endpoints = res.endpoints ?? []
  const secrets = res.secrets ?? []
  const sendActions = useSendActions()
  const menu = useContextMenu()

  return (
    <div className="grid gap-3 p-3 lg:grid-cols-2">
      <Card className="p-0">
        <CardHeader title={`URLs & hosts (${endpoints.length})`} icon={<Link2 />} className="px-3 pt-3" />
        {endpoints.length === 0 ? <p className="p-3 text-[12px] text-muted">No URLs found in the DEX or resources.</p> : (
          <div className="max-h-[70vh] overflow-auto">
            <table className="w-full text-[12px]">
              <thead className="sticky top-0 bg-panel-2 text-left text-[10.5px] uppercase tracking-wider text-faint">
                <tr><th className="px-3 py-1">URL</th><th className="w-16 px-2">Scheme</th><th className="w-12 px-2 text-right">×</th></tr>
              </thead>
              <tbody>
                {endpoints.map((e) => (
                  <tr key={e.url} className="border-t border-line/60 hover:bg-panel-2"
                    onContextMenu={(ev) => menu.open(ev, sendActions({
                      repeater: e.scheme.startsWith('http') ? { name: e.host, raw: rawForUrl(e.url) } : undefined,
                      intruder: e.scheme.startsWith('http') ? { name: e.host, raw: rawForUrl(e.url) } : undefined,
                    }))}>
                    <td className="max-w-0 truncate px-3 py-1 font-mono text-[11px]" title={e.url}>
                      {e.scheme.startsWith('http') ? <span className="text-accent">{e.url}</span> : e.url}
                    </td>
                    <td className="px-2"><Badge tone={e.scheme === 'https' || e.scheme === 'wss' ? 'ok' : 'warn'}>{e.scheme}</Badge></td>
                    <td className="px-2 text-right font-mono text-faint">{e.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {endpoints.some((e) => e.scheme.startsWith('http')) && (
          <p className="border-t border-line px-3 py-1.5 text-[11px] text-faint">Right-click an http(s) URL to send it to Repeater or Intruder.</p>
        )}
      </Card>

      <Card className="p-0">
        <CardHeader title={`Likely secrets (${secrets.length})`} icon={<KeyRound />} className="px-3 pt-3"
          actions={secrets.length ? <Badge tone="bad">review</Badge> : undefined} />
        {secrets.length === 0 ? <p className="p-3 text-[12px] text-muted">No high-signal secret patterns matched.</p> : (
          <ul className="max-h-[70vh] divide-y divide-line/60 overflow-auto">
            {secrets.map((s, i) => (
              <li key={i} className="px-3 py-2">
                <div className="flex items-center gap-2">
                  <Badge tone="bad"><Lock className="size-3" /> {s.kind}</Badge>
                  <span className="font-mono text-[11px] text-fg">{s.preview}</span>
                </div>
                {s.context && <p className="mt-1 truncate font-mono text-[10.5px] text-faint" title={s.context}>{s.context}</p>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {menu.element}
    </div>
  )
}

// --- Strings explorer ------------------------------------------------------

const URLISH = /^(https?|wss?|ftp|content|file|jdbc):/i

function Strings({ res }: { res: ApkResult }) {
  const all = useMemo(() => res.strings ?? [], [res.strings])
  const [q, setQ] = useState('')
  const [onlyUrls, setOnlyUrls] = useState(false)
  const notify = useAppStore((s) => s.notify)

  const matches = useMemo(() => {
    const needle = q.trim().toLowerCase()
    let base = all
    if (onlyUrls) base = base.filter((s) => URLISH.test(s) || s.includes('://'))
    if (needle) base = base.filter((s) => s.toLowerCase().includes(needle))
    return base
  }, [all, q, onlyUrls])

  const shown = matches.slice(0, 1000)
  const copy = (s: string) => {
    navigator.clipboard?.writeText(s).then(() => notify({ text: 'Copied to clipboard', tone: 'ok' })).catch(() => {})
  }

  if (all.length === 0) {
    return <div className="p-6"><EmptyState icon={<Search />} title="No readable strings extracted" /></div>
  }
  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-panel px-3 py-2">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-faint" />
          <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search strings (URLs, paths, messages, keys…)"
            className="h-8 w-full rounded border border-line-strong bg-elevated pl-7 pr-2 text-[12px] outline-none focus:border-accent/60" />
        </div>
        <button onClick={() => setOnlyUrls((v) => !v)}
          className={cn('h-8 rounded border px-2.5 text-[11.5px]', onlyUrls ? 'border-accent/40 bg-accent/10 text-accent' : 'border-line-strong text-muted hover:bg-elevated')}>
          URLs only
        </button>
        <span className="text-[11px] text-faint">
          {matches.length.toLocaleString()} match{matches.length === 1 ? '' : 'es'} · {all.length.toLocaleString()} stored
          {res.string_count > all.length && <span title={`${res.string_count.toLocaleString()} distinct strings found; the list is capped`}> (of {res.string_count.toLocaleString()})</span>}
        </span>
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        {shown.length === 0 ? (
          <div className="grid h-full place-items-center text-[12px] text-faint">No strings match “{q}”.</div>
        ) : (
          <ul className="divide-y divide-line/50">
            {shown.map((s, i) => {
              const url = URLISH.test(s) || s.includes('://')
              return (
                <li key={i}>
                  <button onClick={() => copy(s)} title="Click to copy"
                    className="group flex w-full items-start gap-2 px-3 py-1 text-left hover:bg-panel-2">
                    <span className={cn('min-w-0 whitespace-pre-wrap break-all font-mono text-[11px]', url ? 'text-accent' : 'text-fg')}>{highlight(s, q)}</span>
                    <Copy className="ml-auto mt-0.5 size-3 shrink-0 text-faint opacity-0 group-hover:opacity-100" />
                  </button>
                </li>
              )
            })}
          </ul>
        )}
        {matches.length > shown.length && (
          <p className="px-3 py-2 text-center text-[11px] text-faint">Showing the first {shown.length.toLocaleString()} of {matches.length.toLocaleString()} matches — refine the search to narrow it.</p>
        )}
      </div>
    </div>
  )
}

// highlight wraps case-insensitive matches of `q` in an accent-tinted span.
function highlight(text: string, q: string): React.ReactNode {
  const needle = q.trim()
  if (!needle) return text
  const lower = text.toLowerCase()
  const nl = needle.toLowerCase()
  const parts: React.ReactNode[] = []
  let i = 0
  let k = 0
  while (i < text.length) {
    const hit = lower.indexOf(nl, i)
    if (hit < 0) { parts.push(text.slice(i)); break }
    if (hit > i) parts.push(text.slice(i, hit))
    parts.push(<mark key={k++} className="rounded bg-warn/30 text-fg">{text.slice(hit, hit + needle.length)}</mark>)
    i = hit + needle.length
  }
  return parts
}

// --- Components graph ------------------------------------------------------

const TYPE_ORDER = ['activity', 'service', 'receiver', 'provider'] as const

function Components({ res }: { res: ApkResult }) {
  const comps = useMemo(() => res.components ?? [], [res.components])
  const [sel, setSel] = useState<ApkComponent | null>(null)
  const graph = useMemo(() => layoutGraph(comps), [comps])

  return (
    <div className="grid h-full grid-cols-1 lg:grid-cols-[1fr_minmax(300px,380px)]">
      <div className="min-h-0 border-r border-line p-3">
        <div className="mb-2 flex flex-wrap items-center gap-2 text-[11px] text-faint">
          <span className="flex items-center gap-1"><i className="size-2.5 rounded-full bg-bad" /> exported</span>
          <span className="flex items-center gap-1"><i className="size-2.5 rounded-full bg-info" /> internal</span>
          <span className="flex items-center gap-1"><i className="size-2.5 rounded-sm bg-accent" /> deep link</span>
          <span className="ml-auto">{comps.length} components · {comps.filter((c) => c.exported).length} exported</span>
        </div>
        {comps.length === 0 ? <EmptyState icon={<Radio />} title="No components declared" /> : (
          <svg viewBox={`0 0 ${graph.w} ${graph.h}`} className="h-[calc(100%-28px)] w-full">
            {graph.edges.map((e, i) => (
              <line key={i} x1={e.x1} y1={e.y1} x2={e.x2} y2={e.y2} stroke="var(--color-line-strong)" strokeWidth={1} />
            ))}
            <circle cx={graph.cx} cy={graph.cy} r={26} fill="var(--color-elevated)" stroke="var(--color-accent)" />
            <text x={graph.cx} y={graph.cy + 4} textAnchor="middle" fontSize={10} fill="var(--color-fg)">APK</text>
            {graph.links.map((n, i) => (
              <g key={'l' + i}>
                <rect x={n.x - 5} y={n.y - 5} width={10} height={10} rx={2} fill="var(--color-accent)" />
              </g>
            ))}
            {graph.nodes.map((n) => (
              <g key={n.comp.type + n.comp.name} className="cursor-pointer" onClick={() => setSel(n.comp)}>
                <circle cx={n.x} cy={n.y} r={n.comp === sel ? 11 : 8}
                  fill={n.comp.exported ? 'var(--color-bad)' : 'var(--color-info)'} fillOpacity={0.85}
                  stroke={n.comp === sel ? 'var(--color-fg)' : 'transparent'} strokeWidth={1.5} />
                <text x={n.x} y={n.y - 12} textAnchor="middle" fontSize={8.5} fill="var(--color-muted)">{shortName(n.comp.name)}</text>
              </g>
            ))}
          </svg>
        )}
      </div>
      <div className="min-h-0 overflow-auto">
        {sel ? <ComponentDetail c={sel} /> : (
          <div className="p-3">
            {TYPE_ORDER.map((t) => {
              const items = comps.filter((c) => c.type === t)
              if (!items.length) return null
              return (
                <div key={t} className="mb-3">
                  <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-faint">{t} ({items.length})</h4>
                  <ul className="space-y-0.5">
                    {items.map((c) => (
                      <li key={c.name}>
                        <button onClick={() => setSel(c)} className="flex w-full items-center gap-1.5 rounded px-1.5 py-0.5 text-left hover:bg-elevated">
                          <i className={cn('size-2 rounded-full', c.exported ? 'bg-bad' : 'bg-info')} />
                          <span className="truncate font-mono text-[11px]" title={c.name}>{shortName(c.name)}</span>
                          {(c.deep_links?.length ?? 0) > 0 && <Link2 className="size-3 text-accent" />}
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}

function ComponentDetail({ c }: { c: ApkComponent }) {
  return (
    <div className="p-3">
      <div className="mb-2 flex items-center gap-2">
        <Badge tone="info">{c.type}</Badge>
        {c.exported ? <Badge tone="bad">exported</Badge> : <Badge tone="ok">internal</Badge>}
        {c.exported && !c.permission && <Badge tone="warn">no permission</Badge>}
      </div>
      <p className="mb-3 break-all font-mono text-[12px] text-fg">{c.name}</p>
      <dl className="space-y-2 text-[12px]">
        {c.permission && <div><dt className="text-faint">Permission</dt><dd className="font-mono text-[11px]">{c.permission}</dd></div>}
        {(c.deep_links?.length ?? 0) > 0 && (
          <div><dt className="mb-1 flex items-center gap-1 text-faint"><Link2 className="size-3" /> Deep links</dt>
            <dd className="flex flex-wrap gap-1">{c.deep_links!.map((d) => <Badge key={d} tone="accent" className="font-mono">{d}</Badge>)}</dd></div>
        )}
        {(c.actions?.length ?? 0) > 0 && (
          <div><dt className="mb-1 text-faint">Intent actions</dt>
            <dd className="space-y-0.5">{c.actions!.map((a) => <div key={a} className="font-mono text-[10.5px] text-muted">{a}</div>)}</dd></div>
        )}
        {(c.categories?.length ?? 0) > 0 && (
          <div><dt className="mb-1 text-faint">Categories</dt>
            <dd className="space-y-0.5">{c.categories!.map((a) => <div key={a} className="font-mono text-[10.5px] text-muted">{a}</div>)}</dd></div>
        )}
      </dl>
    </div>
  )
}

interface GNode { comp: ApkComponent; x: number; y: number }
interface GLink { x: number; y: number }
interface GEdge { x1: number; y1: number; x2: number; y2: number }

// layoutGraph places the app at the centre, components on a ring (capped for
// legibility) and each component's deep links just outside it.
function layoutGraph(comps: ApkComponent[]): { w: number; h: number; cx: number; cy: number; nodes: GNode[]; links: GLink[]; edges: GEdge[] } {
  const w = 1000, h = 640, cx = w / 2, cy = h / 2
  const shown = comps.slice(0, 48)
  const r = Math.min(w, h) / 2 - 120
  const nodes: GNode[] = []
  const links: GLink[] = []
  const edges: GEdge[] = []
  shown.forEach((comp, i) => {
    const a = (i / shown.length) * Math.PI * 2 - Math.PI / 2
    const x = cx + r * Math.cos(a)
    const y = cy + r * Math.sin(a)
    nodes.push({ comp, x, y })
    edges.push({ x1: cx, y1: cy, x2: x, y2: y })
    ;(comp.deep_links ?? []).slice(0, 3).forEach((_, j) => {
      const lr = 46 + j * 20
      const lx = x + lr * Math.cos(a)
      const ly = y + lr * Math.sin(a)
      links.push({ x: lx, y: ly })
      edges.push({ x1: x, y1: y, x2: lx, y2: ly })
    })
  })
  return { w, h, cx, cy, nodes, links, edges }
}

// --- Dynamic testing -------------------------------------------------------

function Dynamic({ res, analysisId }: { res: ApkResult; analysisId: string }) {
  return (
    <div className="grid gap-3 p-3 lg:grid-cols-2">
      <div className="space-y-3">
        <ProxySetup />
        <Correlation analysisId={analysisId} />
      </div>
      <FridaHarness pkg={res.package} />
    </div>
  )
}

function ProxySetup() {
  const notify = useAppStore((s) => s.notify)
  const copy = (t: string) => navigator.clipboard?.writeText(t).then(() => notify({ text: 'Copied', tone: 'ok' })).catch(() => {})
  return (
    <Card className="p-3">
      <CardHeader title="Route the app through the proxy" icon={<Radar />}
        actions={<Button size="xs" variant="secondary" onClick={() => api.downloadCA('pem')}><Download /> CA cert</Button>} />
      <ol className="list-inside list-decimal space-y-1 text-[12px] text-muted">
        <li>Start the <b className="text-fg">Proxy</b> (Proxy tab) and note its address.</li>
        <li>On the device/emulator, set the Wi-Fi HTTP proxy to this machine&apos;s IP and the proxy port.</li>
        <li>Install the <b className="text-fg">CA certificate</b> above as a trusted CA (user or, for a system-trust app, the system store).</li>
        <li>Exercise the app. Captured hosts appear below and in <b className="text-fg">HTTP History</b>.</li>
      </ol>
      <p className="mt-2 rounded border border-line bg-panel-2 px-2 py-1.5 text-[11px] text-faint">
        Apps targeting API 24+ ignore user CAs for their own traffic unless they opt in. For those, use the Frida pinning bypass, patch
        <code className="mx-1 text-accent">networkSecurityConfig</code>, or test on an emulator with a system-trusted CA.
        <button onClick={() => copy('adb root && adb shell "mount -o rw,remount /system"')} className="ml-1 text-accent hover:underline">copy emulator hint</button>
      </p>
    </Card>
  )
}

function Correlation({ analysisId }: { analysisId: string }) {
  const [on, setOn] = useState(true)
  const q = useApkCorrelation(analysisId, on)
  const data = q.data as ApkCorrelation | undefined
  return (
    <Card className="p-0">
      <CardHeader title="Live traffic correlation" icon={<Link2 />} className="px-3 pt-3"
        actions={
          <button onClick={() => setOn((v) => !v)} title={on ? 'Pause auto-refresh' : 'Resume'}
            className={cn('flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px]', on ? 'text-accent' : 'text-faint hover:text-fg')}>
            <RefreshCw className={cn('size-3', on && q.isFetching && 'animate-spin')} /> {on ? 'live' : 'paused'}
          </button>
        } />
      {!data ? <p className="px-3 pb-3 text-[12px] text-faint">Loading…</p> : (
        <div className="px-3 pb-3">
          <div className="mb-2 flex flex-wrap gap-1.5 text-[11px]">
            <Badge tone="neutral">{data.summary.declared} declared hosts</Badge>
            <Badge tone="ok">{data.summary.hit} seen live</Badge>
            <Badge tone={data.summary.new_hosts ? 'warn' : 'neutral'}>{data.summary.new_hosts} new hosts</Badge>
            <Badge tone="neutral">{data.summary.live_total} requests</Badge>
          </div>
          {!data.proxy.status.running && <p className="mb-2 text-[11px] text-warn">Proxy is not running — start it and route the app to capture traffic.</p>}

          <HostList title="Declared in the APK" rows={data.declared ?? []} emptyText="No static hosts were found." showHit />
          {(data.new_hosts?.length ?? 0) > 0 && (
            <div className="mt-3">
              <HostList title="New — seen live but not declared" rows={data.new_hosts ?? []} emptyText="" warn />
              <p className="mt-1 text-[11px] text-faint">Hosts the running app contacted that static analysis did not find — often built at runtime or loaded from config.</p>
            </div>
          )}
        </div>
      )}
    </Card>
  )
}

function HostList({ title, rows, emptyText, showHit, warn }: { title: string; rows: { host: string; live_count: number }[]; emptyText: string; showHit?: boolean; warn?: boolean }) {
  return (
    <div>
      <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-faint">{title}</h4>
      {rows.length === 0 ? <p className="text-[12px] text-muted">{emptyText}</p> : (
        <ul className="space-y-0.5">
          {rows.map((r) => (
            <li key={r.host} className="flex items-center gap-2 text-[12px]">
              {showHit && (r.live_count > 0
                ? <CheckCircle2 className="size-3.5 text-ok" />
                : <CircleDashed className="size-3.5 text-faint" />)}
              {warn && <span className="size-2 rounded-full bg-warn" />}
              <span className={cn('truncate font-mono text-[11px]', r.live_count > 0 ? 'text-fg' : 'text-muted')} title={r.host}>{r.host}</span>
              {r.live_count > 0 && <Badge tone="ok" className="ml-auto">{r.live_count}</Badge>}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function FridaHarness({ pkg }: { pkg: string }) {
  const notify = useAppStore((s) => s.notify)
  const scripts = useMemo(() => scriptsFor(pkg), [pkg])
  const [active, setActive] = useState(scripts[0].id)
  const script = scripts.find((s) => s.id === active) ?? scripts[0]
  const copy = (t: string) => navigator.clipboard?.writeText(t).then(() => notify({ text: 'Copied', tone: 'ok' })).catch(() => {})
  const dl = (name: string, body: string) => {
    const url = URL.createObjectURL(new Blob([body], { type: 'text/javascript' }))
    const a = document.createElement('a'); a.href = url; a.download = name; a.click(); URL.revokeObjectURL(url)
  }
  const spawn = `frida -U -f ${pkg || '<package>'} -l ${script.id}.js --no-pause`

  return (
    <Card className="flex min-h-0 flex-col p-0">
      <CardHeader title="Frida instrumentation" icon={<Terminal />} className="px-3 pt-3"
        actions={<span className="text-[11px] text-faint">needs frida-server on a rooted device/emulator</span>} />
      <div className="px-3">
        <div className="mb-2 flex items-center gap-2 rounded bg-panel-2 px-2 py-1 font-mono text-[11px]">
          <span className="truncate text-accent">{spawn}</span>
          <button onClick={() => copy(spawn)} className="ml-auto shrink-0 text-faint hover:text-fg"><Copy className="size-3" /></button>
        </div>
        <div className="flex flex-wrap gap-1">
          {scripts.map((s) => (
            <button key={s.id} onClick={() => setActive(s.id)}
              className={cn('rounded px-2 py-0.5 text-[11.5px]', s.id === active ? 'bg-accent/15 text-accent' : 'text-muted hover:bg-elevated')}>
              {s.title}
            </button>
          ))}
        </div>
        <p className="mt-1.5 text-[11.5px] text-muted">{script.description}</p>
        <div className="mt-1.5 flex items-center gap-2">
          <Button size="xs" variant="secondary" onClick={() => copy(script.code)}><Copy /> Copy script</Button>
          <Button size="xs" variant="ghost" onClick={() => dl(`${script.id}.js`, script.code)}><Download /> {script.id}.js</Button>
          <span className="text-[11px] text-faint">objection: <code className="text-accent">objection -g {pkg || '<package>'} explore</code></span>
        </div>
      </div>
      <div className="mt-2 min-h-[260px] flex-1 border-t border-line">
        <CodeView value={script.code} language="javascript" />
      </div>
    </Card>
  )
}

// --- helpers ---------------------------------------------------------------

function shortName(fqcn: string): string {
  const i = fqcn.lastIndexOf('.')
  return i >= 0 ? fqcn.slice(i + 1) : fqcn
}

function sdkName(api: number): string {
  const map: Record<number, string> = {
    21: '5.0', 22: '5.1', 23: '6', 24: '7', 25: '7.1', 26: '8', 27: '8.1', 28: '9',
    29: '10', 30: '11', 31: '12', 32: '12L', 33: '13', 34: '14', 35: '15',
  }
  return map[api] ?? `API ${api}`
}
