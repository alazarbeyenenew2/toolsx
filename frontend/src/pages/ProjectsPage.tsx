import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { FolderKanban, Plus, Trash2 } from 'lucide-react'
import { api } from '@/lib/api'
import { useProjects } from '@/lib/queries'
import { useAppStore } from '@/store/app'
import { Badge, Button, Card, Dialog, EmptyState, ErrorState, Field, Input, Select, Skeleton, Textarea } from '@/components/ui'
import { formatNumber, formatTime } from '@/lib/utils'
import { PageHeader } from './common'

interface ScopeRow { host: string; type: 'exact' | 'subdomains' }

export function ProjectsPage() {
  const projects = useProjects()
  const projectId = useAppStore((s) => s.projectId)
  const setProject = useAppStore((s) => s.setProject)
  const [params, setParams] = useSearchParams()
  const [open, setOpen] = useState(params.get('new') === '1')
  const [confirmDelete, setConfirmDelete] = useState<{ id: string; name: string } | null>(null)
  const qc = useQueryClient()

  useEffect(() => {
    if (params.get('new') === '1') setOpen(true)
  }, [params])

  const del = useMutation({
    mutationFn: api.deleteProject,
    onSuccess: (_, id) => {
      if (id === projectId) setProject('')
      setConfirmDelete(null)
      qc.invalidateQueries({ queryKey: ['projects'] })
    },
  })

  return (
    <>
      <PageHeader title="Projects" subtitle="Each project holds one authorised target scope and its endpoint inventory."
        actions={<Button size="sm" onClick={() => setOpen(true)}><Plus /> New project</Button>} />
      <div className="min-h-0 flex-1 overflow-auto p-3">
        {projects.error && <ErrorState error={projects.error} retry={() => projects.refetch()} />}
        {projects.isLoading ? (
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2 2xl:grid-cols-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-32" />)}</div>
        ) : !projects.data?.length ? (
          <EmptyState icon={<FolderKanban />} title="No projects yet" action={<Button onClick={() => setOpen(true)}><Plus /> Create project</Button>}>
            Create a project, define the hosts you are authorised to test, then run the spider.
          </EmptyState>
        ) : (
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2 2xl:grid-cols-3">
            {projects.data.map((p) => (
              <Card key={p.id} className={`flex flex-col gap-2 p-3 ${p.id === projectId ? 'border-accent/50' : ''}`}>
                <div className="flex items-start gap-2">
                  <div className="min-w-0">
                    <h3 className="truncate text-[14px] font-semibold">{p.name}</h3>
                    <p className="line-clamp-2 text-[12px] text-muted">{p.description || 'No description'}</p>
                  </div>
                  {p.id === projectId && <Badge tone="accent" className="ml-auto shrink-0">selected</Badge>}
                </div>
                <div className="flex flex-wrap gap-1">
                  {p.scopes.length ? p.scopes.map((s) => (
                    <Badge key={s.id} className="font-mono">{s.scope_type === 'subdomains' ? '*.' : ''}{s.allowed_host}</Badge>
                  )) : <span className="text-[11px] text-faint">Scope: target host of each scan</span>}
                </div>
                <div className="flex items-center gap-3 text-[11.5px] text-muted">
                  <span>{formatNumber(p.endpoint_count)} endpoints</span>
                  <span>{formatNumber(p.scan_count)} scans</span>
                  <span className="ml-auto text-faint">created {formatTime(p.created_at)}</span>
                </div>
                <div className="mt-1 flex gap-2">
                  <Button size="xs" variant="secondary" disabled={p.id === projectId} onClick={() => setProject(p.id)}>Open</Button>
                  <Button size="xs" variant="ghost" className="ml-auto text-bad hover:text-bad" onClick={() => setConfirmDelete({ id: p.id, name: p.name })}>
                    <Trash2 /> Delete
                  </Button>
                </div>
              </Card>
            ))}
          </div>
        )}
      </div>

      <CreateProjectDialog open={open} onOpenChange={(o) => { setOpen(o); if (!o && params.get('new')) setParams({}) }} />

      <Dialog open={!!confirmDelete} onOpenChange={(o) => !o && setConfirmDelete(null)} title="Delete project?"
        description="This stops any running scans and permanently deletes the project, its scans, endpoints and observations. This cannot be undone.">
        <p className="mb-3 font-mono text-[12px]">{confirmDelete?.name}</p>
        {del.error && <p className="mb-2 text-[12px] text-bad">{del.error.message}</p>}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setConfirmDelete(null)}>Cancel</Button>
          <Button variant="danger" loading={del.isPending} onClick={() => confirmDelete && del.mutate(confirmDelete.id)}>Delete permanently</Button>
        </div>
      </Dialog>
    </>
  )
}

function CreateProjectDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const qc = useQueryClient()
  const setProject = useAppStore((s) => s.setProject)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [scopes, setScopes] = useState<ScopeRow[]>([{ host: '', type: 'exact' }])
  const create = useMutation({
    mutationFn: api.createProject,
    onSuccess: (p) => {
      qc.invalidateQueries({ queryKey: ['projects'] })
      setProject(p.id)
      onOpenChange(false)
      setName('')
      setDescription('')
      setScopes([{ host: '', type: 'exact' }])
    },
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    create.mutate({ name, description, scopes: scopes.filter((s) => s.host.trim()) })
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="New project" description="Define the hosts you are explicitly authorised to test. Scans can only target hosts in scope.">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field label="Name"><Input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} autoFocus /></Field>
        <Field label="Description"><Textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} className="font-sans text-[12px]" /></Field>
        <Field label="Authorised scope" hint="host, host:port. 'Subdomains' also allows *.host. Leave empty to scope each scan to its target host only.">
          <div className="flex flex-col gap-1.5">
            {scopes.map((s, i) => (
              <div key={i} className="flex gap-1.5">
                <Input className="font-mono" placeholder="app.example.com" value={s.host} aria-label={`Scope host ${i + 1}`}
                  onChange={(e) => setScopes(scopes.map((x, j) => (j === i ? { ...x, host: e.target.value } : x)))} />
                <Select className="w-36" value={s.type} onChange={(e) => setScopes(scopes.map((x, j) => (j === i ? { ...x, type: e.target.value as ScopeRow['type'] } : x)))}>
                  <option value="exact">Exact host</option>
                  <option value="subdomains">+ Subdomains</option>
                </Select>
                <Button type="button" variant="ghost" size="icon" onClick={() => setScopes(scopes.filter((_, j) => j !== i))} disabled={scopes.length === 1} aria-label="Remove scope row"><Trash2 /></Button>
              </div>
            ))}
            <Button type="button" size="xs" variant="ghost" className="self-start" onClick={() => setScopes([...scopes, { host: '', type: 'exact' }])}><Plus /> Add host</Button>
          </div>
        </Field>
        {create.error && <p className="text-[12px] text-bad" role="alert">{create.error.message}</p>}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button type="submit" loading={create.isPending}>Create project</Button>
        </div>
      </form>
    </Dialog>
  )
}
