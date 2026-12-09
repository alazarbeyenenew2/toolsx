import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Download, KeyRound, RefreshCw, ShieldCheck, ShieldPlus } from 'lucide-react'
import { api } from '@/lib/api'
import { Badge, Button, Card, CardHeader, Dialog, ErrorState, Skeleton, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui'
import { formatTime } from '@/lib/utils'

/** Local CA management: generate explicitly, download public cert, install. */
export function CAPanel() {
  const qc = useQueryClient()
  const ca = useQuery({ queryKey: ['proxy-ca'], queryFn: api.caInfo })
  const [confirm, setConfirm] = useState<'generate' | 'regenerate' | null>(null)
  const [dlError, setDlError] = useState('')
  const gen = useMutation({
    mutationFn: (regenerate: boolean) => api.generateCA(regenerate),
    onSuccess: () => {
      setConfirm(null)
      qc.invalidateQueries({ queryKey: ['proxy-ca'] })
      qc.invalidateQueries({ queryKey: ['proxy-status'] })
    },
  })
  const dl = async (f: 'pem' | 'der') => {
    setDlError('')
    try {
      await api.downloadCA(f)
    } catch (e) {
      setDlError((e as Error).message)
    }
  }

  const info = ca.data
  return (
    <Card>
      <CardHeader title="Proxy CA certificate" icon={<KeyRound />}
        actions={info?.exists ? (info.expired ? <Badge tone="bad">expired</Badge> : <Badge tone="ok">ready</Badge>) : info ? <Badge tone="warn">not generated</Badge> : null} />
      <div className="p-3 text-[12px]">
        {ca.error && <ErrorState error={ca.error} retry={() => ca.refetch()} />}
        {ca.isLoading && <Skeleton className="h-24" />}
        {info && !info.exists && (
          <div className="flex flex-col gap-3">
            <p className="text-muted">
              To inspect HTTPS traffic, the proxy signs certificates for visited sites with a local certificate authority (CA). The CA is created only
              when you ask for it. Its private key stays on this server (<code className="font-mono">ca.key</code>, mode 0600) and is never downloadable.
            </p>
            <Button className="self-start" onClick={() => setConfirm('generate')}><ShieldPlus /> Generate self-signed CA</Button>
          </div>
        )}
        {info?.exists && (
          <div className="flex flex-col gap-3">
            <dl className="grid grid-cols-[150px_1fr] gap-x-3 gap-y-1.5">
              <dt className="text-muted">Subject</dt><dd className="break-all font-mono text-[11.5px]">{info.subject}</dd>
              <dt className="text-muted">Key</dt><dd className="font-mono text-[11.5px]">{info.key_algorithm}</dd>
              <dt className="text-muted">Valid</dt><dd className="font-mono text-[11.5px]">{formatTime(info.not_before)} → {formatTime(info.not_after)}</dd>
              <dt className="text-muted">SHA-256</dt><dd className="break-all font-mono text-[11px] text-accent">{info.sha256_fingerprint}</dd>
              <dt className="text-muted">SHA-1</dt><dd className="break-all font-mono text-[11px] text-muted">{info.sha1_fingerprint}</dd>
            </dl>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" onClick={() => dl('pem')}><Download /> Download .crt (PEM)</Button>
              <Button size="sm" variant="secondary" onClick={() => dl('der')}><Download /> Download .cer (DER)</Button>
              <Button size="sm" variant="warn" className="ml-auto" onClick={() => setConfirm('regenerate')}><RefreshCw /> Regenerate</Button>
            </div>
            {dlError && <p className="text-bad">{dlError}</p>}
            <InstallGuide />
          </div>
        )}
      </div>

      <Dialog
        open={!!confirm}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={confirm === 'regenerate' ? 'Regenerate the CA?' : 'Generate a local CA?'}
        description={confirm === 'regenerate'
          ? 'The current CA is replaced permanently. Browsers that trust the old certificate will reject intercepted HTTPS until you install the new one and should have the old one removed.'
          : 'A new certificate authority is created on this server. Nothing is trusted automatically: you decide whether to install it in a browser or OS.'}
      >
        <div className="mb-3 flex gap-2 rounded-md border border-warn/30 bg-warn/10 p-2.5 text-[12px] text-warn">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <p>Anyone holding this CA's private key can impersonate any website to a device that trusts it. Install it only in a dedicated testing browser profile, and remove it when you're done.</p>
        </div>
        {gen.error && <p className="mb-2 text-[12px] text-bad">{gen.error.message}</p>}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setConfirm(null)}>Cancel</Button>
          <Button variant={confirm === 'regenerate' ? 'warn' : 'default'} loading={gen.isPending} onClick={() => gen.mutate(confirm === 'regenerate')}>
            <ShieldCheck /> {confirm === 'regenerate' ? 'Replace CA' : 'Generate CA'}
          </Button>
        </div>
      </Dialog>
    </Card>
  )
}

function Steps({ items }: { items: React.ReactNode[] }) {
  return <ol className="list-decimal space-y-1 pl-5 text-[12px] text-muted marker:text-faint">{items.map((x, i) => <li key={i}>{x}</li>)}</ol>
}

function Code({ children }: { children: string }) {
  return <code className="block overflow-x-auto whitespace-pre rounded bg-panel-2 px-2 py-1.5 font-mono text-[11px] text-fg">{children}</code>
}

function InstallGuide() {
  return (
    <div className="rounded-md border border-line">
      <Tabs defaultValue="firefox" className="flex flex-col">
        <TabsList>
          <TabsTrigger value="firefox">Firefox</TabsTrigger>
          <TabsTrigger value="chrome">Chrome / Edge (Linux)</TabsTrigger>
          <TabsTrigger value="linux">Linux system</TabsTrigger>
          <TabsTrigger value="macos">macOS</TabsTrigger>
          <TabsTrigger value="windows">Windows</TabsTrigger>
        </TabsList>
        <div className="p-3">
          <p className="mb-2 text-[11.5px] text-faint">Before trusting it, check that the SHA-256 fingerprint shown by your OS or browser matches the one above.</p>
          <TabsContent value="firefox">
            <Steps items={[
              'Recommended: use a separate Firefox profile for testing (about:profiles → Create a New Profile).',
              'Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import…',
              'Select toolsx-proxy-ca.crt and tick "Trust this CA to identify websites".',
              'To remove it later: the same dialog → select "ToolsX Local Proxy CA …" → Delete or Distrust.',
            ]} />
          </TabsContent>
          <TabsContent value="chrome">
            <Steps items={[
              'chrome://certificate-manager (or Settings → Privacy and security → Security → Manage certificates).',
              'Local certificates → Custom → Installed by you → Import, then choose toolsx-proxy-ca.crt.',
              'Enable "Trust this certificate for identifying websites".',
              'Remove it from the same page when you are finished testing.',
            ]} />
          </TabsContent>
          <TabsContent value="linux">
            <div className="space-y-2 text-[12px] text-muted">
              <p>System-wide trust (Debian/Ubuntu); affects every program on the machine:</p>
              <Code>{'sudo cp toolsx-proxy-ca.crt /usr/local/share/ca-certificates/\nsudo update-ca-certificates'}</Code>
              <p>Remove:</p>
              <Code>{'sudo rm /usr/local/share/ca-certificates/toolsx-proxy-ca.crt\nsudo update-ca-certificates --fresh'}</Code>
            </div>
          </TabsContent>
          <TabsContent value="macos">
            <div className="space-y-2 text-[12px] text-muted">
              <Steps items={[
                'Open toolsx-proxy-ca.crt (Keychain Access) and add it to the "login" keychain.',
                'Double-click "ToolsX Local Proxy CA …" → Trust → "When using this certificate: Always Trust".',
              ]} />
              <p>Or from a terminal:</p>
              <Code>{'security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db toolsx-proxy-ca.crt'}</Code>
            </div>
          </TabsContent>
          <TabsContent value="windows">
            <div className="space-y-2 text-[12px] text-muted">
              <Steps items={[
                'Download the .cer (DER) file and double-click it → Install Certificate.',
                'Choose "Current User" → "Place all certificates in the following store" → Trusted Root Certification Authorities.',
              ]} />
              <p>Or in PowerShell:</p>
              <Code>{'Import-Certificate -FilePath .\\toolsx-proxy-ca.cer -CertStoreLocation Cert:\\CurrentUser\\Root'}</Code>
            </div>
          </TabsContent>
        </div>
      </Tabs>
    </div>
  )
}
