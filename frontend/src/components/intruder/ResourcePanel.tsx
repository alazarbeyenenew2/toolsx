import { Field, Input, Select, Switch } from '@/components/ui'
import type { BodyMode, IntruderConfig } from '@/lib/intruderTypes'

/** Concurrency, throttling and response-storage settings. */
export function ResourcePanel({ config, onChange, disabled }: { config: IntruderConfig; onChange: (p: Partial<IntruderConfig>) => void; disabled?: boolean }) {
  const num = (v: string) => (v === '' ? 0 : Number(v))
  return (
    <div className="flex flex-col gap-3 p-3">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        <Field label="Concurrency" hint="Parallel requests (1–200)">
          <Input className="h-7 font-mono" type="number" min={1} max={200} value={config.concurrency} disabled={disabled} onChange={(e) => onChange({ concurrency: num(e.target.value) })} />
        </Field>
        <Field label="Requests / sec" hint="0 = no limit">
          <Input className="h-7 font-mono" type="number" min={0} step="0.5" value={config.requests_per_sec} disabled={disabled} onChange={(e) => onChange({ requests_per_sec: num(e.target.value) })} />
        </Field>
        <Field label="Timeout (s)">
          <Input className="h-7 font-mono" type="number" min={1} value={config.timeout_sec} disabled={disabled} onChange={(e) => onChange({ timeout_sec: num(e.target.value) })} />
        </Field>
        <Field label="Delay (ms)" hint="Fixed wait before each request">
          <Input className="h-7 font-mono" type="number" min={0} value={config.delay_ms} disabled={disabled} onChange={(e) => onChange({ delay_ms: num(e.target.value) })} />
        </Field>
        <Field label="Jitter (ms)" hint="Random extra wait">
          <Input className="h-7 font-mono" type="number" min={0} value={config.jitter_ms} disabled={disabled} onChange={(e) => onChange({ jitter_ms: num(e.target.value) })} />
        </Field>
        <Field label="Retries" hint="On transport error">
          <Input className="h-7 font-mono" type="number" min={0} max={5} value={config.retries} disabled={disabled} onChange={(e) => onChange({ retries: num(e.target.value) })} />
        </Field>
      </div>
      <label className="flex items-center gap-2 text-[12px] text-muted">
        <Switch checked={config.follow_redirects} onChange={(v) => onChange({ follow_redirects: v })} label="Follow redirects" />
      </label>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Store response bodies">
          <Select className="h-7 text-[11.5px]" value={config.body_mode} disabled={disabled} onChange={(e) => onChange({ body_mode: e.target.value as BodyMode })}>
            <option value="interesting">Matched or anomalous only</option>
            <option value="all">All responses</option>
            <option value="none">None (metrics only)</option>
          </Select>
        </Field>
        <Field label="Max body stored (KB)" hint="Per response, up to 1024">
          <Input className="h-7 font-mono" type="number" min={1} max={1024} value={Math.round(config.max_body_bytes / 1024)} disabled={disabled}
            onChange={(e) => onChange({ max_body_bytes: Math.max(1, num(e.target.value)) * 1024 })} />
        </Field>
      </div>
    </div>
  )
}
