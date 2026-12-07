// shadcn/ui-style primitives (Radix + cva + Tailwind), tuned for a dense
// dark workstation layout.
import * as React from 'react'
import { Slot } from '@radix-ui/react-slot'
import * as TabsPrimitive from '@radix-ui/react-tabs'
import * as DialogPrimitive from '@radix-ui/react-dialog'
import { cva, type VariantProps } from 'class-variance-authority'
import { X, Loader2 } from 'lucide-react'
import { cn } from '@/lib/utils'
import { buttonVariants } from './variants'

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof buttonVariants> {
  asChild?: boolean
  loading?: boolean
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild, loading, children, disabled, ...props }, ref) => {
    if (asChild) {
      // Slot requires exactly one child element.
      return <Slot ref={ref} className={cn(buttonVariants({ variant, size }), className)} {...props}>{children}</Slot>
    }
    return (
      <button ref={ref} className={cn(buttonVariants({ variant, size }), className)} disabled={disabled || loading} {...props}>
        {loading && <Loader2 className="animate-spin" />}
        {children}
      </button>
    )
  },
)
Button.displayName = 'Button'

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...props }, ref) => (
    <input
      ref={ref}
      className={cn(
        'h-8 w-full rounded-md border border-line-strong bg-panel-2 px-2.5 text-[12px] text-fg placeholder:text-faint',
        'focus:outline-none focus:ring-2 focus:ring-accent/40 focus:border-accent/60 disabled:opacity-50',
        className,
      )}
      {...props}
    />
  ),
)
Input.displayName = 'Input'

export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(
  ({ className, ...props }, ref) => (
    <textarea
      ref={ref}
      className={cn(
        'w-full rounded-md border border-line-strong bg-panel-2 px-2.5 py-1.5 font-mono text-[11.5px] text-fg placeholder:text-faint',
        'focus:outline-none focus:ring-2 focus:ring-accent/40 focus:border-accent/60',
        className,
      )}
      {...props}
    />
  ),
)
Textarea.displayName = 'Textarea'

export const Select = React.forwardRef<HTMLSelectElement, React.SelectHTMLAttributes<HTMLSelectElement>>(
  ({ className, ...props }, ref) => (
    <select
      ref={ref}
      className={cn(
        'h-8 w-full rounded-md border border-line-strong bg-panel-2 px-2 text-[12px] text-fg',
        'focus:outline-none focus:ring-2 focus:ring-accent/40',
        className,
      )}
      {...props}
    />
  ),
)
Select.displayName = 'Select'

export function Label({ className, ...props }: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return <label className={cn('text-[11px] font-medium uppercase tracking-wide text-muted', className)} {...props} />
}

export function Field({ label, hint, children, className }: { label: string; hint?: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn('flex flex-col gap-1', className)}>
      <Label>{label}</Label>
      {children}
      {hint && <p className="text-[11px] text-faint">{hint}</p>}
    </div>
  )
}

export function Switch({ checked, onChange, label, hint, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint?: string; disabled?: boolean }) {
  return (
    <label className={cn('flex cursor-pointer items-start gap-2.5 py-1', disabled && 'cursor-not-allowed opacity-50')}>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={cn(
          'relative mt-0.5 h-4 w-7 shrink-0 rounded-full border transition-colors',
          checked ? 'border-accent bg-accent/80' : 'border-line-strong bg-elevated',
        )}
      >
        <span className={cn('absolute top-[1px] h-3 w-3 rounded-full bg-white transition-transform', checked ? 'translate-x-3' : 'translate-x-[1px]')} />
      </button>
      <span className="flex flex-col">
        <span className="text-[12px] text-fg">{label}</span>
        {hint && <span className="text-[11px] text-faint">{hint}</span>}
      </span>
    </label>
  )
}

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('rounded-lg border border-line bg-panel', className)} {...props} />
}

export function CardHeader({ title, icon, actions, className }: { title: React.ReactNode; icon?: React.ReactNode; actions?: React.ReactNode; className?: string }) {
  return (
    <div className={cn('flex h-9 items-center gap-2 border-b border-line px-3', className)}>
      {icon && <span className="text-muted [&_svg]:size-3.5">{icon}</span>}
      <h3 className="text-[11px] font-semibold uppercase tracking-wider text-muted">{title}</h3>
      <div className="ml-auto flex items-center gap-1">{actions}</div>
    </div>
  )
}

const badgeVariants = cva('inline-flex items-center gap-1 rounded px-1.5 py-[1px] text-[10.5px] font-medium leading-4 border', {
  variants: {
    tone: {
      neutral: 'border-line-strong bg-elevated text-muted',
      ok: 'border-ok/25 bg-ok/10 text-ok',
      warn: 'border-warn/25 bg-warn/10 text-warn',
      bad: 'border-bad/25 bg-bad/10 text-bad',
      info: 'border-info/25 bg-info/10 text-info',
      redirect: 'border-redirect/25 bg-redirect/10 text-redirect',
      accent: 'border-accent/25 bg-accent/10 text-accent',
      none: 'border-transparent bg-transparent text-faint',
    },
  },
  defaultVariants: { tone: 'neutral' },
})

export function Badge({ className, tone, ...props }: React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ tone }), className)} {...props} />
}

export const Tabs = TabsPrimitive.Root
export function TabsList({ className, ...props }: React.ComponentProps<typeof TabsPrimitive.List>) {
  return <TabsPrimitive.List className={cn('flex h-8 items-end gap-0.5 border-b border-line px-2', className)} {...props} />
}
export function TabsTrigger({ className, ...props }: React.ComponentProps<typeof TabsPrimitive.Trigger>) {
  return (
    <TabsPrimitive.Trigger
      className={cn(
        '-mb-px h-8 border-b-2 border-transparent px-2.5 text-[12px] text-muted transition-colors hover:text-fg',
        'data-[state=active]:border-accent data-[state=active]:text-fg',
        className,
      )}
      {...props}
    />
  )
}
export function TabsContent({ className, ...props }: React.ComponentProps<typeof TabsPrimitive.Content>) {
  return <TabsPrimitive.Content className={cn('min-h-0 flex-1 overflow-auto focus:outline-none', className)} {...props} />
}

export function Dialog({ open, onOpenChange, title, description, children, wide, actions }: { open: boolean; onOpenChange: (o: boolean) => void; title: string; description?: string; children: React.ReactNode; wide?: boolean; actions?: React.ReactNode }) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-40 bg-black/60 backdrop-blur-[2px]" />
        <DialogPrimitive.Content className={cn('fixed left-1/2 top-1/2 z-50 -translate-x-1/2 -translate-y-1/2 rounded-lg border border-line-strong bg-panel p-4 shadow-2xl focus:outline-none',
          wide ? 'flex h-[92vh] w-[min(1200px,calc(100vw-32px))] flex-col' : 'w-[min(560px,calc(100vw-32px))]')}>
          <div className="mb-3 flex items-start justify-between gap-4">
            <div>
              <DialogPrimitive.Title className="text-[14px] font-semibold">{title}</DialogPrimitive.Title>
              {description && <DialogPrimitive.Description className="mt-0.5 text-[12px] text-muted">{description}</DialogPrimitive.Description>}
            </div>
            <div className="flex items-center gap-2">
              {actions}
              <DialogPrimitive.Close className="text-muted hover:text-fg" aria-label="Close">
                <X className="size-4" />
              </DialogPrimitive.Close>
            </div>
          </div>
          {children}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}

export function EmptyState({ icon, title, children, action }: { icon?: React.ReactNode; title: string; children?: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div className="flex h-full min-h-40 flex-col items-center justify-center gap-2 px-6 py-10 text-center">
      {icon && <div className="text-faint [&_svg]:size-7">{icon}</div>}
      <p className="text-[13px] font-medium text-fg">{title}</p>
      {children && <div className="max-w-md text-[12px] text-muted">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  return (
    <div className="m-3 flex items-center gap-3 rounded-md border border-bad/30 bg-bad/10 px-3 py-2 text-[12px] text-bad">
      <span className="flex-1">{error instanceof Error ? error.message : String(error)}</span>
      {retry && <Button size="xs" variant="danger" onClick={retry}>Retry</Button>}
    </div>
  )
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn('size-4 animate-spin text-muted', className)} />
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded bg-elevated', className)} />
}
