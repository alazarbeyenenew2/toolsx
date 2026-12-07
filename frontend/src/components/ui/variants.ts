import { cva } from 'class-variance-authority'

export const buttonVariants = cva(
  'inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md text-[12px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60 disabled:pointer-events-none disabled:opacity-40 [&_svg]:size-3.5 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'bg-accent text-[#04201c] hover:bg-accent-strong',
        secondary: 'bg-elevated text-fg border border-line-strong hover:bg-line',
        ghost: 'text-muted hover:text-fg hover:bg-elevated',
        outline: 'border border-line-strong text-fg hover:bg-elevated',
        danger: 'bg-bad/15 text-bad border border-bad/30 hover:bg-bad/25',
        warn: 'bg-warn/15 text-warn border border-warn/30 hover:bg-warn/25',
      },
      size: {
        default: 'h-8 px-3',
        sm: 'h-7 px-2.5',
        xs: 'h-6 px-2 text-[11px]',
        icon: 'h-7 w-7',
      },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
)

