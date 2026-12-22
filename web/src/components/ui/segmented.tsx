import { cn } from '@/lib/utils'
import { useSlide } from './slide'

/** Choose one of a few values (a filter, a time window). Use Tabs only when there is real tab content. The chosen one's
 *  surface slides over from the one chosen before (useSlide); `isolate` keeps it under every label it passes. */
export function Segmented<T extends string>({ value, onChange, options, label, className }: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; label: string; className?: string }) {
  const row = useSlide<HTMLDivElement>('::before')
  return (
    <div ref={row} role="group" aria-label={label} className={cn('isolate inline-flex w-fit max-w-full flex-wrap gap-0.5 rounded-lg bg-sunken p-0.5 ring-1 ring-inset ring-rule', className)}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)}
          className={cn('relative h-8 shrink-0 whitespace-nowrap rounded-md px-2.5 text-meta font-medium text-muted transition-colors duration-100 hover:text-ink sm:h-7',
            o.value === value && 'text-ink before:absolute before:inset-0 before:-z-10 before:rounded-md before:bg-surface before:ring-1 before:ring-inset before:ring-rule-strong dark:before:bg-selected dark:before:ring-0')}>
          {o.label}
        </button>
      ))}
    </div>
  )
}
