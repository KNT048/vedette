import { cn } from '@/lib/utils'

/** Choose one of a few values (a filter, a time window). Use Tabs only when there is real tab content. */
export function Segmented<T extends string>({ value, onChange, options, label, className }: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; label: string; className?: string }) {
  return (
    <div role="group" aria-label={label} className={cn('inline-flex w-fit max-w-full flex-wrap gap-0.5 rounded-lg bg-sunken p-0.5 ring-1 ring-inset ring-rule', className)}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)}
          className={cn('h-8 shrink-0 whitespace-nowrap rounded-md px-2.5 text-meta font-medium text-muted transition-colors duration-100 hover:text-ink sm:h-7',
            o.value === value && 'bg-surface text-ink ring-1 ring-inset ring-rule-strong dark:bg-selected dark:ring-0')}>
          {o.label}
        </button>
      ))}
    </div>
  )
}
