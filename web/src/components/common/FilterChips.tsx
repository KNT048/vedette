import { cn } from '@/lib/utils'

export type FilterChip<T extends string> = { value: T; label: string; count?: number; title?: string; exploited?: boolean }

/**
 * One filter of a list as a row of chips, each with its count inside ("Exploited 5"): choose one, choose it again to go back to
 * the first ("All"). The chosen chip is filled in ink. `exploited` puts the crimson dot before a chip's words, the only colour
 * here. On a phone the row scrolls sideways inside itself, never the page. `required`: one chip is always chosen (views of a list,
 * not a filter): choosing it again changes nothing.
 */
export function FilterChips<T extends string>({ value, onChange, options, label, className, required = false }: {
  value: T; onChange: (v: T) => void; options: FilterChip<T>[]; label: string; className?: string; required?: boolean
}) {
  const first = options[0]?.value
  return (
    <div role="radiogroup" aria-label={label}
      className={cn('-mx-4 flex min-w-0 gap-1.5 overflow-x-auto px-4 [scrollbar-width:none] sm:mx-0 sm:flex-wrap sm:overflow-visible sm:px-0 [&::-webkit-scrollbar]:hidden', className)}>
      {options.map((o) => {
        const on = o.value === value
        return (
          <button key={o.value} type="button" role="radio" aria-checked={on} title={o.title}
            onClick={() => { if (on && required) return; onChange(on && first !== undefined ? first : o.value) }}
            className={cn('inline-flex h-7 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-2.5 text-meta font-medium transition-[background-color,color,box-shadow] duration-100',
              on ? 'bg-ink text-paper' : 'bg-surface text-muted ring-1 ring-inset ring-rule hover:text-ink hover:ring-rule-strong')}>
            {o.exploited ? <i aria-hidden className="size-1.5 shrink-0 rounded-full bg-exploited" /> : null}
            {o.label}
            {o.count !== undefined ? ' ' : null}
            {o.count !== undefined ? <span className={cn('tabular-nums', on ? 'opacity-65' : 'text-faint')}>{o.count.toLocaleString('en-US')}</span> : null}
          </button>
        )
      })}
    </div>
  )
}
