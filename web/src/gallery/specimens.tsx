// Building blocks of the design-system gallery: a section, a specimen frame and the token swatches. Not shipped as app UI.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { cn } from '@/lib/utils'

/** One section of the gallery, an anchor of the table of contents. */
export function GSection({ id, title, lead, children }: { id: string; title: string; lead?: ReactNode; children: ReactNode }) {
  return (
    <section id={id} aria-labelledby={`${id}-h`} className="scroll-mt-20 border-t border-rule pt-10 pb-4 first:border-t-0 first:pt-0">
      <h2 id={`${id}-h`} className="text-xl font-semibold text-ink">{title}</h2>
      {lead ? <p className="mt-1.5 max-w-[68ch] text-sm text-muted">{lead}</p> : null}
      <div className="mt-6 grid gap-6">{children}</div>
    </section>
  )
}

/** A specimen: a quiet caption strip, then the live component on a dotted canvas, then an optional note about its rule. */
export function Specimen({ title, note, action, children, className, canvas = true }: { title: string; note?: ReactNode; action?: ReactNode; children: ReactNode; className?: string; canvas?: boolean }) {
  return (
    <figure className="flex min-w-0 flex-col overflow-hidden rounded-lg border border-rule bg-surface">
      <figcaption className="flex items-center justify-between gap-3 border-b border-rule bg-subtle px-4 py-2">
        <span className="text-caption font-medium text-muted">{title}</span>
        {action}
      </figcaption>
      <div className={cn('min-w-0 flex-1 p-5 sm:p-6', canvas && 'bg-paper [background-image:radial-gradient(var(--rule)_1px,transparent_1px)] [background-size:16px_16px]', className)}>{children}</div>
      {note ? <p className="border-t border-rule px-4 py-2.5 text-meta text-faint">{note}</p> : null}
    </figure>
  )
}

/** A row of variants with their names under them. */
export function Row({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn('flex flex-wrap items-center gap-x-4 gap-y-3', className)}>{children}</div>
}
export function Labeled({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid justify-items-start gap-2">
      {children}
      <span className="text-caption text-faint">{label}</span>
    </div>
  )
}

/** The value of each token in one theme, read from the panel that carries that theme. */
function useTokenValues(names: string[]) {
  const ref = useRef<HTMLDivElement>(null)
  const [values, setValues] = useState<Record<string, string>>({})
  const key = names.join(' ')
  useEffect(() => {
    if (!ref.current) return
    const cs = getComputedStyle(ref.current)
    setValues(Object.fromEntries(key.split(' ').map((n) => [n, cs.getPropertyValue(`--${n}`).trim()])))
  }, [key])
  return { ref, values }
}

export type TokenGroup = { title: string; tokens: { name: string; use: string }[] }

/** The palette of one theme: each group a row of swatches with the token's name, its value and its job. */
export function Palette({ theme, groups }: { theme: 'light' | 'dark'; groups: TokenGroup[] }) {
  const names = groups.flatMap((g) => g.tokens.map((t) => t.name))
  const { ref, values } = useTokenValues(names)
  return (
    <div ref={ref} data-theme={theme} className="min-w-0 rounded-lg border border-rule bg-paper p-4 text-ink sm:p-5">
      <p className="mb-4 flex items-center gap-2 text-meta font-semibold text-ink">
        <i aria-hidden className={cn('size-2.5 rounded-full ring-1 ring-rule-strong', theme === 'light' ? 'bg-surface' : 'bg-side')} />
        {theme === 'light' ? 'Light' : 'Dark'}
      </p>
      <div className="grid gap-5">
        {groups.map((g) => (
          <div key={g.title}>
            <p className="mb-2 text-caption font-medium text-faint">{g.title}</p>
            <ul className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {g.tokens.map((t) => (
                <li key={t.name} className="min-w-0 overflow-hidden rounded-md bg-surface ring-1 ring-rule">
                  <span aria-hidden className="block h-10 border-b border-rule" style={{ background: `var(--${t.name})` }} />
                  <span className="grid gap-0.5 px-2.5 py-2">
                    <code className="truncate font-mono text-caption text-ink">{t.name}</code>
                    <span className="truncate font-mono text-caption text-faint uppercase">{values[t.name] ?? ''}</span>
                    <span className="truncate text-caption text-muted" title={t.use}>{t.use}</span>
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
    </div>
  )
}
