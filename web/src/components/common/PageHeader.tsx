import { createContext, useContext, useEffect, useRef, type ReactNode, type Ref } from 'react'
import { CircleAlert, CircleMinus, Info, TriangleAlert } from 'lucide-react'
import { cn } from '@/lib/utils'
import { InfoTip } from './InfoTip'
import { StoryTag } from './StoryTag'
import { ModuleBadge, ModuleLine } from './V1Scope'
import { PageModule } from '@/lib/v1'
import { PageIcon } from '@/lib/pageIcon'
import { Breadcrumbs, type Crumb } from './Breadcrumbs'
import { HelpLink } from './HelpLink'
import { CardLevel } from './Card'

/** The one page header: the title, one line that says what the page holds (`meta`, the summary), and the page's actions and view
 *  switch on the right. A detail page names its parents with `breadcrumbs` above the title; `lead` is a short line above it (a
 *  status marker and why). `info` puts a longer explanation behind an ⓘ next to the title. `titleAction` sits right after the title
 *  (a Rename button that opens a dialog: a title is never edited in place). The "Sample data" label is the shell's, not the page's.
 *  An action sits next to what it acts on (a list's toolbar, a section's `actions`); `actions` is for the page as a whole (Export,
 *  the view switch). A rare or destructive one on the whole page goes to `PageEnd`. */
/** Around a page shown as a tab of another page: its header keeps the summary line and the ⓘ, the title is the outer page's. */
const Embedded = createContext(false)
export const EmbeddedHeader = Embedded.Provider

export function PageHeader({ title, meta, summary, lead, info, actions, stories, breadcrumbs, titleAction }: {
  title: ReactNode; meta?: ReactNode; summary?: ReactNode; lead?: ReactNode; info?: ReactNode; actions?: ReactNode; stories?: string[]; breadcrumbs?: Crumb[]; titleAction?: ReactNode
}) {
  const mod = useContext(PageModule) // A preview or leaving module's page says so under its title (#818, #819)
  const line = summary ?? meta
  const Icon = useContext(PageIcon) // the menu's own sign for this page, so the title is found at a glance
  const embedded = useContext(Embedded)
  // A detail page (breadcrumbs, a lead line) puts its actions on the title's first line, so the primary one sits beside the title
  // whatever the lines under it; a list page keeps them level with its summary line.
  const detail = !!breadcrumbs?.length || !!lead
  if (embedded) {
    return (
      <div className="mb-4 flex flex-wrap items-center gap-1 text-meta text-muted">
        {line ? <div>{line}</div> : null}
        {info ? <InfoTip topic={typeof title === 'string' ? title : undefined}>{info}</InfoTip> : null}
        {actions ? <div className="ml-auto flex flex-wrap items-center gap-2">{actions}</div> : null}
        {stories ? <StoryTag ids={stories} /> : null}
      </div>
    )
  }
  return (
    <header className="mb-6 grid gap-1">
      {breadcrumbs?.length ? <Breadcrumbs items={breadcrumbs} /> : null}
      {lead ? <div className="mb-1 flex flex-wrap items-center gap-2.5 text-meta text-muted">{lead}</div> : null}
      <div className={cn('flex flex-wrap justify-between gap-x-6 gap-y-3', detail ? 'items-start' : 'items-end')}>
        <div className="grid min-w-0 max-w-4xl flex-1 basis-96 gap-1">
          <div className="flex flex-wrap items-center gap-1">
            {Icon && !detail ? <Icon aria-hidden className="mr-1.5 size-5 shrink-0 text-accent" /> : null}
            <h1 className="page-title">{title}</h1>
            {titleAction}
            {info ? <InfoTip topic={typeof title === 'string' ? title : undefined}>{info}</InfoTip> : null}
            {mod ? <ModuleBadge id={mod} className="ml-1.5 self-center" /> : null}
          </div>
          {line ? <div className="text-sm text-muted">{line}</div> : null}
          {mod ? <ModuleLine id={mod} turnOff /> : null}
          {stories ? <StoryTag ids={stories} /> : null}
        </div>
        {/* A main screen links to its guide (docs/cookbook) after the page's own actions. */}
        <div className={cn('flex flex-wrap items-center gap-x-3 gap-y-2 empty:hidden', detail && 'sm:pt-0.5')}>
          {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
          <HelpLink />
        </div>
      </div>
    </header>
  )
}

/** A content block with a heading; not a card: a border only when the content is a table/data block. */
/*  `description` is one short line (about 12 words); how it works, why, examples go into `info` (ⓘ next to the heading, #824). */
/*  Without `title` it is the lead of a tab panel whose tab already names it (docs/UI.md §4): no heading that repeats the tab, its
    one muted line with the ⓘ, its actions on the right; `label` names the region for a screen reader. */
export function Section({ title, label, description, info, actions, children, id, stories }: { title?: ReactNode; label?: string; description?: ReactNode; info?: ReactNode; actions?: ReactNode; children: ReactNode; id?: string; stories?: string[] }) {
  if (!title) {
    return (
      <section className="mb-8" aria-label={label} id={id}>
        {description || info || actions || stories ? (
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
            <div className="grid gap-0.5">
              {description || info ? (
                <div className="flex max-w-3xl items-center gap-1 text-meta text-muted">
                  {description ? <p>{description}</p> : null}
                  {info ? <InfoTip topic={label}>{info}</InfoTip> : null}
                </div>
              ) : null}
              {stories ? <StoryTag ids={stories} /> : null}
            </div>
            {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
          </div>
        ) : null}
        <CardLevel value={2}>{children}</CardLevel>
      </section>
    )
  }
  return (
    <section className="mb-8" aria-labelledby={id ? `${id}-title` : undefined} id={id}>
      <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
        <div className="grid gap-0.5">
          <div className="flex items-center gap-1">
            <h2 className="text-base font-semibold tracking-tight" id={id ? `${id}-title` : undefined}>{title}</h2>
            {info ? <InfoTip topic={typeof title === 'string' ? title : undefined}>{info}</InfoTip> : null}
          </div>
          {description ? <p className="max-w-3xl text-meta text-muted">{description}</p> : null}
          {stories ? <StoryTag ids={stories} /> : null}
        </div>
        {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
      <CardLevel value={3}>{children}</CardLevel>
    </section>
  )
}

/** The end of a page: the rare or destructive actions on the whole page (turn a module off), below its content, never in the header. */
export function PageEnd({ children }: { children: ReactNode }) {
  return <div data-testid="page-end" className="mt-12 flex flex-wrap items-center gap-3 border-t border-rule pt-5">{children}</div>
}

const NOTICE = {
  danger: { box: 'bg-danger-soft ring-exploited-line', icon: 'text-danger', Icon: CircleAlert },
  warn: { box: 'bg-warn-soft ring-warn/30', icon: 'text-warn', Icon: TriangleAlert },
  accent: { box: 'bg-surface ring-rule', icon: 'text-accent', Icon: Info },
  off: { box: 'bg-surface ring-rule', icon: 'text-faint', Icon: CircleMinus },
} as const

/** A slim frame that reports one state of the page (one style for the whole app): the tone's icon, a heading, one explanatory line,
 *  an action on the right (under the words on a phone, and in a page area narrower than 42rem: Settings beside its menu).
 *  `tone` has the fixed meaning of FRONTEND §3: danger = broken/urgent, warn = needs a person's attention, accent = product information, off = off/none. */
/*  `className` wins over the default classes (cn), for example `mb-0` for an error inside a form that has a `gap`. */
/*  Warnings, errors and status always show (#824): `title` + at most one `children` line; detail goes into `info`. */
export function Notice({ tone, title, children, info, actions, role, className, ref, id, ...rest }: {
  tone: keyof typeof NOTICE; title: ReactNode; children?: ReactNode; info?: ReactNode; actions?: ReactNode; role?: 'alert' | 'status' | 'note'; className?: string; 'data-testid'?: string; ref?: Ref<HTMLDivElement>; id?: string
}) {
  // An error that appears inside a dialog is brought into view (a long form hides it above or below the button just pressed).
  const own = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    const el = own.current
    if (role === 'alert' && el?.closest('[role="dialog"]')) el.scrollIntoView?.({ block: 'nearest' })
  }, [role, title])
  const Icon = NOTICE[tone].Icon
  return (
    <div ref={(el) => { own.current = el; if (typeof ref === 'function') ref(el); else if (ref) (ref as { current: HTMLDivElement | null }).current = el }} id={id} role={role} data-testid={rest['data-testid']} className={cn('mb-5 grid grid-cols-[auto_minmax(0,1fr)] gap-x-2.5 gap-y-2.5 rounded-lg px-3.5 py-2.5 text-sm ring-1 ring-inset md:grid-cols-[auto_minmax(0,1fr)_auto] md:items-center @max-2xl/page:grid-cols-[auto_minmax(0,1fr)]', NOTICE[tone].box, className)}>
      <Icon aria-hidden className={cn('mt-0.5 size-4 self-start', NOTICE[tone].icon)} />
      <div className="grid min-w-0 gap-0.5">
        <div className="flex items-center gap-1">
          <p className={tone === 'danger' ? 'font-medium text-danger' : 'font-medium text-ink'}>{title}</p>
          {info ? <InfoTip topic={typeof title === 'string' ? title : undefined}>{info}</InfoTip> : null}
        </div>
        {children ? <div className="max-w-3xl text-muted">{children}</div> : null}
      </div>
      {actions ? <div className="col-start-2 flex flex-wrap gap-2 md:col-start-3 @max-2xl/page:col-start-2">{actions}</div> : null}
    </div>
  )
}

/** Deprecated by Card (docs/UI.md §5): kept, without padding, until its pages migrate. */
export function Panel({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <div className={cn('rounded-lg border border-rule bg-surface', className)}>{children}</div>
}

/** A list of labels: values, for detail pages. */
export function KeyValue({ items }: { items: { label: string; value: ReactNode }[] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-1 sm:grid-cols-[minmax(136px,max-content)_1fr] sm:gap-y-2.5">
      {items.map((it) => (
        <div key={it.label} className="contents">
          <dt className="text-sm text-faint">{it.label}</dt>
          <dd className="mb-2 min-w-0 text-sm text-ink sm:mb-0">{it.value}</dd>
        </div>
      ))}
    </dl>
  )
}
