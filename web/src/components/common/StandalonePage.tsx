import type { ReactNode } from 'react'
import { Logo } from '@/components/brand/Logo'
import { cn } from '@/lib/utils'

/** A page outside the shell (docs/UI.md §3): sign-in, first-run setup, change password, SSO return, not found. Centred column,
 *  the stacked logo, the page title, then the page's one Card and optional footer links. Without `title` the logo is the h1
 *  (sign-in: its name is "Vedette").
 *  `aside` turns it into the two-panel form (sign-in, setup): from lg a dark brand panel on the left holds the logo, `aside` (the
 *  product's promise, or the setup steps) and `asideFoot`; the page's column on the right. Below lg the panel is left out and the
 *  column starts with the logo, so the page owes a phone nothing the panel said that it needs (the setup page shows its steps). */
export function StandalonePage({ title, subtitle, children, footer, size = 'sm', aside, asideFoot }: {
  title?: ReactNode; subtitle?: ReactNode; children: ReactNode; footer?: ReactNode; size?: 'sm' | 'md' | 'lg'; aside?: ReactNode; asideFoot?: ReactNode
}) {
  const width = size === 'sm' ? 'max-w-sm' : size === 'md' ? 'max-w-md' : 'max-w-2xl'
  if (aside) {
    return (
      <main className="min-h-dvh bg-paper lg:grid lg:grid-cols-[minmax(22rem,28rem)_minmax(0,1fr)]">
        {/* The brand panel is dark in both themes: its own data-theme gives it the dark tokens. */}
        <aside data-theme="dark" className="relative hidden overflow-hidden border-r border-rule bg-side text-ink lg:block">
          <Grid />
          <div className="sticky top-0 flex min-h-dvh flex-col gap-10 px-10 py-10">
            <Logo variant="horizontal" className="h-6 self-start" />
            <div className="flex-1">{aside}</div>
            {asideFoot ? <div className="text-meta text-faint">{asideFoot}</div> : null}
          </div>
        </aside>
        <div className="grid min-h-dvh content-center justify-items-center px-4 py-10 sm:px-8">
          <div className={cn('grid w-full gap-6', width)}>
            <header className="grid gap-4">
              <Logo variant="horizontal" className="h-6 justify-self-start lg:hidden" />
              {title ? <h1 className="page-title">{title}</h1> : null}
              {subtitle ? <div className="-mt-2 text-sm text-muted">{subtitle}</div> : null}
            </header>
            {children}
            {footer ? <div className="text-meta text-muted">{footer}</div> : null}
          </div>
        </div>
      </main>
    )
  }
  return (
    <main className="grid min-h-dvh place-items-center bg-paper px-4 py-10">
      <div className={cn('grid w-full gap-6', width)}>
        <header className="grid justify-items-center gap-5 text-center">
          {title ? <Logo variant="stacked" className="h-16" /> : <h1><span className="sr-only">Vedette</span><Logo variant="stacked" decorative className="h-20" /></h1>}
          {title ? <h1 className="page-title">{title}</h1> : null}
          {subtitle ? <p className="text-sm text-muted">{subtitle}</p> : null}
        </header>
        {children}
        {footer ? <div className="text-center text-meta text-muted">{footer}</div> : null}
      </div>
    </main>
  )
}

/** A quiet dot grid behind the brand panel, fading toward the bottom: decoration only. */
function Grid() {
  return (
    <svg aria-hidden className="pointer-events-none absolute inset-0 size-full text-accent-vivid opacity-20 [mask-image:linear-gradient(to_bottom,black,transparent_70%)]">
      <defs>
        <pattern id="standalone-grid" width="22" height="22" patternUnits="userSpaceOnUse">
          <circle cx="1" cy="1" r="1" fill="currentColor" />
        </pattern>
      </defs>
      <rect width="100%" height="100%" fill="url(#standalone-grid)" />
    </svg>
  )
}
