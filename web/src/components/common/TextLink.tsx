import type { ComponentProps, ReactNode } from 'react'
import { Link } from 'react-router'
import { ExternalLink } from 'lucide-react'
import { cn } from '@/lib/utils'

/** The one link style (the `link` utility): accent text, underlined on hover, and always inside running text. `to` is a page of the
 *  app; `href` a page elsewhere, which opens in a new tab and says so with its icon. */
export function TextLink({ to, href, className, children, ...rest }: { to?: string; href?: string; className?: string; children: ReactNode } & Omit<ComponentProps<'a'>, 'href'>) {
  if (to) return <Link to={to} className={cn('link', className)} {...rest}>{children}</Link>
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className={cn('link inline-flex items-center gap-1', className)} {...rest}>
      {children}<ExternalLink aria-hidden className="size-3 shrink-0 opacity-70" />
    </a>
  )
}

/** The one text action (the `link-action` utility): a button that reads like a link, for actions that change what a list shows
 *  ("Show all 421", "Clear filters"). `quiet` is the secondary one beside it ("Show fewer"). */
export function TextAction({ quiet = false, className, type = 'button', ...props }: ComponentProps<'button'> & { quiet?: boolean }) {
  return <button type={type} className={cn('link-action', quiet && 'font-medium text-muted', className)} {...props} />
}
