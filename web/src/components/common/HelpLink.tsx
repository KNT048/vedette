import { Link, useInRouterContext, useLocation } from 'react-router'
import { useTranslation } from 'react-i18next'
import { CircleHelp } from 'lucide-react'
import { Tooltip } from '@/components/ui/tooltip'
import { guideOf } from '@/lib/guides'

function GuideLink() {
  // the help namespace holds the guides' short titles; not waited for: until it loads, the tooltip says "How-to guide" alone
  const { t } = useTranslation(['common', 'help'], { useSuspense: false })
  const guide = guideOf(useLocation().pathname)
  if (!guide) return null
  const slug = guide.split('#')[0]!
  const title = t(`help:guide.${slug}`, { defaultValue: '' })
  return (
    <Tooltip side="bottom" content={title ? t('layout.guideFor', { title }) : t('layout.guide')}>
      <Link to={`/help/${guide}`} aria-label={t('layout.guide')}
        className="grid size-8 place-items-center rounded-md text-faint no-underline transition-colors duration-(--motion-fast) hover:bg-sunken hover:text-ink focus-visible:outline-2 focus-visible:outline-accent [&_svg]:size-4">
        <CircleHelp aria-hidden />
      </Link>
    </Tooltip>
  )
}

/** The "?" of a main screen's header: its How-to guide in Help, on the section that fits the screen. Nothing outside a router (a
 *  component rendered alone in a test) and nothing on a screen without a guide. */
export function HelpLink() {
  return useInRouterContext() ? <GuideLink /> : null
}
