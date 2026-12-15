import { useTranslation } from 'react-i18next'
import { ArrowRight } from 'lucide-react'
import { DEMO, INSTALL_URL, SOURCE_URL } from './demo'

/** The demo build's strip at the top of every page, the sign-in page included: what this is (sample data, read-only) and what an
 *  install adds, with the way to it. Nothing in the demo build only. */
export function DemoBanner() {
  const { t } = useTranslation()
  if (!DEMO) return null
  return (
    <aside aria-label={t('demo.label')} className="border-b border-rule bg-accent-soft text-ink">
      <div className="mx-auto flex min-h-9 max-w-[1240px] flex-wrap items-center gap-x-3 gap-y-1 px-4 py-1.5 text-meta sm:px-6 lg:px-10">
        <span className="inline-flex h-5 items-center rounded-sm bg-accent px-1.5 text-caption font-semibold text-accent-ink">{t('demo.badge')}</span>
        <p className="min-w-0 flex-1">
          <span className="sm:hidden">{t('demo.short')}</span>
          <span className="hidden sm:inline">{t('demo.text')}</span>
        </p>
        <span className="flex shrink-0 items-center gap-3">
          <a href={SOURCE_URL} className="hidden font-medium text-muted underline-offset-2 hover:text-ink hover:underline md:inline">{t('demo.source')}</a>
          <a href={INSTALL_URL} className="inline-flex items-center gap-1 font-semibold text-ink underline underline-offset-2 hover:no-underline">
            {t('demo.install')}<ArrowRight aria-hidden className="size-3.5" />
          </a>
        </span>
      </div>
    </aside>
  )
}
