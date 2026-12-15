import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { DEMO } from '@/demo/demo'

/** The "Sample data" label when running on the mock API (risk: testers trusting fake data, ROADMAP): once, in the shell's top bar. */
export function SampleDataNote() {
  const { t } = useTranslation()
  // Same queryKey as useSetup (src/app/RequireSession.tsx). A clean install → no sample data to label.
  const setup = useQuery({ queryKey: ['setup'], queryFn: () => api.get<{ complete: boolean; org: string; data_mode?: 'sample' | 'clean' }>('/setup'), staleTime: 60_000 })
  // The demo build says it in its banner (src/demo/DemoBanner.tsx), once.
  if (import.meta.env.VITE_API_MOCK === 'off' || DEMO || setup.data?.data_mode !== 'sample') return null
  return <span className="inline-flex h-5.5 items-center gap-1.5 whitespace-nowrap rounded-sm bg-warn-soft px-2 text-caption font-medium text-warn ring-1 ring-inset ring-warn/30"><i aria-hidden className="size-1.5 rounded-full bg-warn-vivid" />{t('sampleData')}</span>
}
