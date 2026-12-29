import { useEffect, useState, type CSSProperties } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider, createBrowserRouter, createMemoryRouter } from 'react-router'
import { Toaster } from 'sonner'
import { useTranslation } from 'react-i18next'
import { buildRoutes } from './router'
import { warmFor } from './warm'
import { TooltipProvider } from '@/components/ui/tooltip'
import { ApiError } from '@/lib/api'
import { BoxRestarting, resetBoxRestart, useBoxRestarting } from '@/features/core/BoxRestarting'
import { DemoBanner } from '@/demo/DemoBanner'
import { installPressFeedback } from '@/lib/pressFeedback'

/** One retry for a network failure or a 5xx; an answer of the box below 500 (409 not_appliance, 404, 403) is final, asking again gets the same.
 *  503 findings_preparing is not retried: the page says the findings are being prepared and asks again on its own (PreparingState). */
export const retryOnce = (count: number, err: unknown) => count < 1 && !(err instanceof ApiError && (err.status < 500 || err.code === 'findings_preparing'))

/** The path the interface is served below: none on a box; the demo build's sub-path (vite --base), e.g. /vedette, on GitHub Pages. */
const basename = () => import.meta.env.BASE_URL.replace(/\/$/, '') || undefined

export function makeQueryClient() {
  return new QueryClient({ defaultOptions: { queries: { retry: import.meta.env.MODE === 'test' ? false : retryOnce, staleTime: warmFor, refetchOnWindowFocus: false, notifyOnChangeProps: 'all' }, mutations: { retry: 0 } } })
}

export function App({ initialPath }: { initialPath?: string }) {
  const [qc] = useState(makeQueryClient)
  const [router] = useState(() => (initialPath ? createMemoryRouter(buildRoutes(), { initialEntries: [initialPath] }) : createBrowserRouter(buildRoutes(), { basename: basename() })))
  const restarting = useBoxRestarting()
  useEffect(() => resetBoxRestart, [])
  useEffect(installPressFeedback, [])
  return (
    <QueryClientProvider client={qc}>
      <DemoBanner />
      <TooltipProvider>{restarting ? <BoxRestarting /> : <RouterProvider router={router} />}</TooltipProvider>
      <Messages />
    </QueryClientProvider>
  )
}

/** What came of an action, at the top right over the top bar, where it covers no content and no button of the page. A little see-through,
 *  and its ✕ takes it away at once; the pointer on it keeps it there. Under an open drawer's header, so the drawer's own ✕ stays free (index.css). */
function Messages() {
  const { t } = useTranslation()
  return (
    <Toaster position="top-right" offset={{ top: 8, right: 20 }} mobileOffset={8} closeButton
      toastOptions={{ className: 'toast', closeButtonAriaLabel: t('hideMessage'), classNames: { title: '!text-ink', description: '!text-muted', closeButton: 'toast-close' } }}
      style={{ '--normal-bg': 'color-mix(in srgb, var(--surface) 82%, transparent)', '--normal-text': 'var(--ink)', '--normal-border': 'var(--rule-strong)' } as CSSProperties} />
  )
}
