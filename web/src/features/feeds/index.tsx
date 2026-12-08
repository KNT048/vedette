import { Suspense, lazy } from 'react'
import { House, Search } from 'lucide-react'
import type { Feature } from '@/app/feature'
import { Loading } from '@/components/common/States'

const FeedsSettings = lazy(() => import('./FeedsSettings'))

// The feeds module (S-FEED-1/2/3, S-FEED-4/5). The reference pattern for every FE module: index.tsx · mocks.ts · api.ts · types.ts · *Page.tsx · *.test.tsx · locales/<lng>/feeds.json.
export const feature: Feature = {
  id: 'feeds',
  routes: [
    { index: true, lazy: () => import('./HomePage').then((m) => ({ Component: m.default })) },
    { path: 'lookup', lazy: () => import('./LookupPage').then((m) => ({ Component: m.default })) },
    { path: 'cve/:id', lazy: () => import('./CvePage').then((m) => ({ Component: m.default })) },
  ],
  nav: [
    { to: '/', label: 'common:shell.home', icon: House, module: 'feeds', group: 'pinned', order: 10, end: true },
    // Search is the top bar's search (⌘K) on every page, so the sidebar does not repeat it; the page keeps its title and module.
    { to: '/lookup', label: 'common:shell.lookup', icon: Search, module: 'feeds', group: 'assist', order: 40, hidden: true },
  ],
  settings: [{ id: 'feeds', label: 'common:shell.feedsSettings', group: 'detection', module: 'feeds', minRole: 'viewer', order: 20, element: <Suspense fallback={<Loading />}><FeedsSettings /></Suspense> }],
}
